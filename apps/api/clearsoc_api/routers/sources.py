"""Sources : liste, création (webhook en Phase 2.8), reconnexion, rotation du secret ; catalogue.

Le secret d'un webhook n'est renvoyé qu'à la création et à la rotation, dans une réponse
`no-store` (toute l'API l'est), et jamais écrit dans un log ni dans le journal. Les
credentials d'une source ne sont jamais relues par l'API (0008) : `SOURCE_COLUMNS` n'en
contient pas.
"""

import uuid
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Body, Depends, Path, Request
from fastapi.responses import JSONResponse
from pydantic import Field, StringConstraints
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from clearsoc_connectors.registry import UnknownConnector, connector_class, describe_connectors
from clearsoc_connectors.webhook import (
    InvalidFieldMapping,
    insert_webhook_source,
    replace_webhook_secret,
)
from clearsoc_db.models import Source
from clearsoc_db.tenancy import tenant_session
from clearsoc_shared.enums import OrganizationAction, SourceStatus

from ..deps import (
    CsrfPrincipal,
    CurrentPrincipal,
    Principal,
    api_deps,
    query_whitelist,
    user_rate_limit,
)
from ..errors import ApiError, conflict, invalid_request, not_found
from ..schemas import Name, StrictModel, iso
from ..services import journal

router = APIRouter(dependencies=[Depends(user_rate_limit), Depends(query_whitelist())])

INGEST_PATH = "/api/v1/ingest/webhook/{source_id}"
# Une source en erreur ou hors ligne peut être relancée ; une source saine, non.
RECONNECTABLE = frozenset({SourceStatus.ERROR.value, SourceStatus.OFFLINE.value})

SOURCE_COLUMNS = (
    Source.id,
    Source.service,
    Source.name,
    Source.account,
    Source.status,
    Source.last_sync_at,
    Source.error,
)

MappingPath = Annotated[str, StringConstraints(max_length=256)]


class WebhookSourceBody(StrictModel):
    service: Literal["webhook"]
    name: Name
    fieldMapping: (  # noqa: N815 - nom du champ JSON
        Annotated[
            dict[Literal["time", "severity", "ip", "message"], MappingPath | None],
            Field(max_length=4),
        ]
        | None
    ) = None


class PolledSourceBody(StrictModel):
    """AWS (3.2), GitHub (3.1), GCP (D-13) : reconnus, refusés tant que leur connecteur n'est
    pas disponible. Leurs credentials auront chacun leur schéma strict à leur étape."""

    service: Literal["aws", "github", "gcp"]
    name: Name


CreateSourceBody = Annotated[WebhookSourceBody | PolledSourceBody, Field(discriminator="service")]


def present_source(row: Any) -> dict[str, Any]:
    item: dict[str, Any] = {
        "id": str(row.id),
        "service": row.service,
        "name": row.name,
        "account": row.account,
        "status": row.status,
        "lastSyncAt": iso(row.last_sync_at) if row.last_sync_at else None,
    }
    if row.error:
        item["error"] = row.error
    return item


def parse_source_id(raw: str) -> uuid.UUID:
    try:
        value = uuid.UUID(raw)
    except ValueError:
        raise not_found() from None
    # Une seule écriture admise : la forme canonique (pas d'accolades, pas de « urn: »).
    if str(value) != raw.lower():
        raise not_found()
    return value


async def _source(session: AsyncSession, organization_id: uuid.UUID, source_id: uuid.UUID) -> Any:
    return (
        await session.execute(
            select(*SOURCE_COLUMNS).where(
                Source.organization_id == organization_id, Source.id == source_id
            )
        )
    ).one()


@router.get("/sources")
async def sources(request: Request, principal: CurrentPrincipal) -> dict[str, Any]:
    async with tenant_session(api_deps(request).sessions, principal.organization_id) as session:
        rows = await session.execute(
            select(*SOURCE_COLUMNS)
            .where(Source.organization_id == principal.organization_id, Source.enabled.is_(True))
            .order_by(Source.created_at, Source.id)
        )
        return {"items": [present_source(r) for r in rows]}


@router.post("/sources", status_code=201)
async def create_source(
    body: Annotated[CreateSourceBody, Body()], request: Request, principal: CsrfPrincipal
) -> Any:
    try:
        available = connector_class(body.service).AVAILABLE
    except UnknownConnector:
        available = False
    if not isinstance(body, WebhookSourceBody) or not available:
        raise ApiError(422, "connector_unavailable")
    deps = api_deps(request)
    async with tenant_session(deps.sessions, principal.organization_id) as session:
        try:
            created = await insert_webhook_source(
                session,
                deps.cipher,
                principal.organization_id,
                name=body.name,
                field_mapping={str(k): v for k, v in (body.fieldMapping or {}).items()},
                created_by=principal.user_id,
            )
        except InvalidFieldMapping:
            raise invalid_request("body.fieldMapping") from None
        await _journal(
            session, principal, OrganizationAction.SOURCE_CREATED, created.source_id, "webhook"
        )
        source = present_source(
            await _source(session, principal.organization_id, created.source_id)
        )
    return JSONResponse(
        status_code=201,
        content={
            "source": source,
            "webhook": {
                "ingestPath": INGEST_PATH.format(source_id=created.source_id),
                "secret": created.secret.reveal(),
            },
        },
    )


@router.post("/sources/{id}/reconnect")
async def reconnect(
    source_id: Annotated[str, Path(alias="id")], request: Request, principal: CsrfPrincipal
) -> Any:
    wanted = parse_source_id(source_id)
    async with tenant_session(api_deps(request).sessions, principal.organization_id) as session:
        current = (
            await session.execute(
                select(Source.status)
                .where(
                    Source.organization_id == principal.organization_id,
                    Source.id == wanted,
                    Source.enabled.is_(True),
                )
                .with_for_update()
            )
        ).scalar_one_or_none()
        if current is None:
            raise not_found()
        if current not in RECONNECTABLE:
            raise conflict("source_not_in_error")
        await session.execute(
            update(Source)
            .where(Source.organization_id == principal.organization_id, Source.id == wanted)
            .values(status=SourceStatus.SYNCING.value, error=None)
        )
        await _journal(
            session,
            principal,
            OrganizationAction.SOURCE_RECONNECT_REQUESTED,
            wanted,
            None,
            from_status=current,
        )
        return {"source": present_source(await _source(session, principal.organization_id, wanted))}


@router.post("/sources/{id}/rotate-secret")
async def rotate_secret(
    source_id: Annotated[str, Path(alias="id")], request: Request, principal: CsrfPrincipal
) -> Any:
    wanted = parse_source_id(source_id)
    deps = api_deps(request)
    async with tenant_session(deps.sessions, principal.organization_id) as session:
        secret = await replace_webhook_secret(session, deps.cipher, wanted)
        if secret is None:
            raise not_found()
        await _journal(
            session, principal, OrganizationAction.WEBHOOK_SECRET_ROTATED, wanted, "webhook"
        )
    # Le nouveau secret n'existe qu'ici : après la validation de la transaction.
    return {"ingestPath": INGEST_PATH.format(source_id=wanted), "secret": secret.reveal()}


@router.get("/connectors")
async def connectors(principal: CurrentPrincipal) -> dict[str, Any]:
    return {
        "items": [
            {
                "service": info.service.value,
                "displayName": info.display_name,
                "mode": info.mode.value,
                "available": info.available,
                "backfillDays": info.backfill_days,
                "permissions": [{"name": p.name, "reason": p.reason} for p in info.permissions],
            }
            for info in describe_connectors()
        ]
    }


async def _journal(
    session: AsyncSession,
    principal: Principal,
    action: OrganizationAction,
    source_id: uuid.UUID,
    service: str | None,
    *,
    from_status: str | None = None,
) -> None:
    metadata: dict[str, Any] = {}
    if service:
        metadata["service"] = service
    if from_status:
        metadata["from"] = from_status
    await journal.record(
        session,
        organization_id=principal.organization_id,
        actor=journal.user_actor(principal.user_id),
        action=action,
        subject_id=source_id,
        metadata=metadata,
    )

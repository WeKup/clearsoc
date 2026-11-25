"""Sources : liste, création (webhook en 2.8, GitHub en 3.1, AWS en 3.2), reconnexion,
remplacement des credentials, rotation du secret ; catalogue.

Le secret d'un webhook n'est renvoyé qu'à la création et à la rotation, dans une réponse
`no-store` (toute l'API l'est), et jamais écrit dans un log ni dans le journal. Le jeton
GitHub n'est JAMAIS renvoyé : il est chiffré à la création, et l'API ne l'appelle pas (le
poller des agents fait la première synchronisation). Les credentials d'une source ne sont
jamais relues par l'API (0008) : `SOURCE_COLUMNS` n'en contient pas.
"""

import uuid
from typing import TYPE_CHECKING, Annotated, Any, Literal

from fastapi import APIRouter, Body, Depends, Path, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, SecretStr, StringConstraints, ValidationError
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from clearsoc_connectors.aws import AwsCredentials, InvalidAwsCredentials, insert_aws_source
from clearsoc_connectors.base import feature_notice
from clearsoc_connectors.github import (
    GithubCredentials,
    InvalidGithubCredentials,
    insert_github_source,
)
from clearsoc_connectors.registry import UnknownConnector, connector_class, describe_connectors
from clearsoc_connectors.webhook import (
    InvalidFieldMapping,
    insert_webhook_source,
    replace_webhook_secret,
)
from clearsoc_db.models import Source
from clearsoc_db.tenancy import tenant_session
from clearsoc_shared.enums import OrganizationAction, Service, SourceStatus
from clearsoc_shared.regions import region_location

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
from ..services.realtime import mutation

if TYPE_CHECKING:
    from ..app import ApiDeps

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
    Source.sync_state,
    Source.is_demo,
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
    # Source de démonstration (simulateur, 3.4) : fixée ici, jamais modifiable ensuite.
    # Refusée hors mode démo du serveur (`DEMO_MODE`).
    demo: bool = False
    # Région de la source de démo (celle de son scénario), seulement pour placer la cible sur la
    # carte des attaques. Refusée hors démo : une source réelle n'a pas de région à déclarer.
    region: Annotated[str, StringConstraints(min_length=1, max_length=32)] | None = None


class GithubSourceBody(StrictModel):
    """L'organisation suivie et un jeton personnel en lecture seule (3.1).

    Le jeton est un `SecretStr` : il n'apparaît dans aucun `repr` ni message de validation.
    Son format est vérifié par `GithubCredentials.parse`, sans jamais être recopié.
    """

    service: Literal["github"]
    name: Name
    organization: Annotated[str, StringConstraints(min_length=1, max_length=39)]
    token: Annotated[SecretStr, Field(min_length=1, max_length=300)]


AccessKeyId = Annotated[str, StringConstraints(min_length=1, max_length=128)]
SecretAccessKey = Annotated[SecretStr, Field(min_length=1, max_length=128)]


class AwsSourceBody(StrictModel):
    """Clé d'accès d'un utilisateur IAM en lecture seule et sa région (3.2).

    Jamais d'URL d'endpoint : la région est prise dans une liste blanche et botocore en déduit
    l'endpoint officiel. Le secret est un `SecretStr`.
    """

    service: Literal["aws"]
    name: Name
    accessKeyId: AccessKeyId  # noqa: N815 - nom du champ JSON
    secretAccessKey: SecretAccessKey  # noqa: N815 - nom du champ JSON
    region: Annotated[str, StringConstraints(min_length=1, max_length=32)]


class GithubReplacement(StrictModel):
    """Nouveau jeton d'une source GitHub. L'organisation suivie ne change pas (`account`)."""

    token: Annotated[SecretStr, Field(min_length=1, max_length=300)]


class AwsReplacement(StrictModel):
    """Nouvelle clé d'une source AWS. La région suivie ne change pas (`region`)."""

    accessKeyId: AccessKeyId  # noqa: N815 - nom du champ JSON
    secretAccessKey: SecretAccessKey  # noqa: N815 - nom du champ JSON


# Champ du connecteur → champ JSON de l'API, pour nommer l'erreur sans recopier la valeur.
_AWS_FIELDS = {
    "access_key_id": "accessKeyId",
    "secret_access_key": "secretAccessKey",
    "region": "region",
}


class PolledSourceBody(StrictModel):
    """GCP (D-13) : reconnu, refusé tant que son connecteur n'est pas disponible."""

    service: Literal["gcp"]
    name: Name


CreateSourceBody = Annotated[
    WebhookSourceBody | GithubSourceBody | AwsSourceBody | PolledSourceBody,
    Field(discriminator="service"),
]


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
    # Source de démonstration (simulateur) : présent seulement quand c'est vrai.
    if row.is_demo:
        item["demo"] = True
    # Source en ligne dont une fonctionnalité manque (offre GitHub, permission) : D-12.
    notice = feature_notice(row.sync_state or {})
    if notice:
        item["notice"] = notice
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
    if isinstance(body, PolledSourceBody) or not available:
        raise ApiError(422, "connector_unavailable")
    deps = api_deps(request)
    if isinstance(body, GithubSourceBody):
        return await _create_github_source(body, deps, principal)
    if isinstance(body, AwsSourceBody):
        return await _create_aws_source(body, deps, principal)
    if body.demo and not deps.demo_mode:
        raise ApiError(422, "demo_disabled")
    if body.region is not None and (not body.demo or region_location(body.region) is None):
        raise invalid_request("body.webhook.region")
    async with mutation(deps, principal.organization_id) as session:
        try:
            created = await insert_webhook_source(
                session,
                deps.cipher,
                principal.organization_id,
                name=body.name,
                field_mapping={str(k): v for k, v in (body.fieldMapping or {}).items()},
                created_by=principal.user_id,
                is_demo=body.demo,
                region=body.region,
            )
        except InvalidFieldMapping:
            raise invalid_request("body.fieldMapping") from None
        await _journal(
            session,
            principal,
            OrganizationAction.SOURCE_CREATED,
            created.source_id,
            "webhook",
            demo=body.demo,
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


async def _create_github_source(
    body: GithubSourceBody, deps: "ApiDeps", principal: Principal
) -> Any:
    try:
        credentials = GithubCredentials.parse(
            {"organization": body.organization, "token": body.token.get_secret_value()}
        )
    except InvalidGithubCredentials as exc:
        raise invalid_request(f"body.github.{exc.field}") from None
    async with mutation(deps, principal.organization_id) as session:
        source_id = await insert_github_source(
            session,
            deps.cipher,
            principal.organization_id,
            name=body.name,
            credentials=credentials,
            created_by=principal.user_id,
        )
        await _journal(session, principal, OrganizationAction.SOURCE_CREATED, source_id, "github")
        source = present_source(await _source(session, principal.organization_id, source_id))
    return JSONResponse(status_code=201, content={"source": source})


@router.post("/sources/{id}/reconnect")
async def reconnect(
    source_id: Annotated[str, Path(alias="id")], request: Request, principal: CsrfPrincipal
) -> Any:
    wanted = parse_source_id(source_id)
    async with mutation(api_deps(request), principal.organization_id) as session:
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


async def _create_aws_source(body: AwsSourceBody, deps: "ApiDeps", principal: Principal) -> Any:
    try:
        credentials = AwsCredentials.parse(
            {
                "access_key_id": body.accessKeyId,
                "secret_access_key": body.secretAccessKey.get_secret_value(),
                "region": body.region,
            }
        )
    except InvalidAwsCredentials as exc:
        raise invalid_request(f"body.aws.{_AWS_FIELDS[exc.field]}") from None
    async with mutation(deps, principal.organization_id) as session:
        source_id = await insert_aws_source(
            session,
            deps.cipher,
            principal.organization_id,
            name=body.name,
            credentials=credentials,
            created_by=principal.user_id,
        )
        await _journal(session, principal, OrganizationAction.SOURCE_CREATED, source_id, "aws")
        source = present_source(await _source(session, principal.organization_id, source_id))
    return JSONResponse(status_code=201, content={"source": source})


def _validated[ModelT: BaseModel](model: type[ModelT], body: dict[str, Any]) -> ModelT:
    """Le corps validé par le schéma du service de la source, erreurs au format habituel."""
    try:
        return model.model_validate(body)
    except ValidationError as exc:
        errors = exc.errors(include_input=False, include_url=False, include_context=False)
        raise RequestValidationError(
            [{**error, "loc": ("body", *error["loc"])} for error in errors]
        ) from None


def _replacement(service: str, account: str, region: str | None, body: dict[str, Any]) -> Any:
    """Les nouvelles credentials, selon le service. Le reste de la source ne change pas."""
    if service == Service.GITHUB.value:
        github = _validated(GithubReplacement, body)
        try:
            return GithubCredentials.parse(
                {"organization": account, "token": github.token.get_secret_value()}
            )
        except InvalidGithubCredentials as exc:
            raise invalid_request(f"body.{exc.field}") from None
    keys = _validated(AwsReplacement, body)
    try:
        return AwsCredentials.parse(
            {
                "access_key_id": keys.accessKeyId,
                "secret_access_key": keys.secretAccessKey.get_secret_value(),
                "region": region,
            }
        )
    except InvalidAwsCredentials as exc:
        raise invalid_request(f"body.{_AWS_FIELDS[exc.field]}") from None


@router.put("/sources/{id}/credentials")
async def replace_credentials(
    source_id: Annotated[str, Path(alias="id")],
    body: Annotated[dict[str, Any], Body()],
    request: Request,
    principal: CsrfPrincipal,
) -> Any:
    """Remplace les credentials d'une source GitHub (`{token}`) ou AWS (`{accessKeyId,
    secretAccessKey}`) : révoquées, expirées, ou par précaution.

    Les nouvelles credentials sont chiffrées et écrasent les anciennes dans la même ligne ; la
    source repasse `syncing`, son erreur est effacée, et c'est le poller des agents qui les
    validera au prochain cycle (l'API n'appelle jamais la source). Pour AWS, l'identifiant de
    clé masqué affiché (`account`) suit la nouvelle clé ; la région ne change pas. Rien des
    credentials, anciennes ou nouvelles, n'apparaît dans la réponse, le journal ou les logs.
    Source absente, d'une autre organisation, désactivée, ou sans credentials à remplacer
    (webhook) : 404 identique. Le corps est validé APRÈS la recherche de la source, avec le
    schéma de son service.
    """
    wanted = parse_source_id(source_id)
    deps = api_deps(request)
    async with mutation(deps, principal.organization_id) as session:
        current = (
            await session.execute(
                select(Source.status, Source.account, Source.service, Source.region)
                .where(
                    Source.organization_id == principal.organization_id,
                    Source.id == wanted,
                    Source.enabled.is_(True),
                    Source.service.in_([Service.GITHUB.value, Service.AWS.value]),
                )
                .with_for_update()
            )
        ).one_or_none()
        if current is None:
            raise not_found()
        credentials = _replacement(current.service, current.account, current.region, body)
        values: dict[str, Any] = {
            "credentials_encrypted": deps.cipher.encrypt_credentials(credentials.to_json()),
            "status": SourceStatus.SYNCING.value,
            "error": None,
        }
        if isinstance(credentials, AwsCredentials):
            values["account"] = credentials.account_label
        await session.execute(
            update(Source)
            .where(Source.organization_id == principal.organization_id, Source.id == wanted)
            .values(**values)
        )
        await _journal(
            session,
            principal,
            OrganizationAction.SOURCE_CREDENTIALS_REPLACED,
            wanted,
            current.service,
            from_status=current.status,
        )
        return {"source": present_source(await _source(session, principal.organization_id, wanted))}


@router.post("/sources/{id}/rotate-secret")
async def rotate_secret(
    source_id: Annotated[str, Path(alias="id")], request: Request, principal: CsrfPrincipal
) -> Any:
    wanted = parse_source_id(source_id)
    deps = api_deps(request)
    async with mutation(deps, principal.organization_id) as session:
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
    demo: bool = False,
) -> None:
    metadata: dict[str, Any] = {}
    if service:
        metadata["service"] = service
    if demo:
        metadata["demo"] = True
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

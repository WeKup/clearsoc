"""Outils communs aux tests des agents (importable par nom, voir `pythonpath` du pyproject).

Les événements sont construits en OCSF, comme un connecteur les produirait : les tests ne
passent jamais par un raccourci que la production n'a pas. En base, ils entrent par
`ingest()`, et le Triage les lit sur le vrai flux Redis.
"""

import copy
import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import redis.asyncio as aioredis
from redis.exceptions import ConnectionError as RedisConnectionError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from clearsoc_connectors.ingest import SourceRef, ingest
from clearsoc_db.models import Alert, Base, Incident, Organization, Source
from clearsoc_db.tenancy import tenant_session
from clearsoc_queue.streams import STREAM_ALERTS_CLASSIFIED, Consumer, StreamMessage
from clearsoc_shared.ocsf import OcsfEvent, parse_ocsf

# Une nuit de démo : 2026-11-01, 03:00 UTC.
T0 = datetime(2026, 11, 1, 3, 0, tzinfo=UTC)
ATTACKER_IP = "185.220.101.34"

# Traite tout ce qui attend sur un flux ; renvoie le nombre de messages vus.
TriageRunner = Callable[[], Awaitable[int]]
AnalystRunner = Callable[[], Awaitable[int]]

_BASE: dict[str, Any] = {
    "class_uid": 0,
    "category_uid": 0,
    "activity_id": 99,
    "severity_id": 1,
    "time": T0.isoformat(),
    "message": "Événement reçu",
    "metadata": {"service": "webhook", "product": "Test"},
}


def _merge(base: dict[str, Any], extra: dict[str, Any]) -> dict[str, Any]:
    result = copy.deepcopy(base)
    for key, value in extra.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _merge(result[key], value)
        else:
            result[key] = value
    return result


def event(**fields: Any) -> OcsfEvent:
    """Un événement OCSF valide ; `fields` remplace ou complète les champs de base."""
    if isinstance(fields.get("time"), datetime):
        fields["time"] = fields["time"].isoformat()
    return parse_ocsf(_merge(_BASE, fields))


def secret_finding(**fields: Any) -> OcsfEvent:
    return event(
        **_merge(
            {
                "class_uid": 2004,
                "category_uid": 2,
                "activity_id": 1,
                "severity_id": 3,
                "message": "Clé d'accès détectée dans un commit",
                "resource": {"type": "repository", "name": "acme-corp/api-gateway", "uid": "R_1"},
                "finding": {"title": "AWS Access Key ID", "types": ["secret-exposed"]},
                "metadata": {"original_event_id": "secret-scanning-7"},
            },
            fields,
        )
    )


def vuln_finding(cvss: float | None, **fields: Any) -> OcsfEvent:
    finding: dict[str, Any] = {"title": "libwebp heap overflow", "cve_uids": ["CVE-2023-4863"]}
    if cvss is not None:
        finding["cvss_score"] = cvss
    return event(
        **_merge(
            {
                "class_uid": 2002,
                "category_uid": 2,
                "activity_id": 1,
                "severity_id": 5,
                "message": "Dépendance vulnérable",
                "resource": {"type": "package", "name": "libwebp", "uid": "pkg:libwebp@1.3.1"},
                "finding": finding,
            },
            fields,
        )
    )


def exposure_finding(**fields: Any) -> OcsfEvent:
    return event(
        **_merge(
            {
                "class_uid": 2003,
                "category_uid": 2,
                "activity_id": 1,
                "severity_id": 3,
                "message": "Bucket lisible publiquement",
                "resource": {"type": "bucket", "name": "acme-exports", "uid": "arn:bucket"},
                "finding": {"title": "Accès public", "types": ["public-exposure"]},
            },
            fields,
        )
    )


def auth_failure(
    ip: str = ATTACKER_IP, at: datetime = T0, *, original_id: str | None = None, **fields: Any
) -> OcsfEvent:
    return event(
        **_merge(
            {
                "class_uid": 3002,
                "category_uid": 3,
                "activity_id": 1,
                "status_id": 2,
                "severity_id": 2,
                "time": at.isoformat(),
                "message": "Échec d'authentification SSH",
                "actor": {"user": "root"},
                "src_endpoint": {"ip": ip},
                "metadata": {"original_event_id": original_id or uuid.uuid4().hex},
            },
            fields,
        )
    )


# --- Base -------------------------------------------------------------------------


async def create_org_with_source(
    sessions: async_sessionmaker[AsyncSession],
    label: str = "Acme",
    *,
    service: str = "aws",
    **source_values: Any,
) -> SourceRef:
    org_id = uuid.uuid4()
    async with tenant_session(sessions, org_id) as session:
        session.add(Organization(id=org_id, name=f"Org {label}"))
        await session.flush()
    return await add_source(sessions, org_id, service=service, **source_values)


async def add_source(
    sessions: async_sessionmaker[AsyncSession],
    org_id: uuid.UUID,
    *,
    service: str = "aws",
    **values: Any,
) -> SourceRef:
    async with tenant_session(sessions, org_id) as session:
        source = Source(
            organization_id=org_id,
            service=service,
            name=values.pop("name", f"Source {service}"),
            account="412958307716",
            status="online",
            **values,
        )
        session.add(source)
        await session.flush()
        return SourceRef(org_id, source.id)


async def ingest_event(
    sessions: async_sessionmaker[AsyncSession],
    redis: aioredis.Redis,
    source: SourceRef,
    ev: OcsfEvent,
    *,
    payload: dict[str, Any] | None = None,
) -> uuid.UUID:
    return await ingest(
        sessions,
        redis,
        source,
        payload=payload or {"test": True},
        event=ev,
        event_type="test.event",
    )


async def alerts_of(sessions: async_sessionmaker[AsyncSession], org_id: uuid.UUID) -> list[Alert]:
    async with tenant_session(sessions, org_id) as session:
        rows = await session.execute(select(Alert).order_by(Alert.occurred_at, Alert.created_at))
        return list(rows.scalars())


async def classified_messages(redis: aioredis.Redis) -> list[StreamMessage]:
    entries = await redis.xrange(STREAM_ALERTS_CLASSIFIED)
    return [StreamMessage.from_fields(fields) for _, fields in entries]


def minutes(n: float) -> timedelta:
    return timedelta(minutes=n)


def detection(ip: str = ATTACKER_IP, at: datetime = T0, **fields: Any) -> OcsfEvent:
    """Finding de détection jugé « High » par la source : alerte critique (R-SOURCE-HIGH)."""
    return event(
        **_merge(
            {
                "class_uid": 2004,
                "category_uid": 2,
                "activity_id": 1,
                "severity_id": 4,
                "time": at.isoformat(),
                "message": "Appel API depuis une adresse inhabituelle",
                "actor": {"user": "deploy-bot"},
                "src_endpoint": {"ip": ip},
                "finding": {"title": "Appel API anormal"},
                "metadata": {"original_event_id": uuid.uuid4().hex},
            },
            fields,
        )
    )


async def make_alert(
    triage: Any,
    sessions: async_sessionmaker[AsyncSession],
    redis: aioredis.Redis,
    source: SourceRef,
    ev: OcsfEvent,
) -> StreamMessage:
    """Fait passer un événement par ingest() puis par le Triage ; renvoie le message de l'alerte
    tel que l'Analyst le reçoit sur `alerts_classified`."""
    from clearsoc_queue.streams import Delivery

    raw_id = await ingest_event(sessions, redis, source, ev)
    message = StreamMessage(organization_id=source.organization_id, raw_event_id=raw_id)
    await triage.process(Delivery(message, "0-1", 1))
    async with tenant_session(sessions, source.organization_id) as session:
        alert_id = (
            await session.execute(select(Alert.id).where(Alert.raw_event_id == raw_id))
        ).scalar_one()
    return StreamMessage(
        organization_id=source.organization_id, raw_event_id=raw_id, alert_id=alert_id
    )


async def incidents_of(
    sessions: async_sessionmaker[AsyncSession], org_id: uuid.UUID
) -> list[Incident]:
    async with tenant_session(sessions, org_id) as session:
        rows = await session.execute(select(Incident).order_by(Incident.number))
        return list(rows.scalars())


async def rows_of(
    sessions: async_sessionmaker[AsyncSession], org_id: uuid.UUID, model: type[Base]
) -> list[Any]:
    async with tenant_session(sessions, org_id) as session:
        return list((await session.execute(select(model))).scalars())


async def drain(consumer: Consumer) -> int:
    total = 0
    while seen := await consumer.poll_once():
        total += seen
    return total


class CrashBeforeDoneMarker:
    """Client Redis qui « meurt » au moment de poser le marqueur « traité » (limite de 2.4)."""

    def __init__(self, redis: aioredis.Redis) -> None:
        self._redis = redis
        self.crashes = 0

    def __getattr__(self, name: str) -> Any:
        return getattr(self._redis, name)

    async def set(self, key: str, *args: Any, **kwargs: Any) -> Any:
        if key.startswith("idem:done:"):
            self.crashes += 1
            raise RedisConnectionError("crash simulé avant le marqueur")
        return await self._redis.set(key, *args, **kwargs)

"""`ingest()` : écriture sous RLS, puis publication d'identifiants seulement."""

import uuid
from datetime import UTC, datetime, timedelta

import pytest
import redis.asyncio as aioredis
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from clearsoc_connectors.ingest import SourceRef, ingest
from clearsoc_connectors.webhook import FieldMapping, normalize_webhook
from clearsoc_db.models import RawEvent, Source
from clearsoc_db.tenancy import tenant_session
from clearsoc_shared.enums import IncidentOrigin
from clearsoc_shared.ocsf import OcsfValidationError
from connectors_support import create_organization

pytestmark = pytest.mark.docker

Sessions = async_sessionmaker[AsyncSession]
EVENT = normalize_webhook({}, FieldMapping(), datetime(2027, 1, 15, tzinfo=UTC))


async def _source(sessions: Sessions) -> SourceRef:
    org_id = await create_organization(sessions)
    source_id = uuid.uuid4()
    async with tenant_session(sessions, org_id) as session:
        session.add(
            Source(id=source_id, organization_id=org_id, service="webhook", name="n", account="a")
        )
    return SourceRef(org_id, source_id)


async def test_ingest_writes_then_publishes_identifiers(
    seed_sessions: Sessions, agent_sessions: Sessions, redis: aioredis.Redis
) -> None:
    source = await _source(seed_sessions)
    raw_id = await ingest(
        agent_sessions,
        redis,
        source,
        payload={"k": "v"},
        event=EVENT,
        event_type="webhook.event",
        origin=IncidentOrigin.BACKFILL,
        received_at=datetime(2027, 1, 15, 0, 5, tzinfo=UTC),
    )
    async with tenant_session(agent_sessions, source.organization_id) as session:
        row = await session.get(RawEvent, raw_id)
    assert row is not None
    assert (row.payload, row.origin, row.event_type) == ({"k": "v"}, "backfill", "webhook.event")
    assert row.normalized == EVENT.to_json_dict()
    [(_, fields)] = await redis.xrange("raw_events")
    assert fields == {
        "schema_version": "1",
        "organization_id": str(source.organization_id),
        "raw_event_id": str(raw_id),
    }


async def test_source_of_another_organization_cannot_be_written_to(
    seed_sessions: Sessions, agent_sessions: Sessions, redis: aioredis.Redis
) -> None:
    """Une organisation mal associée à une source : la clé étrangère composite refuse."""
    source_a = await _source(seed_sessions)
    source_b = await _source(seed_sessions)
    forged = SourceRef(source_a.organization_id, source_b.source_id)
    with pytest.raises(IntegrityError):
        await ingest(
            agent_sessions, redis, forged, payload={}, event=EVENT, event_type="webhook.event"
        )
    assert await redis.xlen("raw_events") == 0
    async with tenant_session(agent_sessions, source_b.organization_id) as session:
        assert (await session.execute(select(RawEvent))).first() is None


@pytest.mark.parametrize(
    "payload",
    [
        {"a": "\x00"},
        {"a": "\ud800"},
        {"n": {"n": {"n": {"n": {"n": {"n": {"n": 1}}}}}}},
        {f"k{i}": i for i in range(65)},
    ],
)
async def test_unbounded_payload_is_refused_before_writing(
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    payload: dict[str, object],
) -> None:
    source = await _source(seed_sessions)
    with pytest.raises(OcsfValidationError):
        await ingest(
            agent_sessions, redis, source, payload=payload, event=EVENT, event_type="webhook.event"
        )
    assert await redis.xlen("raw_events") == 0


async def test_publish_failure_keeps_the_event_for_replay(
    seed_sessions: Sessions, agent_sessions: Sessions, caplog: pytest.LogCaptureFixture
) -> None:
    source = await _source(seed_sessions)
    unreachable = aioredis.Redis(host="127.0.0.1", port=1, socket_connect_timeout=0.2)
    raw_id = await ingest(
        agent_sessions, unreachable, source, payload={}, event=EVENT, event_type="webhook.event"
    )
    await unreachable.aclose()
    async with tenant_session(agent_sessions, source.organization_id) as session:
        assert await session.get(RawEvent, raw_id) is not None
    assert "clearsoc_queue.replay" in caplog.text


async def test_an_event_dated_in_the_future_is_stored_at_the_reception_time(
    seed_sessions: Sessions, agent_sessions: Sessions, redis: aioredis.Redis
) -> None:
    """L'heure vient de l'expéditeur : une date lointaine ne sort pas l'événement du présent."""
    source = await _source(seed_sessions)
    received = datetime(2027, 1, 15, 3, 0, tzinfo=UTC)
    future = EVENT.model_copy(update={"time": received + timedelta(days=30)})
    raw_id = await ingest(
        agent_sessions,
        redis,
        source,
        payload={"k": "v"},
        event=future,
        event_type="webhook.event",
        received_at=received,
    )
    async with tenant_session(agent_sessions, source.organization_id) as session:
        row = await session.get(RawEvent, raw_id)
    assert row is not None
    assert row.normalized["time"] == "2027-01-15T03:00:00Z"
    assert row.payload == {"k": "v"}  # le brut reste tel que reçu

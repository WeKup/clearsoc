"""Pipeline du Triage : classification → suppression → émission, et messages refusés."""

import uuid

import pytest
import redis.asyncio as aioredis
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from agents_support import (
    T0,
    TriageRunner,
    alerts_of,
    auth_failure,
    classified_messages,
    create_org_with_source,
    event,
    ingest_event,
    secret_finding,
    vuln_finding,
)
from clearsoc_agents.rules import Classification
from clearsoc_agents.triage import TriageAgent
from clearsoc_db.models import RawEvent
from clearsoc_db.tenancy import tenant_session
from clearsoc_queue.streams import (
    STREAM_ALERTS_CLASSIFIED,
    STREAM_RAW_EVENTS,
    StreamMessage,
    dead_letter_stream,
    publish,
)
from clearsoc_shared.ocsf import OcsfEvent

pytestmark = pytest.mark.docker

DEAD = dead_letter_stream(STREAM_RAW_EVENTS)


async def test_classified_alert_is_written_and_published(
    seed_sessions: async_sessionmaker[AsyncSession],
    agent_sessions: async_sessionmaker[AsyncSession],
    redis: aioredis.Redis,
    run_triage: TriageRunner,
) -> None:
    source = await create_org_with_source(seed_sessions)
    raw_id = await ingest_event(agent_sessions, redis, source, secret_finding())
    await run_triage()

    [alert] = await alerts_of(agent_sessions, source.organization_id)
    assert alert.source_id == source.source_id
    assert alert.raw_event_id == raw_id
    assert alert.severity == "critical"
    assert alert.rule_ids == ["R-SECRET-EXPOSED"]
    assert alert.title == "AWS Access Key ID"
    assert alert.description == "Clé d'accès détectée dans un commit"
    assert alert.occurred_at == T0
    assert alert.event_count == 1
    assert alert.suppressed_by is None
    assert alert.event_type == "test.event"
    [message] = await classified_messages(redis)
    assert message == StreamMessage(
        organization_id=source.organization_id, raw_event_id=raw_id, alert_id=alert.id
    )


async def test_event_matching_no_rule_is_an_info_alert(
    seed_sessions: async_sessionmaker[AsyncSession],
    agent_sessions: async_sessionmaker[AsyncSession],
    redis: aioredis.Redis,
    run_triage: TriageRunner,
) -> None:
    source = await create_org_with_source(seed_sessions)
    await ingest_event(agent_sessions, redis, source, vuln_finding(4.3))
    await run_triage()

    [alert] = await alerts_of(agent_sessions, source.organization_id)
    assert alert.severity == "info"
    assert alert.rule_ids == []
    assert len(await classified_messages(redis)) == 1


async def test_isolated_auth_failure_is_counted_but_not_alerted(
    seed_sessions: async_sessionmaker[AsyncSession],
    agent_sessions: async_sessionmaker[AsyncSession],
    redis: aioredis.Redis,
    run_triage: TriageRunner,
) -> None:
    source = await create_org_with_source(seed_sessions)
    await ingest_event(agent_sessions, redis, source, auth_failure())
    assert await run_triage() == 1

    assert await alerts_of(agent_sessions, source.organization_id) == []
    assert await redis.xlen(STREAM_ALERTS_CLASSIFIED) == 0
    assert await redis.xlen(DEAD) == 0


async def test_auth_failure_with_another_rule_is_alerted_normally(
    seed_sessions: async_sessionmaker[AsyncSession],
    agent_sessions: async_sessionmaker[AsyncSession],
    redis: aioredis.Redis,
    run_triage: TriageRunner,
) -> None:
    source = await create_org_with_source(seed_sessions)
    await ingest_event(agent_sessions, redis, source, auth_failure(severity_id=5))
    await run_triage()

    [alert] = await alerts_of(agent_sessions, source.organization_id)
    assert alert.rule_ids == ["R-SOURCE-HIGH"]


async def test_suppressed_alert_is_kept_but_not_published(
    seed_sessions: async_sessionmaker[AsyncSession],
    agent_sessions: async_sessionmaker[AsyncSession],
    redis: aioredis.Redis,
) -> None:
    """L'étape de suppression existe : une règle (phase 2) renseigne `suppressed_by`."""
    rule_id = uuid.uuid4()
    seen: list[tuple[uuid.UUID, OcsfEvent, Classification]] = []

    async def suppress_secrets(
        org: uuid.UUID, ev: OcsfEvent, classification: Classification
    ) -> uuid.UUID | None:
        seen.append((org, ev, classification))
        return rule_id

    agent = TriageAgent(agent_sessions, redis, suppressor=suppress_secrets)
    consumer = agent.consumer(redis, "c", min_idle_ms=0)
    await consumer.setup()
    source = await create_org_with_source(seed_sessions)
    await ingest_event(agent_sessions, redis, source, secret_finding())
    await consumer.poll_once()

    [alert] = await alerts_of(agent_sessions, source.organization_id)
    assert alert.suppressed_by == rule_id
    assert alert.severity == "critical"  # la classification n'est pas modifiée
    assert await redis.xlen(STREAM_ALERTS_CLASSIFIED) == 0
    # Le suppresseur reçoit l'organisation et la classification déjà faite.
    [(org, _, classification)] = seen
    assert org == source.organization_id
    assert classification.rule_ids == ("R-SECRET-EXPOSED",)


async def test_unknown_raw_event_goes_to_dead_letter(
    redis: aioredis.Redis, run_triage: TriageRunner
) -> None:
    await publish(
        redis,
        STREAM_RAW_EVENTS,
        StreamMessage(organization_id=uuid.uuid4(), raw_event_id=uuid.uuid4()),
    )
    await run_triage()
    [(_, entry)] = await redis.xrange(DEAD)
    assert "introuvable" in entry["reason"]


async def test_raw_event_of_another_organization_is_not_readable(
    seed_sessions: async_sessionmaker[AsyncSession],
    agent_sessions: async_sessionmaker[AsyncSession],
    redis: aioredis.Redis,
    run_triage: TriageRunner,
) -> None:
    """Un message qui associe l'événement de A à l'organisation B : la RLS le cache, rien n'est
    créé ni chez A ni chez B."""
    source_a = await create_org_with_source(seed_sessions, "A")
    source_b = await create_org_with_source(seed_sessions, "B")
    raw_a = await ingest_event(agent_sessions, redis, source_a, secret_finding())
    # On retire le message légitime de A : seul reste le message forgé.
    await redis.xdel(STREAM_RAW_EVENTS, *[i for i, _ in await redis.xrange(STREAM_RAW_EVENTS)])
    await publish(
        redis,
        STREAM_RAW_EVENTS,
        StreamMessage(organization_id=source_b.organization_id, raw_event_id=raw_a),
    )
    await run_triage()

    assert await alerts_of(agent_sessions, source_a.organization_id) == []
    assert await alerts_of(agent_sessions, source_b.organization_id) == []
    assert await redis.xlen(DEAD) == 1


async def test_alert_message_on_the_raw_stream_goes_to_dead_letter(
    redis: aioredis.Redis, run_triage: TriageRunner
) -> None:
    await publish(
        redis,
        STREAM_RAW_EVENTS,
        StreamMessage(
            organization_id=uuid.uuid4(), raw_event_id=uuid.uuid4(), alert_id=uuid.uuid4()
        ),
    )
    await run_triage()
    assert await redis.xlen(DEAD) == 1


async def test_invalid_stored_event_goes_to_dead_letter_without_its_content(
    seed_sessions: async_sessionmaker[AsyncSession],
    agent_sessions: async_sessionmaker[AsyncSession],
    redis: aioredis.Redis,
    run_triage: TriageRunner,
) -> None:
    """Un `normalized` invalide (écrit hors de `ingest()`) part en dead letter dès la première
    tentative, et la raison ne recopie pas la valeur fautive."""
    source = await create_org_with_source(seed_sessions)
    raw_id = uuid.uuid4()
    async with tenant_session(agent_sessions, source.organization_id) as session:
        session.add(
            RawEvent(
                id=raw_id,
                organization_id=source.organization_id,
                source_id=source.source_id,
                event_type="test.event",
                payload={},
                normalized={**event().to_json_dict(), "severity_id": "AKIAIOSFODNN7EXAMPLE"},
            )
        )
    await publish(
        redis,
        STREAM_RAW_EVENTS,
        StreamMessage(organization_id=source.organization_id, raw_event_id=raw_id),
    )
    await run_triage()

    [(_, entry)] = await redis.xrange(DEAD)
    assert entry["deliveries"] == "1"
    assert "AKIA" not in entry["reason"]
    assert await alerts_of(agent_sessions, source.organization_id) == []

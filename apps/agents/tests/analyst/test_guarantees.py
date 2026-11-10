"""Garanties de l'Analyst, écrites AVANT son code.

1. La corrélation ne fusionne jamais deux organisations, avec la RLS (rôle applicatif) ET
   sans elle (superuser) : le code filtre lui-même l'organisation, la base n'est qu'une
   seconde barrière.
2. Un incident résolu n'est jamais rouvert par une nouvelle alerte (D-28).
3. Des créations concurrentes ne produisent aucun doublon de numéro (D-5), et des alertes
   corrélées traitées en même temps n'ouvrent qu'un incident.
4. Un message traité deux fois (crash avant le marqueur, 2.4) ne crée qu'un incident.
"""

import asyncio
from datetime import timedelta

import pytest
import redis.asyncio as aioredis
from redis.exceptions import ConnectionError as RedisConnectionError
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from agents_support import (
    T0,
    CrashBeforeDoneMarker,
    create_org_with_source,
    detection,
    drain,
    incidents_of,
    make_alert,
    rows_of,
)
from clearsoc_agents.analyst import AnalystAgent
from clearsoc_agents.triage import TriageAgent
from clearsoc_db.audit import verify_activity_journal
from clearsoc_db.models import (
    Incident,
    IncidentActivity,
    IncidentAlert,
    IncidentEntity,
    IncidentTimelineEvent,
)
from clearsoc_db.tenancy import tenant_session
from clearsoc_queue.streams import STREAM_ALERTS_CLASSIFIED, Delivery, publish

pytestmark = pytest.mark.docker

Sessions = async_sessionmaker[AsyncSession]
minute = timedelta(minutes=1)


def _delivery(message: object, n: int = 1) -> Delivery:
    return Delivery(message, f"{n}-0", 1)  # type: ignore[arg-type]


# --- 1. Organisations ------------------------------------------------------------------


@pytest.mark.parametrize("barrier", ["rls", "code"])
async def test_correlation_never_merges_two_organizations(
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    admin_sessions: Sessions,
    redis: aioredis.Redis,
    triage: TriageAgent,
    barrier: str,
) -> None:
    """Même IP, même minute, deux organisations : deux incidents, un dans chacune.

    `rls` : l'Analyst tourne avec le rôle applicatif (RLS active).
    `code` : il tourne en superuser, sans RLS : seul le filtre du code protège.
    """
    analyst = AnalystAgent(agent_sessions if barrier == "rls" else admin_sessions, redis)
    source_a = await create_org_with_source(seed_sessions, "A")
    source_b = await create_org_with_source(seed_sessions, "B")
    alert_a = await make_alert(triage, agent_sessions, redis, source_a, detection(at=T0))
    alert_b = await make_alert(triage, agent_sessions, redis, source_b, detection(at=T0 + minute))

    await analyst.process(_delivery(alert_a))
    await analyst.process(_delivery(alert_b, 2))

    [incident_a] = await incidents_of(agent_sessions, source_a.organization_id)
    [incident_b] = await incidents_of(agent_sessions, source_b.organization_id)
    assert incident_a.id != incident_b.id
    assert incident_a.alert_count == incident_b.alert_count == 1
    # Chaque organisation numérote à partir de 1000 : rien ne fuit de l'une à l'autre.
    assert incident_a.number == incident_b.number == 1000
    links_a = await rows_of(agent_sessions, source_a.organization_id, IncidentAlert)
    assert [link.alert_id for link in links_a] == [alert_a.alert_id]


# --- 2. Pas de réouverture (D-28) ------------------------------------------------------


async def test_resolved_incident_is_never_reopened(
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    triage: TriageAgent,
    analyst: AnalystAgent,
) -> None:
    source = await create_org_with_source(seed_sessions)
    first = await make_alert(triage, agent_sessions, redis, source, detection(at=T0))
    await analyst.process(_delivery(first))
    [resolved] = await incidents_of(agent_sessions, source.organization_id)
    async with tenant_session(seed_sessions, source.organization_id) as session:
        await session.execute(
            update(Incident).where(Incident.id == resolved.id).values(status="resolved")
        )

    # Même IP, deux minutes plus tard : en pleine fenêtre de corrélation.
    second = await make_alert(triage, agent_sessions, redis, source, detection(at=T0 + 2 * minute))
    await analyst.process(_delivery(second, 2))

    old, new = await incidents_of(agent_sessions, source.organization_id)
    assert old.id == resolved.id
    assert (old.status, old.alert_count) == ("resolved", 1)
    assert (new.status, new.alert_count) == ("open", 1)
    assert new.number == old.number + 1


# --- 3. Concurrence ----------------------------------------------------------------------


async def test_concurrent_creations_never_duplicate_an_identifier(
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    triage: TriageAgent,
    analyst: AnalystAgent,
) -> None:
    """20 alertes sans lien entre elles (20 IP), traitées toutes en même temps."""
    source = await create_org_with_source(seed_sessions)
    messages = [
        await make_alert(
            triage, agent_sessions, redis, source, detection(ip=f"185.220.101.{n}", at=T0)
        )
        for n in range(1, 21)
    ]
    await asyncio.gather(*(analyst.process(_delivery(m, i)) for i, m in enumerate(messages)))

    incidents = await incidents_of(agent_sessions, source.organization_id)
    numbers = sorted(i.number for i in incidents)
    assert numbers == list(range(1000, 1020))
    assert len({i.public_id for i in incidents}) == 20
    async with tenant_session(agent_sessions, source.organization_id) as session:
        assert await verify_activity_journal(session) == []


async def test_concurrent_correlated_alerts_open_a_single_incident(
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    triage: TriageAgent,
    analyst: AnalystAgent,
) -> None:
    """10 alertes de la même IP traitées en même temps : un seul incident, 10 alertes."""
    source = await create_org_with_source(seed_sessions)
    messages = [
        await make_alert(triage, agent_sessions, redis, source, detection(at=T0 + n * minute))
        for n in range(10)
    ]
    await asyncio.gather(*(analyst.process(_delivery(m, i)) for i, m in enumerate(messages)))

    [incident] = await incidents_of(agent_sessions, source.organization_id)
    assert incident.alert_count == 10
    assert len(await rows_of(agent_sessions, source.organization_id, IncidentAlert)) == 10
    timeline = await rows_of(agent_sessions, source.organization_id, IncidentTimelineEvent)
    assert len(timeline) == 10
    assert sum(t.is_trigger for t in timeline) == 1


# --- 4. Idempotence ----------------------------------------------------------------------


async def _counts(sessions: Sessions, org: object) -> dict[str, int]:
    counts = {}
    async with tenant_session(sessions, org) as session:  # type: ignore[arg-type]
        for model in (Incident, IncidentAlert, IncidentTimelineEvent, IncidentEntity):
            counts[model.__tablename__] = (
                await session.execute(select(func.count()).select_from(model))
            ).scalar_one()
        counts["created"] = (
            await session.execute(
                select(func.count())
                .select_from(IncidentActivity)
                .where(IncidentActivity.action == "created")
            )
        ).scalar_one()
    return counts


async def test_message_processed_twice_creates_a_single_incident(
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    triage: TriageAgent,
    analyst: AnalystAgent,
) -> None:
    """Crash simulé APRÈS le traitement, AVANT le marqueur : le message est repris par un
    autre consumer et traité une seconde fois. Rien n'est créé en double."""
    source = await create_org_with_source(seed_sessions)
    message = await make_alert(triage, agent_sessions, redis, source, detection())
    await redis.delete(STREAM_ALERTS_CLASSIFIED)  # on publie nous-mêmes, une seule fois
    crashing = CrashBeforeDoneMarker(redis)
    first = analyst.consumer(crashing, "meurt", min_idle_ms=0)  # type: ignore[arg-type]
    await first.setup()
    await publish(redis, STREAM_ALERTS_CLASSIFIED, message)

    with pytest.raises(RedisConnectionError):
        await first.poll_once()
    assert crashing.crashes == 1
    second = analyst.consumer(redis, "reprise", min_idle_ms=0)
    assert await drain(second) == 1

    assert await _counts(agent_sessions, source.organization_id) == {
        "incidents": 1,
        "incident_alerts": 1,
        "incident_timeline": 1,
        "incident_entities": 2,  # acteur et IP
        "created": 1,
    }


async def test_processing_the_same_alert_many_times_changes_nothing(
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    triage: TriageAgent,
    analyst: AnalystAgent,
) -> None:
    source = await create_org_with_source(seed_sessions)
    message = await make_alert(triage, agent_sessions, redis, source, detection())
    await analyst.process(_delivery(message))
    before = await _counts(agent_sessions, source.organization_id)
    [incident] = await incidents_of(agent_sessions, source.organization_id)

    for n in range(5):
        await analyst.process(_delivery(message, n + 2))

    assert await _counts(agent_sessions, source.organization_id) == before
    [again] = await incidents_of(agent_sessions, source.organization_id)
    assert again.alert_count == incident.alert_count == 1
    assert again.last_seen == incident.last_seen

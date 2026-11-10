"""Isolation entre organisations dans le Triage (I-8, D-3). Écrits AVANT le code.

La formule de la spec, `hash(source_ip, event_type, timestamp/5 min)`, et un compteur de
brute force par IP seule mélangeraient deux clients : l'alerte de l'un absorberait celle de
l'autre, et des échecs chez A feraient déclencher une alerte chez B (ce qui révèlerait
à B l'activité de A). Ici, la même IP chez deux organisations donne deux alertes, et les
compteurs ne se mélangent jamais.
"""

import uuid

import pytest
import redis.asyncio as aioredis
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from agents_support import (
    ATTACKER_IP,
    T0,
    TriageRunner,
    alerts_of,
    auth_failure,
    classified_messages,
    create_org_with_source,
    event,
    ingest_event,
    minutes,
)
from clearsoc_agents.triage import dedupe_hash
from clearsoc_shared.ocsf import OcsfEvent

pytestmark = pytest.mark.docker


def _scan(at_minute: float = 0) -> OcsfEvent:
    return event(
        class_uid=4001,
        category_uid=4,
        activity_id=6,
        severity_id=4,
        time=T0 + minutes(at_minute),
        message="Scan de ports",
        src_endpoint={"ip": ATTACKER_IP},
    )


def test_dedupe_hash_depends_on_the_organization_and_the_source() -> None:
    ev = _scan()
    org_a, org_b, source = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    assert dedupe_hash(org_a, source, ev) != dedupe_hash(org_b, source, ev)
    assert dedupe_hash(org_a, source, ev) != dedupe_hash(org_a, uuid.uuid4(), ev)


async def test_same_ip_in_two_organizations_gives_two_alerts(
    seed_sessions: async_sessionmaker[AsyncSession],
    agent_sessions: async_sessionmaker[AsyncSession],
    redis: aioredis.Redis,
    run_triage: TriageRunner,
) -> None:
    source_a = await create_org_with_source(seed_sessions, "A")
    source_b = await create_org_with_source(seed_sessions, "B")

    await ingest_event(agent_sessions, redis, source_a, _scan(0))
    await ingest_event(agent_sessions, redis, source_b, _scan(1))
    await run_triage()

    alerts_a = await alerts_of(agent_sessions, source_a.organization_id)
    alerts_b = await alerts_of(agent_sessions, source_b.organization_id)
    assert len(alerts_a) == len(alerts_b) == 1
    assert alerts_a[0].organization_id == source_a.organization_id
    assert alerts_b[0].organization_id == source_b.organization_id
    published = {m.organization_id for m in await classified_messages(redis)}
    assert published == {source_a.organization_id, source_b.organization_id}


async def test_bruteforce_counters_never_mix_organizations(
    seed_sessions: async_sessionmaker[AsyncSession],
    agent_sessions: async_sessionmaker[AsyncSession],
    redis: aioredis.Redis,
    run_triage: TriageRunner,
) -> None:
    """6 échecs chez A + 6 chez B depuis la même IP : 12 au total, mais 6 par organisation.
    Aucune des deux n'atteint le seuil (plus de 10) : aucune alerte."""
    source_a = await create_org_with_source(seed_sessions, "A")
    source_b = await create_org_with_source(seed_sessions, "B")
    for n in range(6):
        await ingest_event(agent_sessions, redis, source_a, auth_failure(at=T0 + minutes(n * 0.2)))
        await ingest_event(agent_sessions, redis, source_b, auth_failure(at=T0 + minutes(n * 0.2)))
    await run_triage()

    assert await alerts_of(agent_sessions, source_a.organization_id) == []
    assert await alerts_of(agent_sessions, source_b.organization_id) == []


async def test_bruteforce_in_one_organization_is_invisible_to_the_other(
    seed_sessions: async_sessionmaker[AsyncSession],
    agent_sessions: async_sessionmaker[AsyncSession],
    redis: aioredis.Redis,
    run_triage: TriageRunner,
) -> None:
    """11 échecs chez A : une alerte chez A. Puis 1 échec chez B : rien chez B."""
    source_a = await create_org_with_source(seed_sessions, "A")
    source_b = await create_org_with_source(seed_sessions, "B")
    for n in range(11):
        await ingest_event(agent_sessions, redis, source_a, auth_failure(at=T0 + minutes(n * 0.1)))
    await ingest_event(agent_sessions, redis, source_b, auth_failure(at=T0 + minutes(1.2)))
    await run_triage()

    [alert_a] = await alerts_of(agent_sessions, source_a.organization_id)
    assert alert_a.rule_ids == ["R-BRUTEFORCE"]
    assert alert_a.event_count == 11
    assert await alerts_of(agent_sessions, source_b.organization_id) == []

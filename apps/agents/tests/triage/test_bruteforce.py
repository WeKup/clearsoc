"""R-BRUTEFORCE de bout en bout : compteur Redis (fenêtre glissante) puis alerte agrégée.

Le comptage se fait AVANT la dédup (D-3) : sans cela, les échecs d'une même IP se
dédupliqueraient entre eux et le seuil ne serait jamais atteint (I-8).
"""

import uuid
from datetime import timedelta

import pytest
import redis.asyncio as aioredis
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from agents_support import (
    ATTACKER_IP,
    T0,
    TriageRunner,
    add_source,
    alerts_of,
    auth_failure,
    classified_messages,
    create_org_with_source,
    ingest_event,
)
from clearsoc_agents.triage import AuthFailureCounter

pytestmark = pytest.mark.docker

ms = timedelta(milliseconds=1)
s = timedelta(seconds=1)


async def test_window_includes_exactly_five_minutes(redis: aioredis.Redis) -> None:
    counter = AuthFailureCounter(redis)
    org = uuid.uuid4()
    assert await counter.record(org, ATTACKER_IP, "first", T0) == 1
    # 5 minutes pile après : le premier est encore dans la fenêtre.
    assert await counter.record(org, ATTACKER_IP, "edge", T0 + 300 * s) == 2
    # 1 ms de plus : le premier en sort.
    assert await counter.record(org, ATTACKER_IP, "after", T0 + 300 * s + ms) == 2


async def test_same_event_counted_twice_counts_once(redis: aioredis.Redis) -> None:
    counter = AuthFailureCounter(redis)
    org = uuid.uuid4()
    for _ in range(5):
        assert await counter.record(org, ATTACKER_IP, "même-événement", T0) == 1


async def test_counter_keys_expire_and_stay_bounded(redis: aioredis.Redis) -> None:
    """Des IP inventées par milliers ne laissent que des clés qui expirent, de taille bornée."""
    counter = AuthFailureCounter(redis, max_entries=50)
    org = uuid.uuid4()
    for n in range(200):
        await counter.record(org, ATTACKER_IP, f"e{n}", T0 + n * ms)
    for n in range(100):
        await counter.record(org, f"198.51.100.{n % 250}", f"x{n}", T0)
    key = AuthFailureCounter.key(org, ATTACKER_IP)
    assert await redis.zcard(key) == 50
    keys = [k async for k in redis.scan_iter("triage:authfail:*")]
    assert keys
    for k in keys:
        assert 0 < await redis.pttl(k) <= 600_000


async def test_eleventh_failure_creates_one_aggregated_alert_with_the_exact_count(
    seed_sessions: async_sessionmaker[AsyncSession],
    agent_sessions: async_sessionmaker[AsyncSession],
    redis: aioredis.Redis,
    run_triage: TriageRunner,
) -> None:
    source = await create_org_with_source(seed_sessions)
    for n in range(15):
        await ingest_event(agent_sessions, redis, source, auth_failure(at=T0 + n * 10 * s))
    await run_triage()

    [alert] = await alerts_of(agent_sessions, source.organization_id)
    assert alert.rule_ids == ["R-BRUTEFORCE"]
    assert alert.severity == "warning"
    assert str(alert.source_ip) == ATTACKER_IP
    assert alert.event_count == 15
    assert alert.occurred_at == T0 + 100 * s  # le 11ᵉ, celui qui franchit le seuil
    assert alert.last_occurred_at == T0 + 140 * s
    # Publiée une seule fois, par l'événement qui l'a créée.
    assert [m.alert_id for m in await classified_messages(redis)] == [alert.id]


async def test_ten_failures_create_nothing(
    seed_sessions: async_sessionmaker[AsyncSession],
    agent_sessions: async_sessionmaker[AsyncSession],
    redis: aioredis.Redis,
    run_triage: TriageRunner,
) -> None:
    source = await create_org_with_source(seed_sessions)
    for n in range(10):
        await ingest_event(agent_sessions, redis, source, auth_failure(at=T0 + n * s))
    await run_triage()

    assert await alerts_of(agent_sessions, source.organization_id) == []
    assert await classified_messages(redis) == []


async def test_failures_spread_over_more_than_five_minutes_create_nothing(
    seed_sessions: async_sessionmaker[AsyncSession],
    agent_sessions: async_sessionmaker[AsyncSession],
    redis: aioredis.Redis,
    run_triage: TriageRunner,
) -> None:
    source = await create_org_with_source(seed_sessions)
    for n in range(11):  # 11 échecs étalés sur 5 min 10 s
        await ingest_event(agent_sessions, redis, source, auth_failure(at=T0 + n * 31 * s))
    await run_triage()
    assert await alerts_of(agent_sessions, source.organization_id) == []


async def test_one_alert_per_five_minute_slice(
    seed_sessions: async_sessionmaker[AsyncSession],
    agent_sessions: async_sessionmaker[AsyncSession],
    redis: aioredis.Redis,
    run_triage: TriageRunner,
) -> None:
    """Une attaque qui dure : une alerte par tranche de 5 minutes, que l'Analyst réunira."""
    source = await create_org_with_source(seed_sessions)
    start = T0 + 3 * 60 * s  # 03:03:00
    for n in range(25):  # un échec toutes les 6 s, jusqu'à 03:05:24
        await ingest_event(agent_sessions, redis, source, auth_failure(at=start + n * 6 * s))
    await run_triage()

    first, second = await alerts_of(agent_sessions, source.organization_id)
    assert first.occurred_at == start + 60 * s  # 11ᵉ échec, 03:04:00
    assert first.event_count == 20  # 03:03:00 → 03:04:54
    assert second.occurred_at == T0 + 5 * 60 * s  # 03:05:00
    assert second.event_count == 25  # toute la fenêtre glissante à 03:05:24


async def test_failures_from_several_sources_of_one_organization_add_up(
    seed_sessions: async_sessionmaker[AsyncSession],
    agent_sessions: async_sessionmaker[AsyncSession],
    redis: aioredis.Redis,
    run_triage: TriageRunner,
) -> None:
    """Le compteur porte sur (organisation, IP), toutes sources confondues (D-3)."""
    source = await create_org_with_source(seed_sessions)
    other = await add_source(seed_sessions, source.organization_id, service="github")
    for n in range(11):
        await ingest_event(
            agent_sessions, redis, source if n % 2 else other, auth_failure(at=T0 + n * s)
        )
    await run_triage()

    [alert] = await alerts_of(agent_sessions, source.organization_id)
    assert alert.event_count == 11


async def test_reread_page_does_not_inflate_the_count(
    seed_sessions: async_sessionmaker[AsyncSession],
    agent_sessions: async_sessionmaker[AsyncSession],
    redis: aioredis.Redis,
    run_triage: TriageRunner,
) -> None:
    """Un backfill qui relit une page ingère deux fois le même échec (même id d'origine) :
    il ne compte qu'une fois. 6 échecs relus = 6, pas 12."""
    source = await create_org_with_source(seed_sessions)
    for _ in range(2):
        for n in range(6):
            ev = auth_failure(at=T0 + n * s, original_id=f"login-{n}")
            await ingest_event(agent_sessions, redis, source, ev)
    await run_triage()
    assert await alerts_of(agent_sessions, source.organization_id) == []

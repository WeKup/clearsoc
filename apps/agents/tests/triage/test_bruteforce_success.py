"""R-BRUTEFORCE-SUCCESS de bout en bout : vrai compteur Redis par (organisation, IP).

Une connexion réussie est critique si, sur les 5 minutes qui la précèdent (bornes incluses),
la même IP a fait plus de 10 échecs dans la MÊME organisation. Le compteur est celui de
R-BRUTEFORCE ; une connexion réussie le lit sans l'alimenter.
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
    alerts_of,
    auth_failure,
    create_org_with_source,
    ingest_event,
)
from clearsoc_agents.triage import AuthFailureCounter
from clearsoc_connectors.ingest import SourceRef

pytestmark = pytest.mark.docker

s = timedelta(seconds=1)
ms = timedelta(milliseconds=1)
Sessions = async_sessionmaker[AsyncSession]


async def _failures(
    sessions: Sessions, redis: aioredis.Redis, source: SourceRef, n: int, ip: str = ATTACKER_IP
) -> None:
    for i in range(n):
        await ingest_event(sessions, redis, source, auth_failure(ip=ip, at=T0 + i * s))


async def _success_alert(
    sessions: Sessions,
    redis: aioredis.Redis,
    run_triage: TriageRunner,
    source: SourceRef,
    *,
    at: object,
    ip: str = ATTACKER_IP,
) -> list[str]:
    await ingest_event(
        sessions,
        redis,
        source,
        auth_failure(ip=ip, at=at, status_id=1, severity_id=1, actor={"user": "deploy"}),  # type: ignore[arg-type]
    )
    await run_triage()
    alerts = await alerts_of(sessions, source.organization_id)
    success = [a for a in alerts if a.event_type == "test.event" and a.event_count == 1]
    return [a.severity for a in success if "R-BRUTEFORCE" not in a.rule_ids]


async def test_positive_success_after_the_threshold_is_critical(
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    run_triage: TriageRunner,
) -> None:
    source = await create_org_with_source(seed_sessions)
    await _failures(agent_sessions, redis, source, 11)
    severities = await _success_alert(agent_sessions, redis, run_triage, source, at=T0 + 20 * s)
    assert severities == ["critical"]
    alerts = await alerts_of(agent_sessions, source.organization_id)
    assert sorted(tuple(a.rule_ids) for a in alerts) == [
        ("R-BRUTEFORCE",),
        ("R-BRUTEFORCE-SUCCESS",),
    ]


async def test_negative_ten_failures_are_not_enough(
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    run_triage: TriageRunner,
) -> None:
    source = await create_org_with_source(seed_sessions)
    await _failures(agent_sessions, redis, source, 10)
    assert await _success_alert(agent_sessions, redis, run_triage, source, at=T0 + 20 * s) == [
        "info"
    ]


@pytest.mark.parametrize(
    ("after_last_failure", "expected"),
    [(300 * s, "critical"), (300 * s + ms, "info")],
    ids=["5-min-pile", "5-min-et-1-ms"],
)
async def test_limit_the_window_is_five_minutes_inclusive(
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    run_triage: TriageRunner,
    after_last_failure: timedelta,
    expected: str,
) -> None:
    """Les 11 échecs ont lieu au même instant : la connexion les voit tous, ou aucun."""
    source = await create_org_with_source(seed_sessions)
    for i in range(11):
        await ingest_event(
            agent_sessions, redis, source, auth_failure(at=T0, original_id=f"same-time-{i}")
        )
    severities = await _success_alert(
        agent_sessions, redis, run_triage, source, at=T0 + after_last_failure
    )
    assert severities == [expected]


async def test_failures_in_another_organization_do_not_count(
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    run_triage: TriageRunner,
) -> None:
    attacked = await create_org_with_source(seed_sessions, "A")
    other = await create_org_with_source(seed_sessions, "B")
    await _failures(agent_sessions, redis, attacked, 30)
    assert await _success_alert(agent_sessions, redis, run_triage, other, at=T0 + 40 * s) == [
        "info"
    ]


async def test_failures_from_another_ip_do_not_count(
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    run_triage: TriageRunner,
) -> None:
    source = await create_org_with_source(seed_sessions)
    await _failures(agent_sessions, redis, source, 30, ip="198.51.100.200")
    assert await _success_alert(agent_sessions, redis, run_triage, source, at=T0 + 40 * s) == [
        "info"
    ]


async def test_a_success_reads_the_counter_without_feeding_it(redis: aioredis.Redis) -> None:
    counter = AuthFailureCounter(redis)
    org = uuid.uuid4()
    for i in range(3):
        await counter.record(org, ATTACKER_IP, f"e{i}", T0)
    assert await counter.count(org, ATTACKER_IP, T0 + s) == 3
    assert await counter.count(org, ATTACKER_IP, T0 + s) == 3
    assert await redis.zcard(AuthFailureCounter.key(org, ATTACKER_IP)) == 3
    assert await counter.count(uuid.uuid4(), ATTACKER_IP, T0) == 0

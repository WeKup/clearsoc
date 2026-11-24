"""Pipeline de bout en bout, sans API : ingest() → raw_events → Triage → alerts_classified →
Analyst → incident, entités, chronologie, journal, attaque. Deux organisations.

Tout passe par les vrais flux Redis et les vrais consumers (comme le runner les lance), avec
le rôle applicatif sous RLS.
"""

from datetime import timedelta

import pytest
import redis.asyncio as aioredis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from agents_support import (
    ATTACKER_IP,
    T0,
    AnalystRunner,
    TriageRunner,
    add_source,
    auth_failure,
    create_org_with_source,
    detection,
    incidents_of,
    ingest_event,
    rows_of,
    secret_finding,
)
from clearsoc_agents.analyst import AnalystAgent
from clearsoc_agents.attacks import GeoPoint
from clearsoc_db.audit import verify_activity_journal
from clearsoc_db.models import (
    Attack,
    IncidentActivity,
    IncidentAlert,
    IncidentEntity,
    IncidentTimelineEvent,
)
from clearsoc_db.tenancy import tenant_session

pytestmark = pytest.mark.docker

s = timedelta(seconds=1)
GEO = {"country_code": "DE", "country_name": "Allemagne", "lat": 50.11, "lon": 8.68}


async def _germany(ip: str) -> GeoPoint | None:
    """Base locale simulée : ces tests vérifient le pipeline, pas la géolocalisation."""
    return GeoPoint("DE", "Allemagne", 8.68, 50.11)


@pytest.fixture
def analyst(
    agent_sessions: async_sessionmaker[AsyncSession], redis: aioredis.Redis
) -> AnalystAgent:
    return AnalystAgent(agent_sessions, redis, geolocate=_germany)


async def test_events_become_alerts_then_incidents_in_the_right_organization(
    seed_sessions: async_sessionmaker[AsyncSession],
    agent_sessions: async_sessionmaker[AsyncSession],
    redis: aioredis.Redis,
    run_triage: TriageRunner,
    run_analyst: AnalystRunner,
) -> None:
    # Organisation A : deux sources. Une rafale SSH, puis la même IP vue par une autre source,
    # et sans rapport, un secret exposé.
    prod = await create_org_with_source(
        seed_sessions, "A", service="aws", region="eu-west-3", name="prod-eu-west-3"
    )
    org_a = prod.organization_id
    repo = await add_source(seed_sessions, org_a, service="github", name="acme-corp/api-gateway")
    for n in range(12):
        failure = auth_failure(at=T0 + n * 5 * s, src_endpoint={"ip": ATTACKER_IP, "geo": GEO})
        await ingest_event(agent_sessions, redis, prod, failure)
    await ingest_event(agent_sessions, redis, repo, detection(at=T0 + 3 * 60 * s))
    await ingest_event(agent_sessions, redis, repo, secret_finding(time=T0 + 10 * s))
    # Organisation B : la même IP, au même moment.
    other = await create_org_with_source(seed_sessions, "B")
    org_b = other.organization_id
    await ingest_event(agent_sessions, redis, other, detection(at=T0 + 30 * s))

    assert await run_triage() == 15
    assert await run_analyst() == 4  # brute force, détection A, secret, détection B

    # --- A : deux incidents ---
    secret, bruteforce = sorted(
        await incidents_of(agent_sessions, org_a), key=lambda i: "exposé" not in i.title
    )
    # Titres rédigés par les templates (2.7) ; le titre brut reste dans la chronologie.
    assert "exposé" in secret.title
    assert ATTACKER_IP in bruteforce.title
    assert bruteforce.severity == "critical"  # la détection « High » l'a fait monter
    assert bruteforce.alert_count == 2
    assert bruteforce.trigger_source_id == prod.source_id
    assert bruteforce.first_seen == T0 + 50 * s  # 11ᵉ échec
    assert bruteforce.last_seen == T0 + 3 * 60 * s
    assert secret.severity == "critical"
    assert secret.alert_count == 1
    assert {bruteforce.number, secret.number} == {1000, 1001}

    async with tenant_session(agent_sessions, org_a) as session:
        entities = {
            (e.kind, e.value, e.role)
            for e in (
                await session.execute(
                    select(IncidentEntity).where(IncidentEntity.incident_id == bruteforce.id)
                )
            ).scalars()
        }
        timeline = list(
            (
                await session.execute(
                    select(IncidentTimelineEvent)
                    .where(IncidentTimelineEvent.incident_id == bruteforce.id)
                    .order_by(IncidentTimelineEvent.at)
                )
            ).scalars()
        )
        assert await verify_activity_journal(session) == []
    assert entities == {
        ("user", "root", "actor"),
        ("ip", ATTACKER_IP, "source"),
        ("user", "deploy-bot", "actor"),
    }
    assert [(t.source_service, t.source_name, t.is_trigger) for t in timeline] == [
        ("aws", "prod-eu-west-3", True),
        ("github", "acme-corp/api-gateway", False),
    ]
    created = await rows_of(agent_sessions, org_a, IncidentActivity)
    assert sorted(a.action for a in created) == ["created", "created"]
    assert {a.actor_id for a in created} == {"analyst"}
    [attack] = await rows_of(agent_sessions, org_a, Attack)
    assert (attack.attack_type, attack.severity, str(attack.ip)) == (
        "brute-force",
        "warning",
        ATTACKER_IP,
    )
    assert (attack.target_name, attack.target_lon, attack.target_lat) == (
        "prod-eu-west-3",
        2.35,
        48.86,
    )
    assert attack.incident_id == bruteforce.id

    # --- B : son propre incident, rien de A ---
    [incident_b] = await incidents_of(agent_sessions, org_b)
    assert incident_b.alert_count == 1
    assert incident_b.number == 1000
    links_b = await rows_of(agent_sessions, org_b, IncidentAlert)
    assert len(links_b) == 1
    async with tenant_session(agent_sessions, org_b) as session:
        assert await verify_activity_journal(session) == []

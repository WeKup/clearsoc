"""Tout ou rien : l'incident, son lien, sa chronologie, ses entités, l'entrée `created` du journal
et l'attaque sont écrits dans UNE transaction.

Chaque écriture est mise en échec tour à tour : il ne reste rien, pas même le numéro
d'incident consommé. Puis le même message est retraité normalement, et la chaîne du journal
est vérifiée.
"""

from typing import Any

import pytest
import redis.asyncio as aioredis
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

import clearsoc_agents.analyst as analyst_module
from agents_support import T0, create_org_with_source, detection, make_alert
from clearsoc_agents.analyst import AnalystAgent
from clearsoc_agents.attacks import GeoPoint
from clearsoc_agents.triage import TriageAgent
from clearsoc_db.audit import verify_activity_journal
from clearsoc_db.models import (
    Attack,
    Incident,
    IncidentActivity,
    IncidentAlert,
    IncidentEntity,
    IncidentTimelineEvent,
    Organization,
)
from clearsoc_db.tenancy import tenant_session
from clearsoc_queue.streams import Delivery

pytestmark = pytest.mark.docker

TABLES = (Incident, IncidentAlert, IncidentTimelineEvent, IncidentEntity, IncidentActivity, Attack)


async def _germany(ip: str) -> GeoPoint | None:
    """Base locale simulée : ces tests vérifient le pipeline, pas la géolocalisation."""
    return GeoPoint("DE", "Allemagne", 8.68, 50.11)


@pytest.fixture
def analyst(
    agent_sessions: async_sessionmaker[AsyncSession], redis: aioredis.Redis
) -> AnalystAgent:
    return AnalystAgent(agent_sessions, redis, geolocate=_germany)


def _mappable_event() -> Any:
    """Une alerte qui produit tout : incident, entités, et une attaque sur la carte."""
    return detection(
        at=T0,
        src_endpoint={
            "ip": "185.220.101.34",
            "geo": {"country_code": "DE", "country_name": "Allemagne", "lat": 50.11, "lon": 8.68},
        },
        finding={"title": "Port probe", "types": ["recon"]},
    )


async def _counts(sessions: async_sessionmaker[AsyncSession], org: Any) -> dict[str, int]:
    async with tenant_session(sessions, org) as session:
        counts = {
            t.__tablename__: (
                await session.execute(select(func.count()).select_from(t))
            ).scalar_one()
            for t in TABLES
        }
        counts["next_incident_number"] = (
            await session.execute(select(Organization.next_incident_number))
        ).scalar_one()
    return counts


class InjectedFailureError(Exception):
    pass


@pytest.mark.parametrize(
    "step", ["_link", "_insert_timeline", "_insert_entities", "_insert_activity", "_insert_attack"]
)
async def test_any_failed_write_leaves_nothing(
    seed_sessions: async_sessionmaker[AsyncSession],
    agent_sessions: async_sessionmaker[AsyncSession],
    redis: aioredis.Redis,
    triage: TriageAgent,
    analyst: AnalystAgent,
    monkeypatch: pytest.MonkeyPatch,
    step: str,
) -> None:
    source = await create_org_with_source(seed_sessions, region="eu-west-3", name="prod-eu-west-3")
    message = await make_alert(triage, agent_sessions, redis, source, _mappable_event())
    org = source.organization_id
    before = await _counts(agent_sessions, org)

    real = getattr(analyst_module, step)

    async def failing(*args: Any, **kwargs: Any) -> None:
        await real(*args, **kwargs)  # l'écriture a bien lieu…
        raise InjectedFailureError(step)  # … puis tout échoue avant la validation

    monkeypatch.setattr(analyst_module, step, failing)
    with pytest.raises(InjectedFailureError):
        await analyst.process(Delivery(message, "1-0", 1))
    assert await _counts(agent_sessions, org) == before

    monkeypatch.setattr(analyst_module, step, real)
    await analyst.process(Delivery(message, "1-0", 2))
    after = await _counts(agent_sessions, org)
    assert after == {
        "incidents": 1,
        "incident_alerts": 1,
        "incident_timeline": 1,
        "incident_entities": 2,
        "incident_activity": 1,
        "attacks": 1,
        "next_incident_number": 1001,
    }
    async with tenant_session(agent_sessions, org) as session:
        assert await verify_activity_journal(session) == []
        [incident] = (await session.execute(select(Incident))).scalars()
        assert incident.public_id == "inc-1000"  # le numéro de l'essai raté n'a pas été perdu

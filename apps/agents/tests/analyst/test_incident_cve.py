"""CVE d'un incident (`incidents.cve`, 0011) : tirée du champ structuré, jamais d'un titre.

Le connecteur fournit la CVE dans `vulnerabilities[].cve.uid` (et `finding.cve_uids`).
L'Analyst la recopie sur l'incident à sa création, ou au premier rattachement qui en apporte
une. Le feed de l'API lit cette colonne, et plus jamais le titre.
"""

import uuid
from datetime import timedelta
from typing import Any

import pytest
import redis.asyncio as aioredis
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from agents_support import T0, create_org_with_source, event, incidents_of, make_alert
from clearsoc_agents.analyst import AnalystAgent
from clearsoc_agents.triage import TriageAgent
from clearsoc_queue.streams import Delivery
from clearsoc_shared.ocsf import OcsfEvent

pytestmark = pytest.mark.docker
Sessions = async_sessionmaker[AsyncSession]


def vulnerability(**finding: Any) -> OcsfEvent:
    extra = finding.pop("vulnerabilities", None)
    data: dict[str, Any] = {
        "class_uid": 2002,
        "category_uid": 2,
        "activity_id": 1,
        "severity_id": 5,
        "time": T0,
        "message": "Vulnérabilité signalée",
        "resource": {"type": "repository", "name": "acme-corp/web-app", "uid": "R_9"},
        "finding": {"title": "Vulnérabilité dans sharp", "cvss_score": 9.8, **finding},
        "metadata": {"service": "github", "original_event_id": uuid.uuid4().hex},
    }
    if extra is not None:
        data["vulnerabilities"] = extra
    return event(**data)


async def _incident_cve(
    seed: Sessions,
    sessions: Sessions,
    redis: aioredis.Redis,
    triage: TriageAgent,
    analyst: AnalystAgent,
    *events: OcsfEvent,
) -> list[str | None]:
    source = await create_org_with_source(seed, service="github")
    for n, item in enumerate(events, start=1):
        message = await make_alert(triage, sessions, redis, source, item)
        await analyst.process(Delivery(message, f"{n}-0", 1))
    return [i.cve for i in await incidents_of(sessions, source.organization_id)]


async def test_the_cve_comes_from_the_dedicated_field(
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    triage: TriageAgent,
    analyst: AnalystAgent,
) -> None:
    found = await _incident_cve(
        seed_sessions,
        agent_sessions,
        redis,
        triage,
        analyst,
        vulnerability(
            cve_uids=["CVE-2023-4863"], vulnerabilities=[{"cve": {"uid": "CVE-2023-4863"}}]
        ),
    )
    assert found == ["CVE-2023-4863"]


async def test_a_cve_written_in_a_title_is_never_used(
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    triage: TriageAgent,
    analyst: AnalystAgent,
) -> None:
    found = await _incident_cve(
        seed_sessions,
        agent_sessions,
        redis,
        triage,
        analyst,
        vulnerability(title="CVE-2099-0001 : titre de la source"),
    )
    assert found == [None]


async def test_an_attached_alert_fills_a_missing_cve(
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    triage: TriageAgent,
    analyst: AnalystAgent,
) -> None:
    later = vulnerability(
        cve_uids=["CVE-2021-44228"], vulnerabilities=[{"cve": {"uid": "CVE-2021-44228"}}]
    )
    later = later.model_copy(update={"time": T0 + timedelta(minutes=6)})
    found = await _incident_cve(
        seed_sessions, agent_sessions, redis, triage, analyst, vulnerability(), later
    )
    assert found == ["CVE-2021-44228"]

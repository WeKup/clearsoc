"""Finding réémis par la source (même `finding.uid`, compteur en hausse) : rattaché au même
incident, mais sans nouvelle notification temps réel si la sévérité de l'incident ne change pas.

GuardDuty met à jour un finding au lieu d'en créer un nouveau : chaque mise à jour est un
événement (`count` 3, puis 50…). L'incident en garde la trace (une alerte de plus), mais
prévenir à chaque hausse du compteur serait du bruit. Une notification repart dès que la
sévérité de l'incident monte.

La règle est générique (OCSF `finding.uid`) : aucun agent ne sait que la source est GuardDuty.
"""

import copy
import uuid
from datetime import datetime, timedelta
from typing import Any

import pytest
import redis.asyncio as aioredis
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from agents_support import create_org_with_source, incidents_of, make_alert
from aws_support import findings
from clearsoc_agents.analyst import AnalystAgent
from clearsoc_agents.triage import TriageAgent
from clearsoc_connectors import aws
from clearsoc_queue.notifications import read
from clearsoc_queue.streams import Delivery
from clearsoc_shared.ocsf import OcsfEvent

pytestmark = pytest.mark.docker
Sessions = async_sessionmaker[AsyncSession]
START = datetime.fromisoformat("2026-11-21T01:10:00+00:00")


def finding(count: int, severity: float, minutes: int) -> OcsfEvent:
    """Le finding « bucket ouvert aux accès anonymes » de la fixture, mis à jour par GuardDuty."""
    item: dict[str, Any] = copy.deepcopy(findings()[2])
    when = (START + timedelta(minutes=minutes)).isoformat().replace("+00:00", "Z")
    item["Severity"] = severity
    item["UpdatedAt"] = when
    item["Service"]["Count"] = count
    item["Service"]["EventLastSeen"] = when
    return aws.normalize_record(aws.raw_record(aws.Feed.GUARDDUTY, item, "s" * 64))


async def _notifications(redis: aioredis.Redis, org: uuid.UUID) -> list[str]:
    batch = await read(redis, org, "0", count=100)
    return [n.type for _, n in batch.items]


async def _process(
    triage: TriageAgent,
    analyst: AnalystAgent,
    sessions: Sessions,
    redis: aioredis.Redis,
    source: Any,
    event: OcsfEvent,
    n: int,
) -> None:
    message = await make_alert(triage, sessions, redis, source, event)
    await analyst.process(Delivery(message, f"{n}-0", 1))


async def test_a_counter_going_from_3_to_50_sends_a_single_notification(
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    triage: TriageAgent,
    analyst: AnalystAgent,
) -> None:
    source = await create_org_with_source(seed_sessions, service="aws")
    org = source.organization_id
    # Sévérité moyenne (5) : R-PUBLIC-EXPOSURE, un incident « attention ».
    for n, (count, minutes) in enumerate([(3, 0), (12, 6), (50, 12)], start=1):
        await _process(
            triage, analyst, agent_sessions, redis, source, finding(count, 5, minutes), n
        )

    [incident] = await incidents_of(agent_sessions, org)
    assert (incident.alert_count, incident.severity) == (3, "warning")
    assert await _notifications(redis, org) == ["incident.created"]


async def test_a_reemission_that_raises_the_severity_notifies_again(
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    triage: TriageAgent,
    analyst: AnalystAgent,
) -> None:
    source = await create_org_with_source(seed_sessions, service="aws")
    org = source.organization_id
    await _process(triage, analyst, agent_sessions, redis, source, finding(3, 5, 0), 1)
    await _process(triage, analyst, agent_sessions, redis, source, finding(50, 5, 6), 2)
    # GuardDuty relève la sévérité à 8 : R-SOURCE-HIGH, l'incident passe critique.
    await _process(triage, analyst, agent_sessions, redis, source, finding(51, 8, 12), 3)

    [incident] = await incidents_of(agent_sessions, org)
    assert (incident.alert_count, incident.severity) == (3, "critical")
    assert await _notifications(redis, org) == ["incident.created", "incident.updated"]


async def test_a_different_finding_on_the_same_incident_still_notifies(
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    triage: TriageAgent,
    analyst: AnalystAgent,
) -> None:
    """Seule la réémission du MÊME finding est silencieuse : une autre alerte rattachée à
    l'incident (autre finding, même ressource) est une information nouvelle."""
    source = await create_org_with_source(seed_sessions, service="aws")
    org = source.organization_id
    first = finding(3, 5, 0)
    assert first.finding is not None
    other = first.model_copy(
        update={
            "time": first.time + timedelta(minutes=6),
            "finding": first.finding.model_copy(update={"uid": "autrefinding0000000000000000000"}),
            "metadata": first.metadata.model_copy(update={"original_event_id": "guardduty:x:1"}),
        }
    )
    await _process(triage, analyst, agent_sessions, redis, source, first, 1)
    await _process(triage, analyst, agent_sessions, redis, source, other, 2)
    assert await _notifications(redis, org) == ["incident.created", "incident.updated"]


def test_the_connector_gives_a_stable_finding_identity() -> None:
    a, b = finding(3, 5, 0), finding(50, 8, 12)
    assert a.finding is not None
    assert b.finding is not None
    assert a.finding.uid == b.finding.uid == "9b2c4e6f8a0d1e3f5a7c9e1b3d5f7a90"
    assert a.metadata.original_event_id != b.metadata.original_event_id

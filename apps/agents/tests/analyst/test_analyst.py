"""Analyst : création, rattachement, fenêtre de corrélation, alertes info, notifications."""

import asyncio
import uuid
from datetime import timedelta
from typing import Any

import pytest
import redis.asyncio as aioredis
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from agents_support import (
    ATTACKER_IP,
    T0,
    AnalystRunner,
    add_source,
    create_org_with_source,
    detection,
    event,
    exposure_finding,
    incidents_of,
    make_alert,
    rows_of,
    vuln_finding,
)
from clearsoc_agents.analyst import AnalystAgent
from clearsoc_agents.correlation import CORRELATION_WINDOW
from clearsoc_agents.incident_text import RULE_REASONS
from clearsoc_agents.triage import TriageAgent
from clearsoc_connectors.ingest import ingest
from clearsoc_db.models import (
    Alert,
    Incident,
    IncidentActivity,
    IncidentAlert,
    IncidentEntity,
    IncidentTimelineEvent,
)
from clearsoc_db.tenancy import tenant_session
from clearsoc_queue.pubsub import subscribe
from clearsoc_queue.streams import (
    STREAM_ALERTS_CLASSIFIED,
    Delivery,
    StreamMessage,
    dead_letter_stream,
    publish,
)
from clearsoc_shared.enums import IncidentOrigin

pytestmark = pytest.mark.docker

Sessions = async_sessionmaker[AsyncSession]
minute = timedelta(minutes=1)
second = timedelta(seconds=1)


def _d(message: StreamMessage, n: int = 1) -> Delivery:
    return Delivery(message, f"{n}-0", 1)


async def test_created_incident_is_complete(
    app_sessions: Sessions, redis: aioredis.Redis, triage: TriageAgent, analyst: AnalystAgent
) -> None:
    source = await create_org_with_source(app_sessions, name="prod-eu-west-3")
    message = await make_alert(triage, app_sessions, redis, source, detection())
    await analyst.process(_d(message))

    [incident] = await incidents_of(app_sessions, source.organization_id)
    assert incident.public_id == "inc-1000"
    assert (incident.title, incident.severity, incident.status) == (
        "Appel API anormal",
        "critical",
        "open",
    )
    assert (incident.origin, incident.is_demo, incident.text_source) == ("live", False, "template")
    assert incident.first_seen == incident.last_seen == T0
    assert incident.trigger_source_id == source.source_id
    assert incident.idempotency_key == f"alert:{message.alert_id}"
    # Une raison par règle déclenchée, rien d'autre.
    assert incident.reasoning == [RULE_REASONS["R-SOURCE-HIGH"]]
    assert incident.summary_json == {
        "happened": "Appel API anormal",
        "impact": "Gravité critique : une action rapide est recommandée.",
        "exposed": {
            "heading": "Éléments concernés",
            "lines": ["Compte : deploy-bot", f"Adresse IP : {ATTACKER_IP}"],
        },
    }
    assert incident.playbook_json == []  # étapes propres à la ressource : 2.7
    [step] = await rows_of(app_sessions, source.organization_id, IncidentTimelineEvent)
    assert (step.at, step.title, step.is_trigger) == (T0, "Appel API anormal", True)
    assert (step.source_service, step.source_name) == ("aws", "prod-eu-west-3")
    [created] = await rows_of(app_sessions, source.organization_id, IncidentActivity)
    assert (created.action, created.actor_type, created.actor_id) == ("created", "agent", "analyst")
    assert created.metadata_ == {
        "alert_id": str(message.alert_id),
        "rule_ids": ["R-SOURCE-HIGH"],
        "origin": "live",
    }


async def test_backfill_origin_and_demo_flag_are_copied(
    app_sessions: Sessions, redis: aioredis.Redis, triage: TriageAgent, analyst: AnalystAgent
) -> None:
    source = await create_org_with_source(app_sessions, is_demo=True)
    raw_id = await ingest(
        app_sessions,
        redis,
        source,
        payload={},
        event=detection(),
        event_type="test.event",
        origin=IncidentOrigin.BACKFILL,
    )
    await triage.process(
        _d(StreamMessage(organization_id=source.organization_id, raw_event_id=raw_id))
    )
    [alert] = await rows_of(app_sessions, source.organization_id, Alert)
    await analyst.process(
        _d(
            StreamMessage(
                organization_id=source.organization_id, raw_event_id=raw_id, alert_id=alert.id
            )
        )
    )
    [incident] = await incidents_of(app_sessions, source.organization_id)
    assert (incident.origin, incident.is_demo) == ("backfill", True)


async def test_attached_alert_updates_the_incident(
    app_sessions: Sessions, redis: aioredis.Redis, triage: TriageAgent, analyst: AnalystAgent
) -> None:
    """Une exposition (warning) puis, sur la même ressource, un secret (critique) : un incident,
    qui monte en critique et garde les raisons des deux règles, dans l'ordre de priorité."""
    source = await create_org_with_source(app_sessions)
    repo = await add_source(app_sessions, source.organization_id, service="github")
    resource = {"type": "bucket", "name": "acme-exports", "uid": "arn:bucket"}
    first = await make_alert(
        triage, app_sessions, redis, source, exposure_finding(time=T0, resource=resource)
    )
    later = await make_alert(
        triage,
        app_sessions,
        redis,
        repo,
        event(
            class_uid=2004,
            category_uid=2,
            severity_id=2,
            time=(T0 + 5 * minute).isoformat(),
            message="Clé trouvée dans un export",
            resource=resource,
            finding={"title": "Secret", "types": ["secret-exposed"]},
            src_endpoint={"ip": "198.51.100.7"},
        ),
    )
    await analyst.process(_d(first))
    await analyst.process(_d(later, 2))

    [incident] = await incidents_of(app_sessions, source.organization_id)
    assert incident.alert_count == 2
    assert incident.severity == "critical"
    assert incident.title == "Accès public"  # le titre reste celui du déclencheur
    assert incident.first_seen == T0
    assert incident.last_seen == T0 + 5 * minute
    assert incident.reasoning == [
        RULE_REASONS["R-SECRET-EXPOSED"],
        RULE_REASONS["R-PUBLIC-EXPOSURE"],
    ]
    timeline = await rows_of(app_sessions, source.organization_id, IncidentTimelineEvent)
    assert sorted((t.source_service, t.is_trigger) for t in timeline) == [
        ("aws", True),
        ("github", False),
    ]
    entities = await rows_of(app_sessions, source.organization_id, IncidentEntity)
    assert sorted((e.kind, e.value) for e in entities) == [
        ("ip", "198.51.100.7"),
        ("resource", "arn:bucket"),  # une seule fois, bien que vue deux fois
    ]


@pytest.mark.parametrize(
    ("gap", "same_incident"),
    [
        (CORRELATION_WINDOW, True),
        (CORRELATION_WINDOW + second, False),
    ],
    ids=["15-min-pile", "15-min-et-1-s"],
)
async def test_correlation_window_bounds(
    app_sessions: Sessions,
    redis: aioredis.Redis,
    triage: TriageAgent,
    analyst: AnalystAgent,
    gap: timedelta,
    same_incident: bool,
) -> None:
    source = await create_org_with_source(app_sessions)
    a = await make_alert(triage, app_sessions, redis, source, detection(at=T0))
    b = await make_alert(triage, app_sessions, redis, source, detection(at=T0 + gap))
    await analyst.process(_d(a))
    await analyst.process(_d(b, 2))
    assert len(await incidents_of(app_sessions, source.organization_id)) == (
        1 if same_incident else 2
    )


async def test_window_also_reaches_backwards(
    app_sessions: Sessions, redis: aioredis.Redis, triage: TriageAgent, analyst: AnalystAgent
) -> None:
    """Un événement plus ancien que l'incident (backfill, retard de la source) le rejoint aussi."""
    source = await create_org_with_source(app_sessions)
    late = await make_alert(triage, app_sessions, redis, source, detection(at=T0))
    early = await make_alert(triage, app_sessions, redis, source, detection(at=T0 - 10 * minute))
    await analyst.process(_d(late))
    await analyst.process(_d(early, 2))
    [incident] = await incidents_of(app_sessions, source.organization_id)
    assert incident.first_seen == T0 - 10 * minute


async def test_shared_actor_alone_does_not_correlate(
    app_sessions: Sessions, redis: aioredis.Redis, triage: TriageAgent, analyst: AnalystAgent
) -> None:
    source = await create_org_with_source(app_sessions)
    a = await make_alert(triage, app_sessions, redis, source, detection(ip="185.220.101.1"))
    b = await make_alert(triage, app_sessions, redis, source, detection(ip="185.220.101.2"))
    await analyst.process(_d(a))
    await analyst.process(_d(b, 2))
    assert len(await incidents_of(app_sessions, source.organization_id)) == 2


async def test_demo_and_real_chains_never_mix(
    app_sessions: Sessions, redis: aioredis.Redis, triage: TriageAgent, analyst: AnalystAgent
) -> None:
    real = await create_org_with_source(app_sessions)
    demo = await add_source(app_sessions, real.organization_id, is_demo=True)
    a = await make_alert(triage, app_sessions, redis, real, detection())
    b = await make_alert(triage, app_sessions, redis, demo, detection(at=T0 + minute))
    await analyst.process(_d(a))
    await analyst.process(_d(b, 2))
    incidents = await incidents_of(app_sessions, real.organization_id)
    assert sorted(i.is_demo for i in incidents) == [False, True]


async def test_info_alert_never_opens_an_incident(
    app_sessions: Sessions, redis: aioredis.Redis, triage: TriageAgent, analyst: AnalystAgent
) -> None:
    source = await create_org_with_source(app_sessions)
    info = await make_alert(
        triage, app_sessions, redis, source, vuln_finding(4.0, src_endpoint={"ip": ATTACKER_IP})
    )
    await analyst.process(_d(info))
    assert await incidents_of(app_sessions, source.organization_id) == []
    assert await rows_of(app_sessions, source.organization_id, IncidentAlert) == []


async def test_info_alert_joins_a_correlated_incident_without_raising_it(
    app_sessions: Sessions, redis: aioredis.Redis, triage: TriageAgent, analyst: AnalystAgent
) -> None:
    source = await create_org_with_source(app_sessions)
    warning = await make_alert(
        triage, app_sessions, redis, source, vuln_finding(8.1, src_endpoint={"ip": ATTACKER_IP})
    )
    info = await make_alert(
        triage,
        app_sessions,
        redis,
        source,
        vuln_finding(
            3.1,
            src_endpoint={"ip": ATTACKER_IP},
            time=(T0 + minute).isoformat(),
            resource={"uid": "pkg:zlib@1.2.11", "name": "zlib"},
        ),
    )
    await analyst.process(_d(warning))
    await analyst.process(_d(info, 2))
    [incident] = await incidents_of(app_sessions, source.organization_id)
    assert (incident.alert_count, incident.severity) == (2, "warning")
    assert incident.reasoning == [RULE_REASONS["R-VULN-HIGH"]]  # l'info n'apporte aucune raison


async def test_suppressed_alert_is_ignored(
    app_sessions: Sessions, redis: aioredis.Redis, triage: TriageAgent, analyst: AnalystAgent
) -> None:
    source = await create_org_with_source(app_sessions)
    message = await make_alert(triage, app_sessions, redis, source, detection())
    async with tenant_session(app_sessions, source.organization_id) as session:
        await session.execute(update(Alert).values(suppressed_by=uuid.uuid4()))
    await analyst.process(_d(message))
    assert await incidents_of(app_sessions, source.organization_id) == []


async def test_purged_event_still_gives_an_incident_from_the_alert(
    app_sessions: Sessions, redis: aioredis.Redis, triage: TriageAgent, analyst: AnalystAgent
) -> None:
    """Événement purgé (7 jours) avant l'analyse : `raw_event_id` est NULL, l'alerte suffit."""
    source = await create_org_with_source(app_sessions)
    message = await make_alert(triage, app_sessions, redis, source, detection())
    async with tenant_session(app_sessions, source.organization_id) as session:
        await session.execute(update(Alert).values(raw_event_id=None))
    await analyst.process(_d(message))
    [incident] = await incidents_of(app_sessions, source.organization_id)
    entities = await rows_of(app_sessions, source.organization_id, IncidentEntity)
    assert [(e.kind, e.value) for e in entities] == [("ip", ATTACKER_IP)]
    assert incident.origin == "live"


@pytest.mark.parametrize("forged", ["sans-alerte", "autre-organisation", "alerte-inconnue"])
async def test_invalid_messages_go_to_dead_letter(
    app_sessions: Sessions,
    redis: aioredis.Redis,
    triage: TriageAgent,
    run_analyst: AnalystRunner,
    forged: str,
) -> None:
    source = await create_org_with_source(app_sessions, "A")
    other = await create_org_with_source(app_sessions, "B")
    real = await make_alert(triage, app_sessions, redis, source, detection())
    await run_analyst()  # crée le groupe et vide le flux de l'alerte légitime
    for entry_id, _ in await redis.xrange(STREAM_ALERTS_CLASSIFIED):
        await redis.xdel(STREAM_ALERTS_CLASSIFIED, entry_id)
    messages: dict[str, StreamMessage] = {
        "sans-alerte": StreamMessage(
            organization_id=source.organization_id, raw_event_id=real.raw_event_id
        ),
        "autre-organisation": real.model_copy(update={"organization_id": other.organization_id}),
        "alerte-inconnue": real.model_copy(update={"alert_id": uuid.uuid4()}),
    }
    before = await incidents_of(app_sessions, source.organization_id)
    await publish(redis, STREAM_ALERTS_CLASSIFIED, messages[forged])
    await run_analyst()

    assert await redis.xlen(dead_letter_stream(STREAM_ALERTS_CLASSIFIED)) == 1
    assert len(await incidents_of(app_sessions, source.organization_id)) == len(before)
    assert await incidents_of(app_sessions, other.organization_id) == []


async def test_notifications_are_sent_to_the_organization_channel(
    app_sessions: Sessions, redis: aioredis.Redis, triage: TriageAgent, analyst: AnalystAgent
) -> None:
    source = await create_org_with_source(app_sessions)
    a = await make_alert(triage, app_sessions, redis, source, detection(at=T0))
    b = await make_alert(triage, app_sessions, redis, source, detection(at=T0 + minute))

    received: list[Any] = []
    ready = asyncio.Event()

    async def listen() -> None:
        stream = subscribe(redis, source.organization_id)
        listener = stream.__aiter__()
        ready.set()
        async for note in listener:
            received.append(note)
            if len(received) == 2:
                return

    task = asyncio.create_task(listen())
    await ready.wait()
    await asyncio.sleep(0.2)  # abonnement effectif
    await analyst.process(_d(a))
    await analyst.process(_d(b, 2))
    await analyst.process(_d(b, 3))  # déjà traitée : aucune notification
    await asyncio.wait_for(task, timeout=5)

    [incident] = await incidents_of(app_sessions, source.organization_id)
    assert [(n.type, n.entity_id) for n in received] == [
        ("incident.created", incident.id),
        ("incident.updated", incident.id),
    ]


async def test_incidents_are_only_written_through_the_analyst_session(
    app_sessions: Sessions, redis: aioredis.Redis, triage: TriageAgent, analyst: AnalystAgent
) -> None:
    """L'incident appartient à l'organisation du message : la base le confirme sous RLS."""
    source = await create_org_with_source(app_sessions)
    message = await make_alert(triage, app_sessions, redis, source, detection())
    await analyst.process(_d(message))
    async with tenant_session(app_sessions, source.organization_id) as session:
        org_ids = set((await session.execute(select(Incident.organization_id))).scalars())
    assert org_ids == {source.organization_id}

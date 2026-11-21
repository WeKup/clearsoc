"""Les scénarios de démo à travers le vrai pipeline : mêmes incidents, mêmes textes que l'aperçu.

`scripts.preview_texts` et les tests golden rejouent les scénarios en mémoire
(`scripts/scenarios/offline.py`). Ce test les fait passer par `ingest()`, le Triage et l'Analyst
réels, sur de vrais flux Redis et une vraie base sous RLS, puis compare chaque incident stocké
(numéro, sévérité, titre, nombre d'alertes, résumé, raisons, playbook) au rejeu en mémoire.
S'ils divergent, l'aperçu relu ne serait plus ce que l'interface affichera.
"""

import pytest
import redis.asyncio as aioredis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from agents_support import (
    AnalystRunner,
    TriageRunner,
    add_source,
    incidents_of,
    ingest_event,
    rows_of,
)
from clearsoc_db.models import IncidentTimelineEvent, Organization
from clearsoc_db.tenancy import tenant_session
from scripts.scenarios import load_scenario
from scripts.scenarios.offline import replay

pytestmark = pytest.mark.docker


@pytest.mark.parametrize(
    "name", ["night", "quiet", "ssh-bruteforce", "exposed-key", "mass-download", "cve-critical"]
)
async def test_pipeline_gives_the_previewed_texts(
    seed_sessions: async_sessionmaker[AsyncSession],
    name: str,
    agent_sessions: async_sessionmaker[AsyncSession],
    redis: aioredis.Redis,
    run_triage: TriageRunner,
    run_analyst: AnalystRunner,
) -> None:
    import uuid

    org = uuid.uuid4()
    async with tenant_session(seed_sessions, org) as session:
        session.add(Organization(id=org, name="Org démo"))
        await session.flush()
        salt = (
            await session.execute(select(Organization.entity_salt).where(Organization.id == org))
        ).scalar_one()
    # Le même chemin que le simulateur : empreintes calculées avec le sel de l'organisation.
    scenario = load_scenario(name, salt=salt)
    sources = {
        key: await add_source(
            seed_sessions,
            org,
            service=s.service,
            name=s.name,
            region=s.region,
            is_demo=True,
        )
        for key, s in scenario.sources.items()
    }
    for item in scenario.events:
        await ingest_event(agent_sessions, redis, sources[item.source.key], item.event)
    await run_triage()
    await run_analyst()

    stored = await incidents_of(agent_sessions, org)
    timeline = {t.title for t in await rows_of(agent_sessions, org, IncidentTimelineEvent)}
    assert {e.context.trigger.title for e in replay(scenario)} <= timeline
    expected = replay(scenario)
    assert [i.public_id for i in stored] == [e.public_id for e in expected]
    for incident, offline in zip(stored, expected, strict=True):
        text = offline.rendered.text
        assert incident.severity == offline.context.severity.value
        assert incident.title == text.title  # rédigé ; le titre brut reste dans la chronologie
        assert incident.alert_count == offline.context.alert_count
        assert incident.is_demo
        assert incident.text_source == "template"
        assert incident.summary_json == text.summary_json()
        assert incident.reasoning == list(text.reasoning)
        assert incident.playbook_json == text.playbook_json()

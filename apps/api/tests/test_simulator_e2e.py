"""Étape 3.4 : le simulateur de bout en bout, sur le vrai pipeline (Docker).

L'API est l'application complète (inscription, connexion, création de source, webhook signé),
appelée par le vrai client du simulateur. Les agents sont ceux de production (Triage puis
Analyst sur de vrais flux Redis, base sous RLS). Rien n'est écrit en base par le simulateur.

Résultats attendus (ce que l'utilisateur voit dans la liste des incidents) :
- `night` : 2 incidents critiques et 5 à surveiller ;
- `exposed-key` : 1 seul incident critique (clé exposée puis utilisée, corrélés) ;
- `quiet` : aucun incident.
"""

import uuid
from collections import Counter
from collections.abc import Callable
from typing import Any

import httpx
import pytest
import redis.asyncio as aioredis
from fastapi import FastAPI
from pipeline_support import run_agents
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from api_support import APP_ORIGIN, BASE_URL, CLIENT_IP, NOW, ClientFactory
from auth_support import PREFIX, csrf
from clearsoc_db.maintenance import purge_demo_data
from clearsoc_db.session import create_engine, create_sessionmaker
from infra_types import DatabaseUrls
from scripts.scenarios import SCENARIOS, load_scenario
from scripts.scenarios.offline import replay
from scripts.simulate import DemoSettings, SimulationError, Simulator

pytestmark = pytest.mark.docker
Sessions = async_sessionmaker[AsyncSession]


def _settings(email: str) -> DemoSettings:
    return DemoSettings.from_env(
        {
            "CLEARSOC_API_URL": BASE_URL,
            "APP_ORIGIN": APP_ORIGIN,
            "CLEARSOC_DEMO_EMAIL": email,
            "CLEARSOC_DEMO_PASSWORD": "mot de passe de test " + uuid.uuid4().hex,
        }
    )


async def _no_sleep(_: float) -> None:
    return None


@pytest.fixture
async def demo_http(
    make_client: ClientFactory, make_app: Callable[..., FastAPI]
) -> httpx.AsyncClient:
    return await make_client(CLIENT_IP, make_app(demo_mode=True))


def _simulator(http: httpx.AsyncClient, settings: DemoSettings) -> Simulator:
    return Simulator(
        http, settings, clock=lambda: float(NOW), sleep=_no_sleep, log=lambda line: None
    )


async def _incidents(http: httpx.AsyncClient) -> list[dict[str, Any]]:
    response = await http.get(f"{PREFIX}/incidents?limit=100")
    assert response.status_code == 200, response.text
    return list(response.json()["items"])


@pytest.fixture
def settings() -> DemoSettings:
    return _settings(f"demo-{uuid.uuid4().hex[:8]}@example.com")


async def test_night_gives_two_critical_incidents_and_five_to_watch(
    demo_http: httpx.AsyncClient,
    settings: DemoSettings,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
) -> None:
    report = await _simulator(demo_http, settings).run("night", speed=3600)
    assert report.sent == len(load_scenario("night").events)
    await run_agents(agent_sessions, redis)

    incidents = await _incidents(demo_http)
    assert Counter(i["severity"] for i in incidents) == {"critical": 2, "warning": 5}
    # Les textes sont ceux de l'aperçu relu : mêmes numéros, mêmes titres.
    expected = {e.public_id: e.rendered.text.title for e in replay(load_scenario("night"))}
    assert {i["id"]: i["title"] for i in incidents} == expected


async def test_night_anchored_on_last_night_fills_the_morning_briefing(
    demo_http: httpx.AsyncClient,
    settings: DemoSettings,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
) -> None:
    """`--anchor last-night` : événements datés dans la nuit passée, briefing 2 critiques / 5."""
    await _simulator(demo_http, settings).run("night", speed=3600, anchor="last-night")
    await run_agents(agent_sessions, redis)
    night = (await demo_http.get(f"{PREFIX}/dashboard")).json()["night"]
    assert (night["critical"], night["warning"]) == (2, 5)
    assert len(night["incidents"]) == 7


async def test_night_draws_the_attacks_on_the_map(
    demo_http: httpx.AsyncClient,
    settings: DemoSettings,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
) -> None:
    """La carte est alimentée par le vrai pipeline (trou constaté en 3.7 : `/attacks` vide).

    Attendu, déduit du scénario : une attaque par alerte de brute force (R-BRUTEFORCE : plus de
    10 échecs en 5 minutes, une alerte par fenêtre) et par connexion réussie qui suit
    (R-BRUTEFORCE-SUCCESS). 192.0.2.150 RU : 85 échecs en ~5 min = 1. 203.0.113.77 VN : 412 échecs
    sur ~9 min = 3 fenêtres. 203.0.113.42 CN : 150 échecs en 5 min, puis la connexion réussie = 2.
    Aucune pour 192.0.2.10 (sans position dans le scénario) ni pour 198.51.100.23 (exfiltration :
    pas un type d'attaque de la carte). Total : 6.
    """
    await _simulator(demo_http, settings).run("night", speed=3600)
    await run_agents(agent_sessions, redis)
    response = await demo_http.get(f"{PREFIX}/attacks?period=30d")
    assert response.status_code == 200, response.text
    items = response.json()["items"]
    assert Counter((a["ip"], a["country"]["code"], a["type"]) for a in items) == {
        ("192.0.2.150", "RU", "brute-force"): 1,
        ("203.0.113.77", "VN", "brute-force"): 3,
        ("203.0.113.42", "CN", "brute-force"): 2,
    }
    # La cible est la région de la source du scénario (Paris pour aws-prod, eu-west-3).
    assert {a["target"]["name"] for a in items} == {
        "Démo · prod-eu-west-3",
        "Démo · acme-analytics-prod",
    }
    assert all(a["target"]["coords"] != [None, None] for a in items)


async def test_exposed_key_gives_a_single_critical_incident(
    demo_http: httpx.AsyncClient,
    settings: DemoSettings,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
) -> None:
    await _simulator(demo_http, settings).run("exposed-key", speed=3600)
    await run_agents(agent_sessions, redis)
    incidents = await _incidents(demo_http)
    assert [i["severity"] for i in incidents] == ["critical"]
    detail = (await demo_http.get(f"{PREFIX}/incidents/{incidents[0]['id']}")).json()
    assert len(detail["timeline"]) >= 2  # la clé exposée, puis son utilisation


async def test_quiet_gives_no_incident(
    demo_http: httpx.AsyncClient,
    settings: DemoSettings,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
) -> None:
    await _simulator(demo_http, settings).run("quiet", speed=3600)
    await run_agents(agent_sessions, redis)
    assert await _incidents(demo_http) == []


@pytest.mark.parametrize("name", SCENARIOS)
async def test_every_scenario_goes_through_the_real_pipeline(
    name: str,
    demo_http: httpx.AsyncClient,
    settings: DemoSettings,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
) -> None:
    await _simulator(demo_http, settings).run(name, speed=3600)
    await run_agents(agent_sessions, redis)
    expected = {e.public_id: e.rendered.text.title for e in replay(load_scenario(name))}
    assert {i["id"]: i["title"] for i in await _incidents(demo_http)} == expected


async def test_demo_data_is_marked_as_demo_and_the_simulator_wrote_nothing_itself(
    demo_http: httpx.AsyncClient,
    settings: DemoSettings,
    agent_sessions: Sessions,
    seed_sessions: Sessions,
    redis: aioredis.Redis,
) -> None:
    simulator = _simulator(demo_http, settings)
    await simulator.run("night", speed=3600)
    await run_agents(agent_sessions, redis)
    # Le superuser de test ignore la RLS : l'organisation du simulateur se filtre à la main.
    where = {"org": simulator.organization_id}
    async with seed_sessions() as session:
        sources = list(
            await session.execute(
                text("SELECT is_demo FROM sources WHERE organization_id = :org"), where
            )
        )
        incidents = list(
            await session.execute(
                text("SELECT is_demo FROM incidents WHERE organization_id = :org"), where
            )
        )
    assert sources
    assert all(r.is_demo for r in sources)
    assert incidents
    assert all(r.is_demo for r in incidents)


async def test_replaying_is_refused_without_reset_then_reset_gives_the_same_numbers(
    demo_http: httpx.AsyncClient,
    settings: DemoSettings,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    db_urls: DatabaseUrls,
) -> None:
    simulator = _simulator(demo_http, settings)
    await simulator.run("night", speed=3600)
    await run_agents(agent_sessions, redis)
    first = {i["id"]: i["title"] for i in await _incidents(demo_http)}

    with pytest.raises(SimulationError, match="--reset"):
        await simulator.run("night", speed=3600)
    assert {i["id"]: i["title"] for i in await _incidents(demo_http)} == first

    engine = create_engine(db_urls.maintenance, pool_size=2, max_overflow=0)
    try:
        assert simulator.organization_id is not None
        await purge_demo_data(create_sessionmaker(engine), simulator.organization_id)
    finally:
        await engine.dispose()
    assert await _incidents(demo_http) == []

    await simulator.run("night", speed=3600)
    await run_agents(agent_sessions, redis)
    # Mêmes numéros, donc mêmes variantes de texte : l'aperçu reste la référence.
    assert {i["id"]: i["title"] for i in await _incidents(demo_http)} == first


async def test_reset_never_touches_the_real_sources_of_the_same_organization(
    demo_http: httpx.AsyncClient,
    settings: DemoSettings,
    agent_sessions: Sessions,
    seed_sessions: Sessions,
    redis: aioredis.Redis,
    db_urls: DatabaseUrls,
) -> None:
    simulator = _simulator(demo_http, settings)
    await simulator.run("quiet", speed=3600)
    # Dans la même organisation : une vraie source (webhook) qui a déjà reçu un événement.
    real = (
        await demo_http.post(
            f"{PREFIX}/sources",
            json={"service": "webhook", "name": "Grafana prod"},
            headers=csrf(demo_http),
        )
    ).json()
    from connectors_support import encode, signed_headers

    raw = encode({"message": "CPU élevé"})
    delivered = await demo_http.post(
        real["webhook"]["ingestPath"],
        content=raw,
        headers=signed_headers(real["webhook"]["secret"], raw, NOW),
    )
    assert delivered.status_code == 202

    engine = create_engine(db_urls.maintenance, pool_size=2, max_overflow=0)
    try:
        assert simulator.organization_id is not None
        await purge_demo_data(create_sessionmaker(engine), simulator.organization_id)
    finally:
        await engine.dispose()

    names = [s["name"] for s in (await demo_http.get(f"{PREFIX}/sources")).json()["items"]]
    assert names == ["Grafana prod"]
    async with seed_sessions() as session:
        kept = (
            await session.execute(
                text("SELECT count(*) FROM raw_events WHERE source_id = :id"),
                {"id": real["source"]["id"]},
            )
        ).scalar_one()
    assert kept == 1

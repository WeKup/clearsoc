"""Étape 3.4 : sources de démonstration créées par l'API publique.

- `demo: true` n'est accepté que si le serveur est en mode démo (`DEMO_MODE`, hors production) ;
- `is_demo` est fixé à la création : aucune route ne le change (la base l'interdit aussi,
  `packages/db/tests/test_demo_reset.py`) ;
- le webhook d'une source de démo reçoit des événements DÉJÀ normalisés en OCSF (ceux des
  scénarios) ; celui d'une source réelle ne les interprète jamais comme tels ;
- aucune protection du webhook n'est contournée pour une source de démo.
"""

import logging
from collections.abc import Callable
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from api_support import NOW, ClientFactory
from auth_support import PREFIX, csrf, signed_up
from connectors_support import encode, signed_headers

pytestmark = pytest.mark.docker
Sessions = async_sessionmaker[AsyncSession]
SOURCES = f"{PREFIX}/sources"

OCSF_EVENT: dict[str, Any] = {
    "class_uid": 2004,
    "category_uid": 2,
    "activity_id": 1,
    "severity_id": 5,
    "time": "2027-01-15T07:50:00Z",
    "message": "Secret scanning alert #12",
    "src_endpoint": {
        "ip": "203.0.113.45",
        "geo": {"country_code": "DE", "country_name": "Allemagne", "lat": 50.11, "lon": 8.68},
    },
    "finding": {"title": "Clé exposée", "types": ["secret-exposed"]},
    "metadata": {"service": "github", "product": "Secret scanning", "original_event_id": "e-1"},
}


@pytest.fixture
async def demo_client(
    make_client: ClientFactory, make_app: Callable[..., FastAPI]
) -> httpx.AsyncClient:
    client = await make_client(app=make_app(demo_mode=True))
    await signed_up(client, "demo")
    return client


@pytest.fixture
async def real_client(make_client: ClientFactory) -> httpx.AsyncClient:
    client = await make_client()
    await signed_up(client, "real")
    return client


async def _create(client: httpx.AsyncClient, **body: Any) -> httpx.Response:
    payload = {"service": "webhook", "name": "Démo AWS", **body}
    return await client.post(SOURCES, json=payload, headers=csrf(client))


async def _flag(seed: Sessions, source_id: str) -> bool:
    async with seed() as session:
        value = (
            await session.execute(
                text("SELECT is_demo FROM sources WHERE id = :id"), {"id": source_id}
            )
        ).scalar_one()
    return bool(value)


async def _post_event(
    client: httpx.AsyncClient, created: dict[str, Any], payload: dict[str, Any], at: int = NOW
) -> httpx.Response:
    raw = encode(payload)
    return await client.post(
        created["webhook"]["ingestPath"],
        content=raw,
        headers=signed_headers(created["webhook"]["secret"], raw, at),
    )


async def _normalized(seed: Sessions, source_id: str) -> list[dict[str, Any]]:
    async with seed() as session:
        rows = await session.execute(
            text("SELECT normalized FROM raw_events WHERE source_id = :id ORDER BY received_at"),
            {"id": source_id},
        )
        return [r.normalized for r in rows]


# --- Création ------------------------------------------------------------------------------


async def test_demo_source_is_refused_unless_the_server_is_in_demo_mode(
    real_client: httpx.AsyncClient,
) -> None:
    response = await _create(real_client, demo=True)
    assert response.status_code == 422, response.text
    assert response.json() == {"error": "demo_disabled"}
    assert (await real_client.get(SOURCES)).json() == {"items": []}


async def test_demo_source_is_created_in_demo_mode(
    demo_client: httpx.AsyncClient, seed_sessions: Sessions
) -> None:
    response = await _create(demo_client, demo=True)
    assert response.status_code == 201, response.text
    assert await _flag(seed_sessions, response.json()["source"]["id"]) is True


@pytest.mark.parametrize("body", [{}, {"demo": False}])
async def test_a_source_is_real_unless_it_asks_to_be_demo(
    body: dict[str, Any], demo_client: httpx.AsyncClient, seed_sessions: Sessions
) -> None:
    response = await _create(demo_client, **body)
    assert response.status_code == 201
    assert await _flag(seed_sessions, response.json()["source"]["id"]) is False


@pytest.mark.parametrize("value", ["true", 1, "yes", None, []])
async def test_demo_must_be_a_real_boolean(value: Any, demo_client: httpx.AsyncClient) -> None:
    response = await _create(demo_client, demo=value)
    assert response.status_code == 422
    assert (await demo_client.get(SOURCES)).json() == {"items": []}


@pytest.mark.parametrize("service", ["github", "aws"])
async def test_only_a_webhook_source_can_be_a_demo(
    service: str, demo_client: httpx.AsyncClient
) -> None:
    response = await demo_client.post(
        SOURCES,
        json={"service": service, "name": "x", "demo": True, "token": "x", "organization": "x"},
        headers=csrf(demo_client),
    )
    assert response.status_code == 422
    assert (await demo_client.get(SOURCES)).json() == {"items": []}


# --- Le drapeau ne change jamais -----------------------------------------------------------


@pytest.mark.parametrize("flag", ["demo", "is_demo", "isDemo"])
async def test_no_route_changes_is_demo(
    flag: str, demo_client: httpx.AsyncClient, seed_sessions: Sessions
) -> None:
    demo = (await _create(demo_client, demo=True)).json()["source"]["id"]
    real = (await _create(demo_client, name="Réelle")).json()["source"]["id"]
    for source_id, wanted in ((demo, False), (real, True)):
        for method, path in (
            ("PUT", f"{SOURCES}/{source_id}/credentials"),
            ("POST", f"{SOURCES}/{source_id}/reconnect"),
            ("POST", f"{SOURCES}/{source_id}/rotate-secret"),
            ("PATCH", f"{SOURCES}/{source_id}"),
            ("PUT", f"{SOURCES}/{source_id}"),
        ):
            await demo_client.request(method, path, json={flag: wanted}, headers=csrf(demo_client))
    assert await _flag(seed_sessions, demo) is True
    assert await _flag(seed_sessions, real) is False


async def test_creation_is_journaled_as_a_demo_without_the_secret(
    demo_client: httpx.AsyncClient, seed_sessions: Sessions, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    created = (await _create(demo_client, demo=True)).json()
    async with seed_sessions() as session:
        rows = list(
            await session.execute(text("SELECT action, metadata FROM organization_activity"))
        )
    assert ("source_created", {"service": "webhook", "demo": True}) in [
        (r.action, r.metadata) for r in rows
    ]
    secret = created["webhook"]["secret"]
    assert secret not in str(rows)
    assert secret not in caplog.text
    assert secret[6:] not in caplog.text


# --- Le webhook d'une source de démo -------------------------------------------------------


async def test_a_demo_webhook_stores_the_ocsf_event_as_sent(
    demo_client: httpx.AsyncClient, seed_sessions: Sessions
) -> None:
    created = (await _create(demo_client, demo=True)).json()
    assert (await _post_event(demo_client, created, OCSF_EVENT)).status_code == 202
    [stored] = await _normalized(seed_sessions, created["source"]["id"])
    assert stored["class_uid"] == 2004
    assert stored["severity_id"] == 5
    assert stored["finding"]["types"] == ["secret-exposed"]
    assert stored["src_endpoint"]["geo"]["country_code"] == "DE"


async def test_a_real_webhook_never_trusts_a_payload_that_looks_like_ocsf(
    demo_client: httpx.AsyncClient, seed_sessions: Sessions
) -> None:
    created = (await _create(demo_client)).json()
    assert (await _post_event(demo_client, created, OCSF_EVENT)).status_code == 202
    [stored] = await _normalized(seed_sessions, created["source"]["id"])
    # Événement générique : ni classe, ni sévérité, ni position, ni finding repris du corps.
    assert stored["class_uid"] == 0
    assert "finding" not in stored
    assert "geo" not in stored.get("src_endpoint", {})
    assert stored["metadata"]["service"] == "webhook"


@pytest.mark.parametrize(
    "mutate",
    [
        lambda e: {**e, "champ_inconnu": 1},
        lambda e: {**e, "severity_id": 99},
        lambda e: {k: v for k, v in e.items() if k != "time"},
        lambda e: {**e, "src_endpoint": {"ip": "999.1.1.1"}},
        lambda e: {**e, "message": "x" * 5000},
    ],
)
async def test_a_demo_webhook_validates_the_event_strictly(
    mutate: Callable[[dict[str, Any]], dict[str, Any]],
    demo_client: httpx.AsyncClient,
    seed_sessions: Sessions,
) -> None:
    created = (await _create(demo_client, demo=True)).json()
    response = await _post_event(demo_client, created, mutate(OCSF_EVENT))
    assert response.status_code == 400
    assert response.json() == {"error": "invalid_payload"}
    assert await _normalized(seed_sessions, created["source"]["id"]) == []


async def test_a_demo_webhook_keeps_every_protection(
    demo_client: httpx.AsyncClient, seed_sessions: Sessions
) -> None:
    created = (await _create(demo_client, demo=True)).json()
    assert (await _post_event(demo_client, created, OCSF_EVENT)).status_code == 202
    # Rejeu, timestamp périmé, mauvais secret : mêmes refus qu'une source réelle.
    assert (await _post_event(demo_client, created, OCSF_EVENT)).status_code == 401
    assert (await _post_event(demo_client, created, OCSF_EVENT, NOW - 600)).status_code == 401
    wrong = {**created, "webhook": {**created["webhook"], "secret": "whsec_" + "x" * 43}}
    assert (await _post_event(demo_client, wrong, OCSF_EVENT, NOW + 1)).status_code == 401
    assert len(await _normalized(seed_sessions, created["source"]["id"])) == 1


# --- Visible dans l'API, signalé au démarrage ----------------------------------------------


async def test_the_source_list_says_which_sources_are_demo(demo_client: httpx.AsyncClient) -> None:
    demo = (await _create(demo_client, demo=True)).json()["source"]
    real = (await _create(demo_client, name="Réelle")).json()["source"]
    assert demo["demo"] is True
    assert "demo" not in real  # absent, jamais `false`
    listed = {s["id"]: s for s in (await demo_client.get(SOURCES)).json()["items"]}
    assert listed[demo["id"]]["demo"] is True
    assert "demo" not in listed[real["id"]]


def test_demo_mode_is_announced_by_a_warning_at_startup(
    make_app: Callable[..., FastAPI], caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING, logger="clearsoc.api"):
        make_app(demo_mode=True)
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 1
    assert "DEMO_MODE" in warnings[0].getMessage()
    assert "production" in warnings[0].getMessage()


def test_no_warning_without_demo_mode(
    make_app: Callable[..., FastAPI], caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING):
        make_app()
    assert not [r for r in caplog.records if "DEMO_MODE" in r.getMessage()]


async def _region(seed: Sessions, source_id: str) -> str | None:
    async with seed() as session:
        value = (
            await session.execute(
                text("SELECT region FROM sources WHERE id = :id"), {"id": source_id}
            )
        ).scalar_one()
    return None if value is None else str(value)


async def test_a_demo_source_keeps_the_region_of_its_scenario(
    demo_client: httpx.AsyncClient, seed_sessions: Sessions
) -> None:
    """Sans région, la cible d'une attaque n'a pas de position et la carte reste vide (3.7)."""
    response = await _create(demo_client, demo=True, region="eu-west-3")
    assert response.status_code == 201, response.text
    assert await _region(seed_sessions, response.json()["source"]["id"]) == "eu-west-3"


@pytest.mark.parametrize("region", ["eu-west-3", "mars-1", ""])
async def test_a_real_source_cannot_declare_a_region(
    demo_client: httpx.AsyncClient, real_client: httpx.AsyncClient, region: str
) -> None:
    # Hors démo (flag absent) comme sur un serveur sans DEMO_MODE : refusée, rien n'est créé.
    for client in (demo_client, real_client):
        response = await _create(client, region=region)
        assert response.status_code == 422, response.text
        assert "mars" not in response.text


@pytest.mark.parametrize("region", ["mars-1", "eu-west-3; DROP TABLE sources", " "])
async def test_a_demo_source_region_must_be_in_the_static_table(
    demo_client: httpx.AsyncClient, region: str
) -> None:
    response = await _create(demo_client, demo=True, region=region)
    assert response.status_code == 422, response.text

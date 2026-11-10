"""Sources : création (webhook), rotation du secret, reconnexion, catalogue des connecteurs.

Le secret d'un webhook est montré UNE fois (à la création, puis à chaque rotation), avec
`Cache-Control: no-store`. Il n'apparaît ni dans les logs, ni dans le journal, ni dans
`GET /sources`. Après une rotation, l'ancien secret est refusé immédiatement.
"""

import logging
from typing import Any

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from api_support import NOW, ClientFactory
from auth_support import PREFIX, csrf
from connectors_support import encode, signed_headers
from world import World, build_world

pytestmark = pytest.mark.docker
Sessions = async_sessionmaker[AsyncSession]

SOURCES = f"{PREFIX}/sources"


@pytest.fixture
async def world(make_client: ClientFactory, seed_sessions: Sessions) -> World:
    return await build_world(make_client, seed_sessions)


async def _org_journal(seed: Sessions, world: World) -> list[Any]:
    async with seed() as session:
        rows = await session.execute(
            text(
                "SELECT action, actor_type, actor_id, subject_id, metadata"
                " FROM organization_activity WHERE organization_id = :o ORDER BY created_at"
            ),
            {"o": world.a.org_id},
        )
        return list(rows)


async def _deliver(client: httpx.AsyncClient, path: str, secret: str, n: int) -> int:
    raw = encode({"message": f"test {n}"})
    response = await client.post(path, content=raw, headers=signed_headers(secret, raw, NOW))
    return response.status_code


async def _create(client: httpx.AsyncClient, **body: Any) -> httpx.Response:
    return await client.post(
        SOURCES, json={"service": "webhook", "name": "Alertes Sentry", **body}, headers=csrf(client)
    )


# --- Création ------------------------------------------------------------------------------


async def test_webhook_source_is_created_with_its_secret_shown_once(
    world: World, seed_sessions: Sessions, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    client = world.a.client
    response = await _create(client, fieldMapping={"ip": "client.ip", "message": "title"})
    assert response.status_code == 201, response.text
    assert response.headers["cache-control"] == "no-store"
    created = response.json()
    secret = created["webhook"]["secret"]
    source = created["source"]
    assert secret.startswith("whsec_")
    assert created["webhook"]["ingestPath"] == f"/api/v1/ingest/webhook/{source['id']}"
    assert source["service"] == "webhook"
    assert source["status"] == "online"

    # Le secret fonctionne (le webhook l'accepte)…
    assert await _deliver(client, created["webhook"]["ingestPath"], secret, 1) == 202
    # … mais n'est plus jamais renvoyé ni écrit ailleurs.
    listing = await client.get(SOURCES)
    assert source["id"] in listing.text
    assert secret not in listing.text
    assert secret not in caplog.text
    assert secret[6:] not in caplog.text
    journal = await _org_journal(seed_sessions, world)
    assert [(r.action, str(r.subject_id)) for r in journal] == [("source_created", source["id"])]
    assert secret not in str(journal)


@pytest.mark.parametrize(
    ("body", "code"),
    [
        ({"service": "gcp", "name": "Projet"}, "connector_unavailable"),  # D-13
        ({"service": "aws", "name": "Prod"}, "connector_unavailable"),  # 3.2
        ({"service": "github", "name": "Org"}, "connector_unavailable"),  # 3.1
        ({"service": "azure", "name": "x"}, "invalid_request"),
        ({"service": "webhook", "name": "x", "fieldMapping": {"ip": "a..b"}}, "invalid_request"),
        ({"service": "webhook", "name": "x", "fieldMapping": {"user": "a"}}, "invalid_request"),
        ({"service": "webhook", "name": "x", "credentials": {"k": "v"}}, "invalid_request"),
        ({"service": "webhook"}, "invalid_request"),
    ],
)
async def test_invalid_or_unavailable_sources_are_refused(
    body: dict[str, Any], code: str, world: World, seed_sessions: Sessions
) -> None:
    client = world.a.client
    before = (await client.get(SOURCES)).json()
    response = await client.post(SOURCES, json=body, headers=csrf(client))
    assert response.status_code == 422, response.text
    assert response.json()["error"] == code
    assert (await client.get(SOURCES)).json() == before
    assert await _org_journal(seed_sessions, world) == []


async def test_list_shows_the_organization_sources_without_secrets(world: World) -> None:
    listing = (await world.a.client.get(SOURCES)).json()
    assert {s["id"] for s in listing["items"]} == {str(s) for s in world.a.sources}
    aws = next(s for s in listing["items"] if s["service"] == "aws")
    assert aws["status"] == "error"
    assert aws["error"].startswith("Accès refusé")
    assert "chiffre" not in str(listing)


# --- Rotation ------------------------------------------------------------------------------


async def test_rotation_invalidates_the_old_secret_immediately(
    world: World, seed_sessions: Sessions, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    client = world.a.client
    created = (await _create(client)).json()
    path = created["webhook"]["ingestPath"]
    old = created["webhook"]["secret"]
    assert await _deliver(client, path, old, 1) == 202

    response = await client.post(
        f"{SOURCES}/{created['source']['id']}/rotate-secret", headers=csrf(client)
    )
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    new = response.json()["secret"]
    assert response.json()["ingestPath"] == path
    assert new != old

    assert await _deliver(client, path, old, 2) == 401
    assert await _deliver(client, path, new, 3) == 202
    for secret in (old, new):
        assert secret not in caplog.text
    journal = await _org_journal(seed_sessions, world)
    assert [r.action for r in journal] == ["source_created", "webhook_secret_rotated"]
    assert old not in str(journal)
    assert new not in str(journal)


async def test_only_a_webhook_has_a_secret_to_rotate(world: World) -> None:
    client = world.a.client
    aws = world.a.sources[0]
    response = await client.post(f"{SOURCES}/{aws}/rotate-secret", headers=csrf(client))
    assert response.status_code == 404
    assert response.json() == {"error": "not_found"}


# --- Reconnexion ---------------------------------------------------------------------------


async def test_reconnect_relaunches_a_source_in_error(
    world: World, seed_sessions: Sessions
) -> None:
    client = world.a.client
    aws = world.a.sources[0]
    response = await client.post(f"{SOURCES}/{aws}/reconnect", headers=csrf(client))
    assert response.status_code == 200, response.text
    source = response.json()["source"]
    assert source["status"] == "syncing"
    assert "error" not in source
    journal = await _org_journal(seed_sessions, world)
    assert [(r.action, str(r.subject_id)) for r in journal] == [
        ("source_reconnect_requested", str(aws))
    ]
    assert journal[0].metadata == {"from": "error"}


async def test_reconnect_is_refused_for_a_healthy_source(
    world: World, seed_sessions: Sessions
) -> None:
    client = world.a.client
    webhook = world.a.sources[1]  # en ligne
    response = await client.post(f"{SOURCES}/{webhook}/reconnect", headers=csrf(client))
    assert response.status_code == 409
    assert response.json() == {"error": "source_not_in_error"}
    assert await _org_journal(seed_sessions, world) == []


# --- Catalogue -----------------------------------------------------------------------------


async def test_connectors_publish_their_permissions(world: World) -> None:
    catalogue = (await world.a.client.get(f"{PREFIX}/connectors")).json()["items"]
    by_service = {c["service"]: c for c in catalogue}
    assert by_service["webhook"]["available"] is True
    assert by_service["webhook"]["permissions"] == []
    assert by_service["gcp"]["available"] is False

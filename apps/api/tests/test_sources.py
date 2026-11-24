"""Sources : création (webhook), rotation du secret, reconnexion, catalogue des connecteurs.

Le secret d'un webhook est montré UNE fois (à la création, puis à chaque rotation), avec
`Cache-Control: no-store`. Il n'apparaît ni dans les logs, ni dans le journal, ni dans
`GET /sources`. Après une rotation, l'ancien secret est refusé immédiatement.
"""

import json
import logging
from typing import Any

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from api_support import NOW, ClientFactory
from auth_support import PREFIX, csrf
from aws_support import ACCESS_KEY_ID, SECRET_ACCESS_KEY
from clearsoc_shared.crypto import CredentialCipher
from connectors_support import encode, signed_headers
from github_support import CLASSIC_TOKEN, FINE_GRAINED_TOKEN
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
        ({"service": "aws", "name": "Prod"}, "invalid_request"),  # 3.2 : clés requises
        ({"service": "github", "name": "Org"}, "invalid_request"),  # 3.1 : jeton requis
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


# --- GitHub (3.1) ---------------------------------------------------------------------------


async def _create_github(client: httpx.AsyncClient, **body: Any) -> httpx.Response:
    payload = {
        "service": "github",
        "name": "GitHub Acme",
        "organization": "acme-corp",
        "token": FINE_GRAINED_TOKEN,
        **body,
    }
    return await client.post(SOURCES, json=payload, headers=csrf(client))


async def _stored_credentials(seed: Sessions, source_id: str) -> bytes:
    async with seed() as session:
        stored = (
            await session.execute(
                text("SELECT credentials_encrypted FROM sources WHERE id = :id"), {"id": source_id}
            )
        ).scalar_one()
    assert isinstance(stored, bytes)
    return stored


async def test_github_source_is_created_with_its_token_encrypted_and_never_returned(
    world: World,
    seed_sessions: Sessions,
    cipher: CredentialCipher,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    client = world.a.client
    response = await _create_github(client)
    assert response.status_code == 201, response.text
    assert response.headers["cache-control"] == "no-store"
    created = response.json()
    assert set(created) == {"source"}
    source = created["source"]
    assert (source["service"], source["account"], source["status"]) == (
        "github",
        "acme-corp",
        "syncing",
    )
    assert source["lastSyncAt"] is None

    # Chiffré en base, déchiffrable avec la clé de l'application.
    stored = await _stored_credentials(seed_sessions, source["id"])
    assert FINE_GRAINED_TOKEN.encode() not in stored
    assert cipher.read_credentials(stored) == {
        "organization": "acme-corp",
        "token": FINE_GRAINED_TOKEN,
    }
    # Jamais renvoyé, jamais journalisé, jamais dans les logs.
    listing = await client.get(SOURCES)
    journal = await _org_journal(seed_sessions, world)
    assert [(r.action, str(r.subject_id)) for r in journal] == [("source_created", source["id"])]
    everything = response.text + listing.text + str(journal) + caplog.text
    assert FINE_GRAINED_TOKEN not in everything
    assert FINE_GRAINED_TOKEN[11:] not in everything


async def test_a_classic_token_is_accepted_at_creation(world: World) -> None:
    response = await _create_github(world.a.client, token=CLASSIC_TOKEN)
    assert response.status_code == 201, response.text
    assert CLASSIC_TOKEN not in response.text


@pytest.mark.parametrize(
    ("body", "field"),
    [
        ({"token": "not-a-token"}, "body.github.token"),
        ({"token": FINE_GRAINED_TOKEN + "\r\nX-Evil: 1"}, "body.github.token"),
        ({"token": "gh" + "s_" + "a" * 36}, "body.github.token"),
        ({"token": "x" * 10_000}, "body.github.token"),
        ({"token": 42}, "body.github.token"),
        ({"organization": "evil.example"}, "body.github.organization"),
        ({"organization": "acme/../users"}, "body.github.organization"),
        ({"organization": ""}, "body.github.organization"),
        ({"credentials": {"token": FINE_GRAINED_TOKEN}}, "body.github.<inconnu>"),
    ],
)
async def test_invalid_github_credentials_are_refused_without_echo(
    body: dict[str, Any],
    field: str,
    world: World,
    seed_sessions: Sessions,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    client = world.a.client
    before = (await client.get(SOURCES)).json()
    response = await _create_github(client, **body)
    assert response.status_code == 422, response.text
    assert response.json()["error"] == "invalid_request"
    assert field in response.json()["fields"]
    assert FINE_GRAINED_TOKEN not in response.text + caplog.text
    assert "not-a-token" not in response.text
    assert (await client.get(SOURCES)).json() == before
    assert await _org_journal(seed_sessions, world) == []


async def test_an_unavailable_feature_is_shown_as_a_notice_on_an_online_source(
    world: World, seed_sessions: Sessions
) -> None:
    client = world.a.client
    source = (await _create_github(client)).json()["source"]
    message = "Secret scanning indisponible avec votre offre GitHub."
    state = {
        "features": {
            "dependabot": {"available": True, "message": None},
            "secret_scanning": {"available": False, "message": message},
        }
    }
    async with seed_sessions() as session, session.begin():
        await session.execute(
            text(
                "UPDATE sources SET status = 'online', sync_state = CAST(:s AS jsonb)"
                " WHERE id = :id"
            ),
            {"s": json.dumps(state), "id": source["id"]},
        )
    listed = next(s for s in (await client.get(SOURCES)).json()["items"] if s["id"] == source["id"])
    assert listed["status"] == "online"
    assert listed["notice"] == message
    assert "error" not in listed


# --- Remplacement du jeton GitHub (3.1) -----------------------------------------------------

NEW_TOKEN = FINE_GRAINED_TOKEN.replace("Zz9", "Yy8")


async def test_github_token_is_replaced_encrypted_and_never_returned(
    world: World,
    seed_sessions: Sessions,
    cipher: CredentialCipher,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    client = world.a.client
    created = (await _create_github(client)).json()["source"]
    async with seed_sessions() as session, session.begin():
        await session.execute(
            text("UPDATE sources SET status = 'error', error = 'jeton refusé' WHERE id = :id"),
            {"id": created["id"]},
        )
    old = await _stored_credentials(seed_sessions, created["id"])

    response = await client.put(
        f"{SOURCES}/{created['id']}/credentials", json={"token": NEW_TOKEN}, headers=csrf(client)
    )
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    source = response.json()["source"]
    assert (source["status"], source["account"]) == ("syncing", "acme-corp")
    assert "error" not in source

    stored = await _stored_credentials(seed_sessions, created["id"])
    assert stored != old
    assert cipher.read_credentials(stored) == {"organization": "acme-corp", "token": NEW_TOKEN}
    assert FINE_GRAINED_TOKEN not in str(cipher.read_credentials(stored))
    journal = await _org_journal(seed_sessions, world)
    assert [r.action for r in journal] == ["source_created", "source_credentials_replaced"]
    assert journal[1].metadata == {"service": "github", "from": "error"}
    everything = response.text + str(journal) + caplog.text + (await client.get(SOURCES)).text
    for token in (FINE_GRAINED_TOKEN, NEW_TOKEN):
        assert token not in everything
        assert token[11:] not in everything


@pytest.mark.parametrize(
    ("body", "field"),
    [
        ({"token": "not-a-token"}, "body.token"),
        ({"token": NEW_TOKEN + "\r\nX-Evil: 1"}, "body.token"),
        ({"token": 42}, "body.token"),
        ({}, "body.token"),
        ({"token": NEW_TOKEN, "organization": "evil-org"}, "body.<inconnu>"),
    ],
)
async def test_an_invalid_replacement_token_changes_nothing(
    body: dict[str, Any],
    field: str,
    world: World,
    seed_sessions: Sessions,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    client = world.a.client
    target = str(world.a.sources[2])
    before = await _stored_credentials(seed_sessions, target)
    response = await client.put(f"{SOURCES}/{target}/credentials", json=body, headers=csrf(client))
    assert response.status_code == 422, response.text
    assert response.json() == {"error": "invalid_request", "fields": [field]}
    assert await _stored_credentials(seed_sessions, target) == before
    assert await _org_journal(seed_sessions, world) == []
    assert "not-a-token" not in response.text + caplog.text
    assert NEW_TOKEN not in response.text + caplog.text


@pytest.mark.parametrize("index", [1])  # webhook : rien à remplacer (AWS : tests plus bas)
async def test_only_a_github_source_has_a_token_to_replace(
    index: int, world: World, seed_sessions: Sessions
) -> None:
    client = world.a.client
    target = str(world.a.sources[index])
    before = await _stored_credentials(seed_sessions, target)
    response = await client.put(
        f"{SOURCES}/{target}/credentials", json={"token": NEW_TOKEN}, headers=csrf(client)
    )
    assert response.status_code == 404
    assert response.json() == {"error": "not_found"}
    assert await _stored_credentials(seed_sessions, target) == before


async def test_replacing_requires_the_csrf_token(world: World, seed_sessions: Sessions) -> None:
    client = world.a.client
    target = str(world.a.sources[2])
    before = await _stored_credentials(seed_sessions, target)
    response = await client.put(f"{SOURCES}/{target}/credentials", json={"token": NEW_TOKEN})
    assert response.status_code == 403
    assert await _stored_credentials(seed_sessions, target) == before


# --- AWS (3.2) -------------------------------------------------------------------------------

NEW_KEY_ID = "AKIA" + "TESTONLY" + "00000002"
NEW_SECRET = "N3wOnly0" * 5


async def _create_aws(client: httpx.AsyncClient, **body: Any) -> httpx.Response:
    payload = {
        "service": "aws",
        "name": "Prod",
        "accessKeyId": ACCESS_KEY_ID,
        "secretAccessKey": SECRET_ACCESS_KEY,
        "region": "eu-west-3",
        **body,
    }
    return await client.post(SOURCES, json=payload, headers=csrf(client))


async def test_aws_source_is_created_encrypted_with_a_masked_key(
    world: World,
    seed_sessions: Sessions,
    cipher: CredentialCipher,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    client = world.a.client
    response = await _create_aws(client)
    assert response.status_code == 201, response.text
    created = response.json()
    assert set(created) == {"source"}
    source = created["source"]
    masked = ACCESS_KEY_ID[:4] + "••••" + ACCESS_KEY_ID[-4:]
    assert (source["service"], source["status"], source["account"]) == (
        "aws",
        "syncing",
        f"{masked} · eu-west-3",
    )
    stored = await _stored_credentials(seed_sessions, source["id"])
    assert SECRET_ACCESS_KEY.encode() not in stored
    assert cipher.read_credentials(stored) == {
        "access_key_id": ACCESS_KEY_ID,
        "secret_access_key": SECRET_ACCESS_KEY,
        "region": "eu-west-3",
    }
    journal = await _org_journal(seed_sessions, world)
    assert [(r.action, r.metadata) for r in journal] == [("source_created", {"service": "aws"})]
    everything = response.text + (await client.get(SOURCES)).text + str(journal) + caplog.text
    assert SECRET_ACCESS_KEY not in everything
    assert ACCESS_KEY_ID not in everything


@pytest.mark.parametrize(
    ("body", "field"),
    [
        ({"accessKeyId": "ASIA" + "TESTONLY" + "00000001"}, "body.aws.accessKeyId"),
        ({"accessKeyId": "x"}, "body.aws.accessKeyId"),
        ({"secretAccessKey": "court"}, "body.aws.secretAccessKey"),
        ({"secretAccessKey": SECRET_ACCESS_KEY + "\r\nX: y"}, "body.aws.secretAccessKey"),
        ({"region": "eu-west-99"}, "body.aws.region"),
        ({"region": "https://evil.example"}, "body.aws.region"),
        ({"endpointUrl": "https://evil.example"}, "body.aws.<inconnu>"),
        ({"region": 3}, "body.aws.region"),
    ],
)
async def test_invalid_aws_credentials_are_refused_without_echo(
    body: dict[str, Any],
    field: str,
    world: World,
    seed_sessions: Sessions,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    client = world.a.client
    before = (await client.get(SOURCES)).json()
    response = await _create_aws(client, **body)
    assert response.status_code == 422, response.text
    assert response.json() == {"error": "invalid_request", "fields": [field]}
    assert SECRET_ACCESS_KEY not in response.text + caplog.text
    assert "evil.example" not in response.text
    assert (await client.get(SOURCES)).json() == before
    assert await _org_journal(seed_sessions, world) == []


async def test_aws_keys_are_replaced_and_the_masked_key_follows(
    world: World,
    seed_sessions: Sessions,
    cipher: CredentialCipher,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    client = world.a.client
    target = str(world.a.sources[0])  # AWS, en erreur
    response = await client.put(
        f"{SOURCES}/{target}/credentials",
        json={"accessKeyId": NEW_KEY_ID, "secretAccessKey": NEW_SECRET},
        headers=csrf(client),
    )
    assert response.status_code == 200, response.text
    source = response.json()["source"]
    assert source["status"] == "syncing"
    assert "error" not in source
    assert source["account"] == f"{NEW_KEY_ID[:4]}••••{NEW_KEY_ID[-4:]} · eu-west-3"
    stored = await _stored_credentials(seed_sessions, target)
    assert cipher.read_credentials(stored) == {
        "access_key_id": NEW_KEY_ID,
        "secret_access_key": NEW_SECRET,
        "region": "eu-west-3",
    }
    journal = await _org_journal(seed_sessions, world)
    assert [(r.action, r.metadata) for r in journal] == [
        ("source_credentials_replaced", {"service": "aws", "from": "error"})
    ]
    everything = response.text + str(journal) + caplog.text
    for secret in (NEW_SECRET, NEW_KEY_ID):
        assert secret not in everything


@pytest.mark.parametrize(
    ("body", "field"),
    [
        ({"token": FINE_GRAINED_TOKEN}, "body.<inconnu>"),  # un jeton GitHub sur une source AWS
        ({"accessKeyId": NEW_KEY_ID}, "body.secretAccessKey"),
        ({"accessKeyId": "x", "secretAccessKey": NEW_SECRET}, "body.accessKeyId"),
        (
            {"accessKeyId": NEW_KEY_ID, "secretAccessKey": NEW_SECRET, "region": "us-east-1"},
            "body.<inconnu>",
        ),
    ],
)
async def test_an_invalid_aws_replacement_changes_nothing(
    body: dict[str, Any], field: str, world: World, seed_sessions: Sessions
) -> None:
    client = world.a.client
    target = str(world.a.sources[0])
    before = await _stored_credentials(seed_sessions, target)
    response = await client.put(f"{SOURCES}/{target}/credentials", json=body, headers=csrf(client))
    assert response.status_code == 422, response.text
    assert field in response.json()["fields"]
    assert await _stored_credentials(seed_sessions, target) == before
    assert NEW_SECRET not in response.text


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

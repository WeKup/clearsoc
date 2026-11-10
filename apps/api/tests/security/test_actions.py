"""`POST /incidents/{id}/actions` : actions de réponse PRÉPARÉES, jamais exécutées (Phase 1).

Le front n'envoie qu'un identifiant d'action pris dans une liste blanche et des paramètres
validés par le schéma strict de CETTE action. L'API vérifie que l'incident est celui de
l'organisation (404 sinon, voir test_idor.py) et que la cible fait partie de l'incident,
écrit une ligne `action_prepared` dans le journal de l'incident (même transaction) et
renvoie un aperçu lisible. Aucune commande, aucun shell, aucun appel de SDK : l'exécution
arrivera avec les connecteurs, après validation humaine (Phase 3).
"""

from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from api_support import ClientFactory
from auth_support import PREFIX, csrf
from world import ACCESS_KEY_ID, World, build_world

pytestmark = pytest.mark.docker
Sessions = async_sessionmaker[AsyncSession]


@pytest.fixture
async def world(make_client: ClientFactory, seed_sessions: Sessions) -> World:
    return await build_world(make_client, seed_sessions)


async def _prepare(world: World, body: Any, index: int = 0) -> Any:
    client = world.a.client
    return await client.post(
        f"{PREFIX}/incidents/{world.a.incidents[index]}/actions", json=body, headers=csrf(client)
    )


async def _journal(seed: Sessions, world: World) -> list[Any]:
    async with seed() as session:
        rows = await session.execute(
            text(
                "SELECT actor_type, actor_id, metadata FROM incident_activity"
                " WHERE organization_id = :o AND action = 'action_prepared' ORDER BY seq"
            ),
            {"o": world.a.org_id},
        )
        return list(rows)


# --- Liste blanche et schémas ----------------------------------------------------------------


@pytest.mark.parametrize(
    "action_id",
    [
        "ACTION_DELETE_EVERYTHING",
        "action_block_ip",
        "ACTION_BLOCK_IP ",
        "aws iam delete-user",
        "rm -rf /",
        "",
        None,
        42,
    ],
)
async def test_unknown_action_is_a_clean_422(
    action_id: Any, world: World, seed_sessions: Sessions
) -> None:
    response = await _prepare(world, {"actionId": action_id, "params": {"ip": "203.0.113.42"}})
    assert response.status_code == 422, response.text
    assert response.json()["error"] == "invalid_request"
    assert "Traceback" not in response.text
    assert await _journal(seed_sessions, world) == []


@pytest.mark.parametrize(
    "body",
    [
        {"actionId": "ACTION_BLOCK_IP"},
        {"actionId": "ACTION_BLOCK_IP", "params": {}},
        {"actionId": "ACTION_BLOCK_IP", "params": {"ip": "203.0.113.42", "port": 22}},
        {"actionId": "ACTION_BLOCK_IP", "params": {"accessKeyId": ACCESS_KEY_ID}},
        {"actionId": "ACTION_BLOCK_IP", "params": {"ip": 3405803818}},
        {"actionId": "ACTION_BLOCK_IP", "params": "203.0.113.42"},
        {"actionId": "ACTION_DISABLE_ACCESS_KEY", "params": {"ip": "203.0.113.42"}},
        {"actionId": "ACTION_CLOSE_PUBLIC_ACCESS", "params": {"resource": None}},
        {"actionId": "ACTION_BLOCK_IP", "params": {"ip": "203.0.113.42"}, "command": "ls"},
    ],
)
async def test_each_action_has_its_own_strict_schema(body: Any, world: World) -> None:
    response = await _prepare(world, body)
    assert response.status_code == 422, response.text


@pytest.mark.parametrize(
    "ip",
    [
        "10.0.0.1",
        "172.16.4.2",
        "192.168.1.10",
        "100.64.0.1",  # CGNAT
        "127.0.0.1",
        "0.0.0.0",  # noqa: S104 - une valeur refusée, pas une adresse d'écoute
        "169.254.169.254",  # métadonnées du cloud
        "224.0.0.1",
        "239.255.255.250",
        "255.255.255.255",
        "240.0.0.1",
        "::1",
        "::",
        "fe80::1",
        "fc00::1",
        "fd12:3456::1",
        "ff02::1",
        "::ffff:10.0.0.1",
        "::ffff:127.0.0.1",
        "203.0.113.0/24",
        "203.000.113.042",
        " 203.0.113.42",
        "203.0.113.42; rm -rf /",
        "$(curl evil.example)",
        "203.0.113.42\n",
        "localhost",
    ],
)
async def test_block_ip_refuses_non_public_or_malformed_addresses(ip: str, world: World) -> None:
    response = await _prepare(world, {"actionId": "ACTION_BLOCK_IP", "params": {"ip": ip}})
    assert response.status_code == 422, (ip, response.text)


@pytest.mark.parametrize(
    "key",
    [
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",  # une clé SECRÈTE : jamais acceptée
        "AKIAIOSFODNN7EXAMPL",
        "AKIAIOSFODNN7EXAMPLEX",
        "akiaiosfodnn7example",
        "AKIA IOSFODNN7EXAMP",
        "AKIAIOSFODNN7EXAMP0",  # 0 n'existe pas dans l'alphabet des identifiants AWS
        "",
    ],
)
async def test_disable_key_takes_a_key_id_never_a_secret(
    key: str, world: World, seed_sessions: Sessions
) -> None:
    response = await _prepare(
        world, {"actionId": "ACTION_DISABLE_ACCESS_KEY", "params": {"accessKeyId": key}}
    )
    assert response.status_code == 422, (key, response.text)
    if len(key) > 8:
        assert key not in response.text


@pytest.mark.parametrize(
    "resource", ["", "-bucket", "bucket name", "bucket;ls", "bucket$(id)", "b" * 300, "../etc"]
)
async def test_close_public_access_validates_the_resource_name(resource: str, world: World) -> None:
    response = await _prepare(
        world, {"actionId": "ACTION_CLOSE_PUBLIC_ACCESS", "params": {"resource": resource}}
    )
    assert response.status_code == 422, (resource, response.text)


# --- La cible doit faire partie de l'incident ------------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        {"actionId": "ACTION_BLOCK_IP", "params": {"ip": "198.51.100.77"}},
        # L'IP de l'attaquant de B : publique, valide, mais pas dans l'incident de A.
        {"actionId": "ACTION_BLOCK_IP", "params": {"ip": "192.0.2.250"}},
        {
            "actionId": "ACTION_DISABLE_ACCESS_KEY",
            "params": {"accessKeyId": "AKIAI44QH8DHBEXAMPLE"},
        },
        {"actionId": "ACTION_CLOSE_PUBLIC_ACCESS", "params": {"resource": "another-bucket"}},
    ],
)
async def test_target_outside_the_incident_is_refused(
    body: Any, world: World, seed_sessions: Sessions
) -> None:
    response = await _prepare(world, body)
    assert response.status_code == 422, response.text
    assert response.json() == {"error": "target_not_in_incident"}
    assert await _journal(seed_sessions, world) == []


async def test_credential_lookup_stays_in_the_organization(
    world: World, api_sessions: Sessions
) -> None:
    """`incident_has_credential` (SECURITY DEFINER) calcule l'empreinte avec le sel de
    l'organisation COURANTE, sans jamais le renvoyer. B a la même clé dans ses incidents :
    vue depuis A, elle ne rattache aucun incident de B."""
    from clearsoc_db.tenancy import tenant_session

    sql = text("SELECT incident_has_credential(:i, :k)")
    own = world.a.incident_ids[world.a.incidents[0]]
    foreign = world.b.incident_ids[world.b.incidents[0]]
    async with tenant_session(api_sessions, world.a.org_id) as session:
        assert (await session.execute(sql, {"i": own, "k": ACCESS_KEY_ID})).scalar_one() is True
        assert (
            await session.execute(sql, {"i": foreign, "k": ACCESS_KEY_ID})
        ).scalar_one() is False
        assert (
            await session.execute(sql, {"i": own, "k": "AKIAI44QH8DHBEXAMPLE"})
        ).scalar_one() is False
        # Le sel lui-même reste illisible pour l'API.
        with pytest.raises(DBAPIError, match="permission denied"):
            await session.execute(text("SELECT entity_salt FROM organizations"))
    async with api_sessions() as session, session.begin():
        # Sans organisation fixée : rien ne correspond.
        assert (await session.execute(sql, {"i": own, "k": ACCESS_KEY_ID})).scalar_one() is False


# --- Préparée, journalisée, jamais exécutée --------------------------------------------------


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        (
            {"actionId": "ACTION_DISABLE_ACCESS_KEY", "params": {"accessKeyId": ACCESS_KEY_ID}},
            "AKIA••••MPLE",
        ),
        ({"actionId": "ACTION_BLOCK_IP", "params": {"ip": "203.0.113.42"}}, "203.0.113.42"),
        ({"actionId": "ACTION_CLOSE_PUBLIC_ACCESS", "params": {"resource": "BUCKET"}}, "BUCKET"),
    ],
)
async def test_valid_action_is_prepared_and_journaled(
    body: Any, expected: str, world: World, seed_sessions: Sessions
) -> None:
    if body["params"].get("resource") == "BUCKET":
        body = {**body, "params": {"resource": world.a.bucket}}
        expected = world.a.bucket
    response = await _prepare(world, body)
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    payload = response.json()
    assert payload["status"] == "prepared"
    assert payload["actionId"] == body["actionId"]
    assert payload["incidentId"] == world.a.incidents[0]
    assert expected in payload["preview"]
    assert "Rien n'est exécuté" in payload["preview"]
    # L'identifiant complet de la clé n'est ni renvoyé ni journalisé : masqué comme ailleurs.
    assert ACCESS_KEY_ID not in response.text

    rows = await _journal(seed_sessions, world)
    assert len(rows) == 1
    actor_type, actor_id, metadata = rows[0]
    assert (actor_type, actor_id) == ("user", str(world.a.user_id))
    assert metadata["actionId"] == body["actionId"]
    assert metadata["status"] == "prepared"
    assert ACCESS_KEY_ID not in str(metadata)


async def test_activity_shows_the_prepared_action(world: World) -> None:
    await _prepare(world, {"actionId": "ACTION_BLOCK_IP", "params": {"ip": "203.0.113.42"}})
    activity = (
        await world.a.client.get(f"{PREFIX}/incidents/{world.a.incidents[0]}/activity")
    ).json()
    prepared = [a for a in activity["items"] if a["action"] == "action_prepared"]
    assert prepared[0]["details"] == {"actionId": "ACTION_BLOCK_IP"}
    assert prepared[0]["actor"]["type"] == "user"


async def test_journal_failure_means_no_prepared_answer(
    world: World, monkeypatch: pytest.MonkeyPatch, seed_sessions: Sessions
) -> None:
    from clearsoc_api.services import journal

    async def failing(*_: Any, **__: Any) -> None:
        raise RuntimeError("journal indisponible")

    monkeypatch.setattr(journal, "_insert", failing)
    response = await _prepare(
        world, {"actionId": "ACTION_BLOCK_IP", "params": {"ip": "203.0.113.42"}}
    )
    assert response.status_code == 500
    assert response.json() == {"error": "internal"}
    assert await _journal(seed_sessions, world) == []


def test_registry_is_a_closed_whitelist() -> None:
    from clearsoc_api.services.actions import ACTIONS

    assert sorted(ACTIONS) == [
        "ACTION_BLOCK_IP",
        "ACTION_CLOSE_PUBLIC_ACCESS",
        "ACTION_DISABLE_ACCESS_KEY",
    ]


@pytest.mark.xfail(
    strict=True,
    reason=(
        "Condition de la Phase 3 (decisions.md, 2.8 C) : ACTION_BLOCK_IP accepte aujourd'hui "
        "les plages de documentation (RFC 5737, RFC 3849) parce que le simulateur s'en sert. "
        "Quand l'exécution réelle arrivera, elles devront être refusées hors source de "
        "démonstration. strict : le jour où c'est fait, ce test passe et l'échec oblige à "
        "retirer ce marqueur."
    ),
)
@pytest.mark.parametrize("ip", ["192.0.2.10", "198.51.100.7", "203.0.113.42", "2001:db8::1"])
def test_documentation_ranges_are_refused_outside_the_demo(ip: str) -> None:
    from pydantic import ValidationError

    from clearsoc_api.services.actions import BlockIpParams

    with pytest.raises(ValidationError):
        BlockIpParams.model_validate({"ip": ip})

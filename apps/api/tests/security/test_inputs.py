"""Entrées hostiles sur les routes de la partie B. Écrits avant les routes.

- Curseur de pagination : opaque et signé. Inventé, tronqué, modifié, venu d'une autre
  organisation ou d'autres filtres : 400 `invalid_cursor`, jamais une erreur 500.
- Paramètres : liste blanche. Un paramètre inconnu, un tri ou un filtre hors liste, une
  limite hors bornes : 422.
- Corps : Pydantic strict (pas de conversion « "true" → True »), champs inconnus refusés,
  longueurs bornées, caractères de contrôle refusés (un NUL ferait échouer PostgreSQL).
- Taille de requête bornée (413), débit par utilisateur borné (429).
- Erreurs : toujours `{"error": …}`, jamais de trace ni de message d'exception.
"""

import base64
import json
import logging
from typing import Any

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from api_support import ClientFactory
from auth_support import PREFIX, csrf, signed_up
from clearsoc_api.security.ratelimit import RateLimitRule
from clearsoc_api.security.settings import ApiLimits
from world import World, build_world

pytestmark = pytest.mark.docker
Sessions = async_sessionmaker[AsyncSession]

INCIDENTS = f"{PREFIX}/incidents"
INVALID_CURSOR = {"error": "invalid_cursor"}


@pytest.fixture
async def world(make_client: ClientFactory, seed_sessions: Sessions) -> World:
    return await build_world(make_client, seed_sessions)


async def _first_cursor(client: httpx.AsyncClient, **params: str) -> str:
    page = (await client.get(INCIDENTS, params={"limit": "1", **params})).json()
    assert page["nextCursor"], page
    return str(page["nextCursor"])


def _flip(cursor: str, index: int) -> str:
    raw = bytearray(base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)))
    raw[index] ^= 0x01
    return base64.urlsafe_b64encode(bytes(raw)).decode().rstrip("=")


# --- Curseur -------------------------------------------------------------------------------


async def test_a_genuine_cursor_works(world: World) -> None:
    cursor = await _first_cursor(world.a.client)
    page = await world.a.client.get(INCIDENTS, params={"limit": "1", "cursor": cursor})
    assert page.status_code == 200
    assert page.json()["items"][0]["id"] == world.a.incidents[1]


@pytest.mark.parametrize(
    "forged",
    [
        "abc",
        "A" * 600,
        "not a cursor!",
        "%00%00",
        base64.urlsafe_b64encode(b'{"k":["2026-01-01T00:00:00Z","x"]}').decode().rstrip("="),
        base64.urlsafe_b64encode(b"\x00" * 64).decode().rstrip("="),
        "' OR '1'='1",
    ],
)
async def test_invented_cursor_gives_a_clean_400(forged: str, world: World) -> None:
    response = await world.a.client.get(INCIDENTS, params={"cursor": forged})
    assert response.status_code == 400, response.text
    assert response.json() == INVALID_CURSOR


async def test_altered_or_truncated_cursor_gives_a_clean_400(world: World) -> None:
    cursor = await _first_cursor(world.a.client)
    for altered in (_flip(cursor, 0), _flip(cursor, -1), cursor[:-4], cursor + "AAAA"):
        response = await world.a.client.get(INCIDENTS, params={"cursor": altered})
        assert response.status_code == 400, altered
        assert response.json() == INVALID_CURSOR


async def test_cursor_is_bound_to_the_organization_and_the_filters(world: World) -> None:
    from_b = await _first_cursor(world.b.client)
    response = await world.a.client.get(INCIDENTS, params={"cursor": from_b})
    assert response.json() == INVALID_CURSOR
    unfiltered = await _first_cursor(world.a.client)
    response = await world.a.client.get(
        INCIDENTS, params={"cursor": unfiltered, "severity": "critical"}
    )
    assert response.json() == INVALID_CURSOR
    activity = (await world.a.client.get(f"{INCIDENTS}/{world.a.incidents[0]}/activity")).json()
    assert activity["nextCursor"] is None
    # Un curseur des incidents ne vaut rien pour une autre liste.
    response = await world.a.client.get(
        f"{INCIDENTS}/{world.a.incidents[0]}/activity", params={"cursor": unfiltered}
    )
    assert response.json() == INVALID_CURSOR


# --- Paramètres en liste blanche -----------------------------------------------------------


@pytest.mark.parametrize(
    "params",
    [
        {"limit": "0"},
        {"limit": "101"},
        {"limit": "abc"},
        {"limit": "1e3"},
        {"severity": "bogus"},
        {"status": "deleted"},
        {"sort": "title"},
        {"sort": "created_at; DROP TABLE incidents"},
        {"organization_id": "00000000-0000-0000-0000-000000000000"},
        {"unknown": "1"},
    ],
)
async def test_incident_list_parameters_are_whitelisted(
    params: dict[str, str], world: World
) -> None:
    response = await world.a.client.get(INCIDENTS, params=params)
    assert response.status_code == 422, response.text
    assert response.json()["error"] == "invalid_request"


async def test_sort_whitelist_accepts_its_values(world: World) -> None:
    ascending = (await world.a.client.get(INCIDENTS, params={"sort": "detectedAt"})).json()
    assert [i["id"] for i in ascending["items"]] == world.a.incidents[::-1]
    descending = (await world.a.client.get(INCIDENTS, params={"sort": "-detectedAt"})).json()
    assert [i["id"] for i in descending["items"]] == world.a.incidents


@pytest.mark.parametrize(
    ("path", "params"),
    [
        ("/attacks", {"period": "1y"}),
        ("/attacks", {"type": "phishing"}),
        ("/attacks", {"severity": "info"}),
        ("/attacks", {"limit": "5"}),
        ("/sources", {"status": "online"}),
        ("/team", {"role": "owner"}),
        ("/dashboard", {"tz": "UTC"}),
        ("/me", {"id": "x"}),
    ],
)
async def test_other_lists_refuse_unknown_parameters(
    path: str, params: dict[str, str], world: World
) -> None:
    response = await world.a.client.get(PREFIX + path, params=params)
    assert response.status_code == 422, (path, response.text)


# --- Recherche -----------------------------------------------------------------------------


@pytest.mark.parametrize("q", ["", " ", "a" * 101, "inc\x00ident", "line\nbreak", "\u202eabc"])
async def test_search_input_is_bounded(q: str, world: World) -> None:
    response = await world.a.client.get(f"{PREFIX}/search", params={"q": q})
    assert response.status_code == 422, repr(q)


@pytest.mark.parametrize("q", ["%", "_", "%%", "\\", "\\%", "%_%", "[a-z]", "*"])
async def test_like_wildcards_are_literal(q: str, world: World) -> None:
    """Aucun titre ni nom de A ne contient ces caractères : un joker non échappé, lui,
    renverrait tout."""
    response = await world.a.client.get(f"{PREFIX}/search", params={"q": q})
    assert response.status_code == 200, response.text
    assert response.json() == {"incidents": [], "sources": []}


async def test_search_finds_by_title_public_id_and_source_name(world: World) -> None:
    client = world.a.client
    by_id = (await client.get(f"{PREFIX}/search", params={"q": world.a.incidents[2]})).json()
    assert [i["id"] for i in by_id["incidents"]] == [world.a.incidents[2]]
    marker = world.a.markers[2]  # « source-A… »
    by_name = (await client.get(f"{PREFIX}/search", params={"q": marker.upper()})).json()
    assert [s["name"] for s in by_name["sources"]] == [marker]


async def test_injection_strings_are_plain_text(world: World) -> None:
    for q in ("' OR 1=1 --", "'; DROP TABLE incidents; --", '" OR ""="', "1' UNION SELECT"):
        response = await world.a.client.get(f"{PREFIX}/search", params={"q": q})
        assert response.status_code == 200
        assert response.json() == {"incidents": [], "sources": []}
    assert (await world.a.client.get(INCIDENTS)).json()["total"] == 4


# --- Corps ---------------------------------------------------------------------------------


PREFS = f"{PREFIX}/me/notification-preferences"


@pytest.mark.parametrize(
    "body",
    [
        {"email": "true", "slack": False, "criticalOnly": True},  # strict : pas de conversion
        {"email": 1, "slack": False, "criticalOnly": True},
        {"email": True, "slack": False},  # champ manquant
        {"email": True, "slack": False, "criticalOnly": True, "admin": True},
        [],
        "x",
        None,
    ],
)
async def test_bodies_are_strict(body: Any, world: World) -> None:
    client = world.a.client
    response = await client.put(PREFS, json=body, headers=csrf(client))
    assert response.status_code == 422, response.text
    assert set(response.json()) <= {"error", "fields"}


@pytest.mark.parametrize(
    "name", ["", "   ", "x" * 101, "Grafana\x00", "Grafana\x1b[31m", "Gra\u202efana"]
)
async def test_text_fields_are_bounded_and_clean(name: str, world: World) -> None:
    client = world.a.client
    response = await client.post(
        f"{PREFIX}/sources", json={"service": "webhook", "name": name}, headers=csrf(client)
    )
    assert response.status_code == 422, repr(name)


async def test_unknown_key_is_never_echoed(world: World) -> None:
    client = world.a.client
    secret_key = "AKIAIOSFODNN7EXAMPLE-leaked"
    response = await client.put(
        PREFS,
        json={"email": True, "slack": False, "criticalOnly": True, secret_key: 1},
        headers=csrf(client),
    )
    assert response.status_code == 422
    assert secret_key not in response.text


async def test_non_json_body_is_refused(world: World) -> None:
    client = world.a.client
    for content_type in ("text/plain", "application/x-www-form-urlencoded"):
        response = await client.put(
            PREFS,
            content=b'{"email":true,"slack":false,"criticalOnly":true}',
            headers={**csrf(client), "Content-Type": content_type},
        )
        assert response.status_code == 422, content_type


# --- Taille et débit -----------------------------------------------------------------------


async def test_oversized_body_is_refused_before_parsing(world: World) -> None:
    client = world.a.client
    big = {"service": "webhook", "name": "x", "fieldMapping": {"ip": "a" * 70_000}}
    response = await client.post(f"{PREFIX}/sources", json=big, headers=csrf(client))
    assert response.status_code == 413
    assert response.json() == {"error": "payload_too_large"}


async def test_chunked_oversized_body_is_cut(world: World) -> None:
    client = world.a.client

    async def chunks() -> Any:
        yield b'{"email": true, "pad": "'
        for _ in range(100):
            yield b"x" * 1024
        yield b'"}'

    response = await client.put(
        PREFS, content=chunks(), headers={**csrf(client), "Content-Type": "application/json"}
    )
    assert response.status_code == 413


async def test_requests_are_rate_limited_per_user(
    make_app: Any, make_client: ClientFactory
) -> None:
    app = make_app(limits=ApiLimits(user_reads=RateLimitRule(5, 60)))
    first = await make_client(ip="198.51.100.70", app=app)
    await signed_up(first, "ratelimit")
    codes = [(await first.get(f"{PREFIX}/me")).status_code for _ in range(6)]
    assert codes == [200] * 5 + [429]
    limited = await first.get(f"{PREFIX}/me")
    assert int(limited.headers["Retry-After"]) >= 1
    assert limited.json() == {"error": "too_many_requests"}
    # Un autre utilisateur, depuis la même IP, n'est pas touché : la limite est par personne.
    second = await make_client(ip="198.51.100.70", app=app)
    await signed_up(second, "ratelimit-2")
    assert (await second.get(f"{PREFIX}/me")).status_code == 200


async def test_writes_have_their_own_tighter_limit(
    make_app: Any, make_client: ClientFactory
) -> None:
    app = make_app(limits=ApiLimits(user_writes=RateLimitRule(2, 60)))
    client = await make_client(ip="198.51.100.71", app=app)
    await signed_up(client, "ratelimit-w")
    body = {"email": True, "slack": False, "criticalOnly": True}
    codes = [
        (await client.put(PREFS, json=body, headers=csrf(client))).status_code for _ in range(3)
    ]
    assert codes == [200, 200, 429]
    assert (await client.get(PREFS)).status_code == 200


# --- Erreurs -------------------------------------------------------------------------------


async def test_unexpected_error_reveals_nothing(
    world: World, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    from clearsoc_api.routers import incidents

    async def broken(*_: Any, **__: Any) -> Any:
        raise RuntimeError("SELECT hashed_password FROM users -- trace interne")

    monkeypatch.setattr(incidents, "list_incidents", broken)
    caplog.set_level(logging.DEBUG)
    response = await world.a.client.get(INCIDENTS)
    assert response.status_code == 500
    assert response.json() == {"error": "internal"}
    assert "hashed_password" not in response.text
    assert "Traceback" not in response.text
    assert "hashed_password" not in caplog.text


@pytest.mark.parametrize(
    ("method", "path", "status", "code"),
    [
        ("GET", "/nope", 404, "not_found"),
        ("DELETE", "/incidents", 405, "method_not_allowed"),
        ("PATCH", "/sources", 405, "method_not_allowed"),
    ],
)
async def test_framework_errors_use_the_same_format(
    method: str, path: str, status: int, code: str, world: World
) -> None:
    client = world.a.client
    response = await client.request(method, PREFIX + path, headers=csrf(client))
    assert response.status_code == status
    assert json.loads(response.text) == {"error": code}

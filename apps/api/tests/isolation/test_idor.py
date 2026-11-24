"""IDOR : aucune route ne laisse l'organisation A lire ou modifier quoi que ce soit de B.

Écrits AVANT les routes (étape 2.8, A2). La liste des cas est confrontée à la liste RÉELLE
des routes de l'application : une route ajoutée plus tard sans cas d'isolation fait échouer
`test_every_route_has_an_isolation_case`.

- Route avec un identifiant (`{id}`) : l'identifiant d'une ressource de B, utilisé depuis A,
  donne un 404 identique octet pour octet à celui d'un identifiant qui n'existe nulle part
  (jamais 403 : l'existence ne fuit pas). Un témoin vérifie d'abord que la même route
  fonctionne avec la ressource de A : un 404 « route absente » ne peut pas passer pour un
  succès.
- Route sans identifiant (listes, recherche, tableau de bord, profil…) : la réponse à A ne
  contient aucune des chaînes propres à B (e-mail, noms, titres, IP, UUID).
- Après toutes les tentatives, l'état de B est inchangé.
"""

import uuid
from dataclasses import dataclass, field
from typing import Any

import httpx
import pytest
from fastapi.routing import APIRoute, iter_route_contexts
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from api_support import ClientFactory
from auth_support import NOT_FOUND, PREFIX, csrf
from aws_support import ACCESS_KEY_ID, SECRET_ACCESS_KEY
from github_support import FINE_GRAINED_TOKEN
from world import Tenant, World, build_world, snapshot

pytestmark = pytest.mark.docker
Sessions = async_sessionmaker[AsyncSession]

# Routes sans donnée d'organisation à isoler, avec la raison.
PUBLIC: dict[tuple[str, str], str] = {
    ("POST", "/auth/register"): "crée une organisation neuve",
    ("POST", "/auth/login"): "avant toute organisation (tests : security/test_auth.py)",
    ("POST", "/auth/refresh"): "jeton opaque de la session (tests : security/test_auth.py)",
    ("POST", "/auth/logout"): "session courante seulement (tests : security/test_auth.py)",
    ("POST", "/auth/password"): "utilisateur courant seulement (tests : security/test_auth.py)",
    ("GET", "/connectors"): "catalogue statique, identique pour tous",
    ("POST", "/ingest/webhook/{source_id}"): "signature HMAC (tests : security/test_webhook.py)",
}


@dataclass(frozen=True)
class ItemCase:
    """Route visant UNE ressource : `{id}` = incident (`inc-…`) ou source (UUID)."""

    resource: str  # "incident" ou "source"
    body: dict[str, Any] | None = None
    # Index de la ressource de A utilisée par le témoin (chaque mutation a la sienne). Pour
    # une source, c'est aussi celle de B visée (0 : AWS, 1 : webhook).
    own_index: int = 0


@dataclass(frozen=True)
class ListCase:
    """Route sans identifiant : rien de B ne doit apparaître dans la réponse à A."""

    query: dict[str, str] = field(default_factory=dict)
    body: dict[str, Any] | None = None
    # La réponse du témoin doit contenir au moins une chaîne de A (preuve qu'on lit bien).
    shows_own_data: bool = True


ITEM_CASES: dict[tuple[str, str], ItemCase] = {
    ("GET", "/incidents/{id}"): ItemCase("incident"),
    ("POST", "/incidents/{id}/acknowledge"): ItemCase("incident", own_index=0),
    ("POST", "/incidents/{id}/resolve"): ItemCase("incident", own_index=1),
    ("POST", "/incidents/{id}/escalate"): ItemCase("incident", own_index=2),
    ("GET", "/incidents/{id}/playbook-progress"): ItemCase("incident"),
    ("PUT", "/incidents/{id}/playbook-progress"): ItemCase(
        "incident", body={"done": ["revoke-key"]}, own_index=3
    ),
    ("GET", "/incidents/{id}/activity"): ItemCase("incident"),
    # Action préparée sur une ressource de l'incident (jamais exécutée en Phase 1).
    ("POST", "/incidents/{id}/actions"): ItemCase(
        "incident", body={"actionId": "ACTION_BLOCK_IP", "params": {"ip": "203.0.113.42"}}
    ),
    ("POST", "/sources/{id}/reconnect"): ItemCase("source"),
    ("POST", "/sources/{id}/rotate-secret"): ItemCase("source", own_index=1),
    # Remplacement du jeton d'une source GitHub (3.1).
    ("PUT", "/sources/{id}/credentials"): ItemCase(
        "source", body={"token": FINE_GRAINED_TOKEN}, own_index=2
    ),
}

LIST_CASES: dict[tuple[str, str], ListCase] = {
    ("GET", "/me"): ListCase(),
    ("GET", "/me/notification-preferences"): ListCase(shows_own_data=False),
    ("PUT", "/me/notification-preferences"): ListCase(
        body={"email": False, "slack": True, "criticalOnly": False}, shows_own_data=False
    ),
    ("GET", "/dashboard"): ListCase(),
    ("GET", "/incidents"): ListCase(),
    ("GET", "/sources"): ListCase(),
    ("POST", "/sources"): ListCase(
        body={"service": "webhook", "name": "Alertes Grafana"}, shows_own_data=False
    ),
    ("GET", "/attacks"): ListCase(query={"period": "30d"}),
    ("GET", "/search"): ListCase(query={"q": "incident"}),
    # Lecture seule en Phase 1 : les invitations sont hors périmètre (pas de POST).
    ("GET", "/team"): ListCase(),
}

# Le flux temps réel a ses propres tests (partie C) : un événement de B n'arrive jamais chez A.
STREAM = ("GET", "/stream")


def _routes(app: Any) -> set[tuple[str, str]]:
    """Les routes réellement servies. FastAPI 0.162 garde les routeurs inclus sous forme de
    `_IncludedRouter` : `app.routes` ne les liste plus à plat, `iter_route_contexts` si."""
    found = set()
    for context in iter_route_contexts(app.routes):
        path = context.path or ""
        if isinstance(context.original_route, APIRoute) and path.startswith(PREFIX):
            for method in context.methods or ():
                found.add((method, path.removeprefix(PREFIX)))
    assert found, "aucune route trouvée : le parcours ne voit plus les routeurs"
    return found


def test_every_route_has_an_isolation_case(make_app: Any) -> None:
    covered = set(PUBLIC) | set(ITEM_CASES) | set(LIST_CASES) | {STREAM}
    routes = _routes(make_app())
    assert routes - covered == set(), "route sans cas d'isolation : ajoutez-la ici"
    # Et l'inverse : chaque route de la spec (section API du plan) existe.
    assert covered - routes == set(), "route de la spec absente de l'application"


@pytest.fixture
async def world(make_client: ClientFactory, seed_sessions: Sessions) -> World:
    return await build_world(make_client, seed_sessions)


def _path(template: str, value: str) -> str:
    return PREFIX + template.replace("{id}", value)


def _own(tenant: Tenant, case: ItemCase) -> str:
    if case.resource == "incident":
        return tenant.incidents[case.own_index]
    return str(tenant.sources[case.own_index])


def _foreign(world: World, case: ItemCase) -> str:
    if case.resource == "incident":
        # Un numéro que A n'a pas (D-5 : les numéros sont propres à chaque organisation).
        assert world.b.incidents[-1] not in world.a.incidents
        return world.b.incidents[-1]
    return str(world.b.sources[case.own_index])


def _unknown(case: ItemCase) -> list[str]:
    if case.resource == "incident":
        return ["inc-99999", "inc-abc", "INC-1000x", "1000"]
    return [str(uuid.uuid4()), "not-a-uuid", "00000000-0000-0000-0000-000000000000"]


async def _send(
    client: httpx.AsyncClient, method: str, path: str, body: Any = None, query: Any = None
) -> httpx.Response:
    headers = csrf(client) if method != "GET" else {}
    return await client.request(method, path, json=body, params=query, headers=headers)


def _comparable(response: httpx.Response) -> tuple[int, bytes, list[tuple[str, str]]]:
    headers = sorted(
        (k, v) for k, v in response.headers.items() if k.lower() not in {"date", "content-length"}
    )
    return response.status_code, response.content, headers


# Même route, autre forme de ressource : chaque variante passe le même contrôle que ITEM_CASES.
VARIANTS: dict[str, tuple[str, str, ItemCase]] = {
    # Remplacement des credentials d'une source AWS (3.2) : index 0, l'AWS de chaque monde.
    "aws_credentials": (
        "PUT",
        "/sources/{id}/credentials",
        ItemCase(
            "source",
            body={"accessKeyId": ACCESS_KEY_ID, "secretAccessKey": SECRET_ACCESS_KEY},
            own_index=0,
        ),
    ),
}


@pytest.mark.parametrize(("method", "template"), sorted(ITEM_CASES))
async def test_other_organization_id_gives_a_uniform_404(
    method: str, template: str, world: World, seed_sessions: Sessions
) -> None:
    await _uniform_404(method, template, ITEM_CASES[(method, template)], world, seed_sessions)


@pytest.mark.parametrize("variant", sorted(VARIANTS))
async def test_variants_give_the_same_uniform_404(
    variant: str, world: World, seed_sessions: Sessions
) -> None:
    method, template, case = VARIANTS[variant]
    await _uniform_404(method, template, case, world, seed_sessions)


async def _uniform_404(
    method: str, template: str, case: ItemCase, world: World, seed_sessions: Sessions
) -> None:
    client = world.a.client
    before = await snapshot(seed_sessions, world.b.org_id)

    control = await _send(client, method, _path(template, _own(world.a, case)), case.body)
    assert control.status_code < 400, f"témoin : {control.status_code} {control.text}"

    foreign = await _send(client, method, _path(template, _foreign(world, case)), case.body)
    assert foreign.status_code == 404, foreign.text
    assert foreign.json() == NOT_FOUND
    for unknown in _unknown(case):
        response = await _send(client, method, _path(template, unknown), case.body)
        assert _comparable(response) == _comparable(foreign), unknown

    assert await snapshot(seed_sessions, world.b.org_id) == before


@pytest.mark.parametrize(("method", "template"), sorted(LIST_CASES))
async def test_lists_never_show_the_other_organization(
    method: str, template: str, world: World, seed_sessions: Sessions
) -> None:
    case = LIST_CASES[(method, template)]
    before = await snapshot(seed_sessions, world.b.org_id)
    response = await _send(world.a.client, method, PREFIX + template, case.body, case.query)
    assert response.status_code < 400, response.text
    for marker in world.b.markers:
        assert marker not in response.text, marker
    if case.shows_own_data:
        assert any(m in response.text for m in world.a.markers), response.text
    assert await snapshot(seed_sessions, world.b.org_id) == before


@pytest.mark.parametrize("term", ["b-marker", "%", "_", "' OR '1'='1", "\\", "*"])
async def test_search_never_reaches_the_other_organization(term: str, world: World) -> None:
    query = world.b.markers[3] if term == "b-marker" else term  # « incident-B… », titre de B
    response = await world.a.client.get(f"{PREFIX}/search", params={"q": query})
    assert response.status_code == 200, response.text
    for marker in world.b.markers:
        assert marker not in response.text, marker


async def test_body_cannot_choose_the_organization(world: World, seed_sessions: Sessions) -> None:
    """Mass assignment : un champ d'organisation dans le corps est refusé, jamais suivi."""
    before = await snapshot(seed_sessions, world.b.org_id)
    for path, body in (
        ("/sources", {"service": "webhook", "name": "x", "organizationId": str(world.b.org_id)}),
        (
            f"/incidents/{world.a.incidents[0]}/actions",
            {
                "actionId": "ACTION_BLOCK_IP",
                "params": {"ip": "203.0.113.42"},
                "organizationId": str(world.b.org_id),
            },
        ),
        (
            "/me/notification-preferences",
            {"email": True, "slack": False, "criticalOnly": True, "userId": str(world.b.user_id)},
        ),
    ):
        method = "PUT" if path.startswith("/me") else "POST"
        response = await _send(world.a.client, method, PREFIX + path, body)
        assert response.status_code == 422, (path, response.text)
    assert await snapshot(seed_sessions, world.b.org_id) == before


async def test_every_org_route_requires_authentication(make_client: ClientFactory) -> None:
    anonymous = await make_client(ip="198.51.100.199")
    for method, template in [*ITEM_CASES, *LIST_CASES, STREAM]:
        value = "inc-1000" if "{id}" in template and "incidents" in template else str(uuid.uuid4())
        response = await _send(anonymous, method, _path(template, value))
        assert response.status_code == 401, (method, template, response.status_code)
        assert response.json() == {"error": "unauthorized"}

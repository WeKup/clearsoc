"""Contrat : chaque réponse JSON de l'API respecte EXACTEMENT les types TypeScript du front.

La référence est `apps/web/src/lib/types.ts`. Son JSON Schema (`api-schema.json`) en est
généré par `ts-json-schema-generator` (D-8), sans dépendance ajoutée au front :

    npx --yes ts-json-schema-generator@2.4.0 --path apps/web/src/lib/types.ts --type "*" \
        --tsconfig apps/web/tsconfig.json --strict-tuples \
        --out apps/api/tests/contract/api-schema.json

puis l'empreinte de `types.ts` est recopiée dans `api-schema.sha256` (voir
`test_schema_is_generated_from_the_current_types`). Les objets du schéma refusent toute
propriété en trop : un champ ajouté par l'API sans être déclaré côté front casse ce test,
pas l'écran. Les dates sont contraintes au format ISO UTC avec `Z`.

Comme pour l'IDOR, les cas sont confrontés à la liste réelle des routes : une route sans
contrat fait échouer `test_every_route_has_a_contract`.
"""

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.routing import APIRoute, iter_route_contexts
from jsonschema import Draft7Validator
from referencing import Registry
from referencing.jsonschema import DRAFT7
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from api_support import ClientFactory
from auth_support import PREFIX, csrf
from aws_support import ACCESS_KEY_ID as AWS_KEY_ID
from aws_support import SECRET_ACCESS_KEY
from github_support import FINE_GRAINED_TOKEN
from world import ACCESS_KEY_ID, World, build_world

pytestmark = pytest.mark.docker
Sessions = async_sessionmaker[AsyncSession]

HERE = Path(__file__).parent
ROOT = HERE.parents[3]
TYPES = ROOT / "apps/web/src/lib/types.ts"
SCHEMA = json.loads((HERE / "api-schema.json").read_text(encoding="utf-8"))


def _validator(definition: str) -> Draft7Validator:
    assert definition in SCHEMA["definitions"], f"type absent de types.ts : {definition}"
    resource = DRAFT7.create_resource(SCHEMA)
    registry: Registry[Any] = Registry().with_resource("urn:clearsoc-api", resource)
    return Draft7Validator(
        {"$ref": f"urn:clearsoc-api#/definitions/{definition}"}, registry=registry
    )


def assert_matches(definition: str, payload: Any) -> None:
    errors = sorted(_validator(definition).iter_errors(payload), key=lambda e: list(e.path))
    assert not errors, "\n".join(f"{list(e.path)}: {e.message}" for e in errors[:10])


@dataclass(frozen=True)
class Contract:
    definition: str
    status: int = 200
    body: dict[str, Any] | None = None
    query: dict[str, str] = field(default_factory=dict)
    # Index de la ressource de A visée (chaque mutation a la sienne, comme dans l'IDOR).
    own_index: int = 0


# (méthode, chemin) → type TypeScript de la réponse.
CONTRACTS: dict[tuple[str, str], Contract] = {
    ("GET", "/me"): Contract("ApiMe"),
    ("GET", "/me/notification-preferences"): Contract("ApiNotificationPreferences"),
    ("PUT", "/me/notification-preferences"): Contract(
        "ApiNotificationPreferences", body={"email": False, "slack": True, "criticalOnly": False}
    ),
    ("GET", "/dashboard"): Contract("ApiDashboard"),
    ("GET", "/incidents"): Contract("ApiIncidentPage", query={"limit": "2"}),
    ("GET", "/incidents/{id}"): Contract("ApiIncidentDetail"),
    ("POST", "/incidents/{id}/acknowledge"): Contract("ApiIncidentStatusChange", own_index=0),
    ("POST", "/incidents/{id}/resolve"): Contract("ApiIncidentStatusChange", own_index=1),
    ("POST", "/incidents/{id}/escalate"): Contract("ApiIncidentStatusChange", own_index=2),
    ("GET", "/incidents/{id}/playbook-progress"): Contract("ApiPlaybookProgress"),
    ("PUT", "/incidents/{id}/playbook-progress"): Contract(
        "ApiPlaybookProgress", body={"done": ["revoke-key", "rotate"]}, own_index=3
    ),
    ("GET", "/incidents/{id}/activity"): Contract("ApiActivityPage"),
    ("POST", "/incidents/{id}/actions"): Contract(
        "ApiPreparedAction",
        body={"actionId": "ACTION_DISABLE_ACCESS_KEY", "params": {"accessKeyId": ACCESS_KEY_ID}},
    ),
    ("GET", "/sources"): Contract("ApiSourceList"),
    ("POST", "/sources"): Contract(
        "ApiCreatedSource",
        status=201,
        body={"service": "webhook", "name": "Alertes Sentry", "fieldMapping": {"ip": "client.ip"}},
    ),
    ("POST", "/sources/{id}/reconnect"): Contract("ApiSourceReconnect"),
    ("POST", "/sources/{id}/rotate-secret"): Contract("ApiWebhookSecret", own_index=1),
    ("PUT", "/sources/{id}/credentials"): Contract(
        "ApiSourceCredentialsReplaced", body={"token": FINE_GRAINED_TOKEN}, own_index=2
    ),
    ("GET", "/attacks"): Contract("ApiAttacks", query={"period": "7d"}),
    ("GET", "/search"): Contract("ApiSearchResults", query={"q": "incident"}),
    ("GET", "/team"): Contract("ApiMemberList"),
    ("GET", "/connectors"): Contract("ApiConnectorList"),
}

# Routes sans corps JSON décrit par types.ts, avec la raison.
NO_CONTRACT: dict[tuple[str, str], str] = {
    ("POST", "/auth/register"): "202 {status: accepted}, identique que l'e-mail existe ou non",
    ("POST", "/auth/login"): "204, cookies seulement",
    ("POST", "/auth/refresh"): "204, cookies seulement",
    ("POST", "/auth/logout"): "204, cookies effacés",
    ("POST", "/auth/password"): "204, cookies d'une session neuve",
    ("POST", "/ingest/webhook/{source_id}"): "appelé par un serveur, pas par le front",
    ("GET", "/stream"): "flux SSE : chaque message est validé par test_stream_messages_*",
}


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


def test_every_route_has_a_contract(make_app: Any) -> None:
    covered = set(CONTRACTS) | set(NO_CONTRACT)
    routes = _routes(make_app())
    assert routes - covered == set(), "route sans contrat : ajoutez-la ici"
    assert covered - routes == set(), "contrat d'une route absente"


def test_schema_is_generated_from_the_current_types() -> None:
    """`types.ts` modifié sans régénérer le schéma : le contrat testé serait périmé."""
    content = TYPES.read_bytes().replace(b"\r\n", b"\n")
    recorded = (HERE / "api-schema.sha256").read_text(encoding="utf-8").split()[0]
    assert hashlib.sha256(content).hexdigest() == recorded


def test_schema_refuses_extra_fields_and_local_dates() -> None:
    """Témoins : le schéma n'est pas complaisant."""
    me = {"id": "6f1c2a9e-8f3b-4c55-9a51-0d6c7c1f2b3a", "name": "A", "email": "a@b.c"}
    assert_matches("ApiMe", {**me, "avatar": None})
    for broken in (
        {**me, "avatar": None, "hashedPassword": "x"},  # champ en trop
        me,  # champ manquant
    ):
        assert list(_validator("ApiMe").iter_errors(broken))
    attack_time = {"at": "2026-11-01T03:42:17+01:00"}
    assert list(_validator("ApiDateTime").iter_errors(attack_time["at"]))
    assert not list(_validator("ApiDateTime").iter_errors("2026-11-01T03:42:17Z"))


@pytest.fixture
async def world(make_client: ClientFactory, seed_sessions: Sessions) -> World:
    return await build_world(make_client, seed_sessions)


def _target(world: World, template: str, contract: Contract) -> str:
    if "{id}" not in template:
        return PREFIX + template
    if template.startswith("/incidents"):
        value = world.a.incidents[contract.own_index]
    else:
        value = str(world.a.sources[contract.own_index])
    return PREFIX + template.replace("{id}", value)


async def _call(client: httpx.AsyncClient, method: str, path: str, c: Contract) -> httpx.Response:
    headers = csrf(client) if method != "GET" else {}
    return await client.request(method, path, json=c.body, params=c.query, headers=headers)


@pytest.mark.parametrize(("method", "template"), sorted(CONTRACTS))
async def test_response_matches_the_front_types(method: str, template: str, world: World) -> None:
    contract = CONTRACTS[(method, template)]
    response = await _call(world.a.client, method, _target(world, template, contract), contract)
    assert response.status_code == contract.status, response.text
    assert response.headers["content-type"] == "application/json"
    assert_matches(contract.definition, response.json())


async def test_aws_credentials_replacement_matches_the_front_types(world: World) -> None:
    contract = Contract(
        "ApiSourceCredentialsReplaced",
        body={"accessKeyId": AWS_KEY_ID, "secretAccessKey": SECRET_ACCESS_KEY},
        own_index=0,
    )
    path = _target(world, "/sources/{id}/credentials", contract)
    response = await _call(world.a.client, "PUT", path, contract)
    assert response.status_code == 200, response.text
    assert_matches(contract.definition, response.json())


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/incidents/inc-99999"),
        ("GET", "/route-inconnue"),
        ("DELETE", "/incidents"),
        ("GET", "/incidents?limit=1000"),
        ("POST", "/sources"),
    ],
)
async def test_errors_match_the_error_type(method: str, path: str, world: World) -> None:
    client = world.a.client
    response = await client.request(method, PREFIX + path, headers=csrf(client), json={})
    assert response.status_code >= 400
    assert_matches("ApiError", response.json())


async def test_pagination_walks_every_incident_once(world: World) -> None:
    client = world.b.client
    seen: list[str] = []
    cursor: str | None = None
    for _ in range(20):
        params = {"limit": "3", **({"cursor": cursor} if cursor else {})}
        page = (await client.get(f"{PREFIX}/incidents", params=params)).json()
        assert_matches("ApiIncidentPage", page)
        assert page["total"] == 8
        seen += [i["id"] for i in page["items"]]
        cursor = page["nextCursor"]
        if cursor is None:
            break
    assert len(seen) == len(set(seen)) == 8
    assert set(seen) == set(world.b.incidents)
    # Les plus récents d'abord (detectedAt décroissant).
    assert seen == world.b.incidents


async def test_filters_and_total(world: World) -> None:
    client = world.b.client
    page = (
        await client.get(
            f"{PREFIX}/incidents", params=[("severity", "critical"), ("severity", "info")]
        )
    ).json()
    assert {i["severity"] for i in page["items"]} == {"critical", "info"}
    assert page["total"] == 4  # B : 8 incidents, sévérités critical, warning, info, warning…
    await client.post(f"{PREFIX}/incidents/{world.b.incidents[0]}/resolve", headers=csrf(client))
    resolved = (await client.get(f"{PREFIX}/incidents", params={"status": "resolved"})).json()
    assert [i["id"] for i in resolved["items"]] == [world.b.incidents[0]]
    assert resolved["total"] == 1


async def test_incident_detail_is_the_flat_shape_with_status(world: World) -> None:
    detail = (await world.a.client.get(f"{PREFIX}/incidents/{world.a.incidents[0]}")).json()
    assert detail["id"] == world.a.incidents[0]
    assert detail["status"] == "open"
    assert detail["source"]["service"] == "aws"
    assert detail["ip"] == world.a.attacker_ip
    assert [s["id"] for s in detail["playbook"]] == ["revoke-key", "check-cloudtrail", "rotate"]
    assert sum(1 for e in detail["timeline"] if e.get("trigger")) == 1


async def test_stream_messages_match_the_front_types(
    world: World, make_app: Any, redis: Any
) -> None:
    from sse_support import SseStream, access_token

    from clearsoc_api.security.settings import StreamSettings
    from clearsoc_queue.notifications import Notification, notify

    app = make_app(stream=StreamSettings(heartbeat_seconds=0.05))
    token = access_token(world.a.client)
    stream = SseStream(app, access_token=token)
    resumed = SseStream(app, access_token=token, headers={"Last-Event-ID": "99999999999999-0"})
    try:
        assert await stream.open() == 200
        await stream.next()
        await notify(
            redis,
            world.a.org_id,
            Notification(type="incident.created", entity_id=world.a.incident_ids["inc-1000"]),
        )
        await notify(
            redis,
            world.a.org_id,
            Notification(type="source.updated", entity_id=world.a.sources[0]),
        )
        events = await stream.events(2)
        assert [e.event for e in events] == ["incident.created", "source.updated"]
        for event in events:
            assert_matches("ApiStreamEvent", event.payload)
            assert event.payload["type"] == event.event

        assert await resumed.open() == 200
        await resumed.next()
        [reset] = await resumed.events(1)
        assert_matches("ApiStreamControl", reset.payload)
    finally:
        await stream.close()
        await resumed.close()
    # Et la fin de session, envoyée juste avant la fermeture.
    assert_matches("ApiStreamControl", {"type": "session.ended"})
    assert list(_validator("ApiStreamEvent").iter_errors({"type": "incident.created"}))


async def test_a_demo_source_matches_the_contract(
    make_client: ClientFactory, make_app: Any
) -> None:
    """`demo: true` n'apparaît que sur une source de démo, et le contrat l'accepte partout."""
    from auth_support import signed_up

    client = await make_client(app=make_app(demo_mode=True))
    await signed_up(client, "contract-demo")
    for name, demo in (("Démo · AWS", True), ("Réelle", False)):
        response = await client.post(
            f"{PREFIX}/sources",
            json={"service": "webhook", "name": name, "demo": demo},
            headers=csrf(client),
        )
        assert response.status_code == 201, response.text
        created = response.json()
        assert_matches("ApiCreatedSource", {"source": created["source"]})
        assert ("demo" in created["source"]) is demo
    listing = (await client.get(f"{PREFIX}/sources")).json()
    assert_matches("ApiSourceList", listing)
    assert sorted(("demo" in s) for s in listing["items"]) == [False, True]
    # Le contrat refuse tout autre usage du champ.
    assert list(_validator("ApiSource").iter_errors({**listing["items"][0], "demo": False}))

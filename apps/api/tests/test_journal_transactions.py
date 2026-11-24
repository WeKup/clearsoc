"""Journal et modification dans la même transaction, et lignes `viewed` (2.8 C).

Pour CHAQUE route qui modifie quelque chose, trois pannes, et à chaque fois ni la
modification ni sa ligne de journal ne doivent subsister :

- `journal_fails` : l'écriture du journal échoue ;
- `business_fails` : la base refuse l'écriture métier (trigger posé le temps du test) ;
- `fails_after_journal` : la ligne de journal est écrite, puis la requête échoue.

La photographie de l'organisation (`snapshot`) couvre le statut des incidents, le playbook,
les sources (secret compris), les préférences et les deux journaux.

Consultation (`viewed`) : au plus une ligne par utilisateur, par incident et par heure
glissante (horloge de l'application). L'écriture est au mieux : son échec ne fait jamais
échouer la lecture, et il n'est journalisé techniquement que par son type d'exception.
"""

import logging
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass
from typing import Any

import httpx
import pytest
from sqlalchemy import insert, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from api_support import ClientFactory, MutableClock
from auth_support import PASSWORD, PREFIX, csrf, login, new_email
from aws_support import ACCESS_KEY_ID, SECRET_ACCESS_KEY
from clearsoc_db.models import Membership, User
from github_support import FINE_GRAINED_TOKEN
from world import World, build_world, snapshot

pytestmark = pytest.mark.docker
Sessions = async_sessionmaker[AsyncSession]


@pytest.fixture
async def world(make_client: ClientFactory, seed_sessions: Sessions) -> World:
    return await build_world(make_client, seed_sessions)


@dataclass(frozen=True)
class Mutation:
    method: str
    template: str
    target: Callable[[World], str] | None
    body: Callable[[World], dict[str, Any] | None]
    # Table de l'écriture métier ; None : l'action n'écrit que son journal.
    table: str | None

    def path(self, world: World) -> str:
        return self.template.replace("{id}", self.target(world)) if self.target else self.template


def _incident(w: World) -> str:
    return w.a.incidents[0]


def _none(w: World) -> None:
    return None


MUTATIONS = {
    "acknowledge": Mutation("POST", "/incidents/{id}/acknowledge", _incident, _none, "incidents"),
    "resolve": Mutation("POST", "/incidents/{id}/resolve", _incident, _none, "incidents"),
    "escalate": Mutation("POST", "/incidents/{id}/escalate", _incident, _none, "incidents"),
    "playbook": Mutation(
        "PUT",
        "/incidents/{id}/playbook-progress",
        _incident,
        lambda w: {"done": ["revoke-key", "rotate"]},
        "incident_playbook_progress",
    ),
    "action": Mutation(
        "POST",
        "/incidents/{id}/actions",
        _incident,
        lambda w: {"actionId": "ACTION_BLOCK_IP", "params": {"ip": w.a.attacker_ip}},
        None,
    ),
    "create_source": Mutation(
        "POST",
        "/sources",
        None,
        lambda w: {"service": "webhook", "name": "Alertes Grafana"},
        "sources",
    ),
    "reconnect": Mutation(
        "POST", "/sources/{id}/reconnect", lambda w: str(w.a.sources[0]), _none, "sources"
    ),
    "rotate_secret": Mutation(
        "POST", "/sources/{id}/rotate-secret", lambda w: str(w.a.sources[1]), _none, "sources"
    ),
    "replace_credentials": Mutation(
        "PUT",
        "/sources/{id}/credentials",
        lambda w: str(w.a.sources[2]),
        lambda w: {"token": FINE_GRAINED_TOKEN},
        "sources",
    ),
    "replace_aws_credentials": Mutation(
        "PUT",
        "/sources/{id}/credentials",
        lambda w: str(w.a.sources[0]),
        lambda w: {"accessKeyId": ACCESS_KEY_ID, "secretAccessKey": SECRET_ACCESS_KEY},
        "sources",
    ),
    "preferences": Mutation(
        "PUT",
        "/me/notification-preferences",
        None,
        lambda w: {"email": False, "slack": True, "criticalOnly": False},
        "notification_preferences",
    ),
}
# Routes qui modifient sans journal métier : l'authentification (journal `auth_events`,
# security/test_auth.py) et l'ingestion (raw_events, connecteurs).
NOT_JOURNALED = {
    ("POST", "/auth/register"),
    ("POST", "/auth/login"),
    ("POST", "/auth/refresh"),
    ("POST", "/auth/logout"),
    ("POST", "/auth/password"),
    ("POST", "/ingest/webhook/{source_id}"),
}
BUSINESS_TABLES = ("incidents", "incident_playbook_progress", "sources", "notification_preferences")


async def _send(world: World, mutation: Mutation) -> httpx.Response:
    client = world.a.client
    return await client.request(
        mutation.method,
        PREFIX + mutation.path(world),
        json=mutation.body(world),
        headers=csrf(client),
    )


@pytest.fixture
def refuse_writes(seed_sessions: Sessions) -> Callable[[str], Awaitable[None]]:
    """Pose un trigger qui refuse toute écriture sur une table, retiré en fin de test."""
    installed: list[str] = []

    async def install(table: str) -> None:
        async with seed_sessions() as session, session.begin():
            await session.execute(
                text(
                    "CREATE OR REPLACE FUNCTION test_refuse_write() RETURNS trigger"
                    " LANGUAGE plpgsql AS $$ BEGIN"
                    " RAISE EXCEPTION 'écriture métier refusée (test)'; END $$"
                )
            )
            await session.execute(
                text(
                    f"CREATE TRIGGER test_refuse_write BEFORE INSERT OR UPDATE OR DELETE"
                    f" ON {table} FOR EACH ROW EXECUTE FUNCTION test_refuse_write()"
                )
            )
        installed.append(table)

    return install


@pytest.fixture(autouse=True)
async def _drop_refusals(seed_sessions: Sessions) -> AsyncIterator[None]:
    yield
    async with seed_sessions() as session, session.begin():
        for table in BUSINESS_TABLES:
            await session.execute(text(f"DROP TRIGGER IF EXISTS test_refuse_write ON {table}"))
        await session.execute(text("DROP FUNCTION IF EXISTS test_refuse_write()"))


def test_every_mutation_route_is_covered(make_app: Any) -> None:
    from fastapi.routing import APIRoute, iter_route_contexts

    found = set()
    for context in iter_route_contexts(make_app().routes):
        path = context.path or ""
        if isinstance(context.original_route, APIRoute) and path.startswith(PREFIX):
            for method in context.methods or ():
                if method not in ("GET", "HEAD"):
                    found.add((method, path.removeprefix(PREFIX)))
    assert found, "aucune route trouvée"
    covered = {(m.method, m.template) for m in MUTATIONS.values()}
    assert found - NOT_JOURNALED == covered, "route qui modifie sans test de transaction"
    assert {m.table for m in MUTATIONS.values()} - {None} == set(BUSINESS_TABLES)


@pytest.mark.parametrize("name", sorted(MUTATIONS))
async def test_the_witness_mutation_succeeds(name: str, world: World) -> None:
    # Témoin : sans panne, chaque mutation réussit (sinon les tests ci-dessous ne prouvent rien).
    response = await _send(world, MUTATIONS[name])
    assert response.status_code in (200, 201), response.text


@pytest.mark.parametrize("name", sorted(MUTATIONS))
async def test_journal_failure_rolls_the_mutation_back(
    name: str, world: World, seed_sessions: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    from clearsoc_api.services import journal

    async def failing(*_: Any, **__: Any) -> None:
        raise RuntimeError("journal indisponible")

    before = await snapshot(seed_sessions, world.a.org_id)
    monkeypatch.setattr(journal, "_insert", failing)
    response = await _send(world, MUTATIONS[name])
    assert response.status_code == 500, response.text
    assert response.json() == {"error": "internal"}
    assert await snapshot(seed_sessions, world.a.org_id) == before


@pytest.mark.parametrize("name", sorted(n for n, m in MUTATIONS.items() if m.table))
async def test_business_failure_leaves_no_journal_row(
    name: str,
    world: World,
    seed_sessions: Sessions,
    refuse_writes: Callable[[str], Awaitable[None]],
) -> None:
    mutation = MUTATIONS[name]
    before = await snapshot(seed_sessions, world.a.org_id)
    assert mutation.table is not None
    await refuse_writes(mutation.table)
    response = await _send(world, mutation)
    assert response.status_code == 500, response.text
    assert response.json() == {"error": "internal"}
    assert await snapshot(seed_sessions, world.a.org_id) == before


@pytest.mark.parametrize("name", sorted(MUTATIONS))
async def test_failure_after_the_journal_rolls_both_back(
    name: str, world: World, seed_sessions: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    from clearsoc_api.services import journal

    real = journal._insert

    async def write_then_fail(session: AsyncSession, table: Any, values: dict[str, Any]) -> None:
        await real(session, table, values)
        await session.flush()
        raise RuntimeError("panne après l'écriture du journal")

    before = await snapshot(seed_sessions, world.a.org_id)
    monkeypatch.setattr(journal, "_insert", write_then_fail)
    response = await _send(world, MUTATIONS[name])
    assert response.status_code == 500, response.text
    assert await snapshot(seed_sessions, world.a.org_id) == before


# --- Consultation (`viewed`) -----------------------------------------------------------------


async def _views(seed: Sessions, incident: uuid.UUID) -> list[str | None]:
    async with seed() as session:
        rows = await session.execute(
            text(
                "SELECT actor_id FROM incident_activity"
                " WHERE incident_id = :i AND action = 'viewed' ORDER BY seq"
            ),
            {"i": incident},
        )
        return [r.actor_id for r in rows]


async def _second_member(
    make_client: ClientFactory, seed: Sessions, world: World
) -> tuple[httpx.AsyncClient, uuid.UUID]:
    """Un collègue dans l'organisation A (les invitations sont hors Phase 1)."""
    from clearsoc_api.security.passwords import hash_password

    email = new_email("colleague")
    user_id = uuid.uuid4()
    async with seed() as session, session.begin():
        await session.execute(
            insert(User).values(
                id=user_id, name="Inès Moreau", email=email, hashed_password=hash_password(PASSWORD)
            )
        )
        await session.execute(
            insert(Membership).values(
                organization_id=world.a.org_id, user_id=user_id, role="member"
            )
        )
    client = await make_client(ip="198.51.100.120")
    assert (await login(client, email)).status_code == 204
    return client, user_id


async def test_a_view_is_journaled_at_most_once_per_user_incident_and_hour(
    world: World, seed_sessions: Sessions, clock: MutableClock, make_client: ClientFactory
) -> None:
    client = world.a.client
    incident = world.a.incidents[0]
    incident_id = world.a.incident_ids[incident]
    path = f"{PREFIX}/incidents/{incident}"
    me = str(world.a.user_id)

    assert (await client.get(path)).status_code == 200
    assert await _views(seed_sessions, incident_id) == [me]
    # Consultations répétées dans l'heure : aucune ligne de plus.
    for _ in range(3):
        assert (await client.get(path)).status_code == 200
    clock.advance(59 * 60)
    assert (await login(client, world.a.email)).status_code == 204  # jeton d'accès expiré
    assert (await client.get(path)).status_code == 200
    assert await _views(seed_sessions, incident_id) == [me]

    # Un autre utilisateur de l'organisation : sa propre ligne.
    colleague, colleague_id = await _second_member(make_client, seed_sessions, world)
    assert (await colleague.get(path)).status_code == 200
    assert await _views(seed_sessions, incident_id) == [me, str(colleague_id)]

    # Un autre incident : sa propre ligne.
    other = world.a.incidents[1]
    assert (await client.get(f"{PREFIX}/incidents/{other}")).status_code == 200
    assert await _views(seed_sessions, world.a.incident_ids[other]) == [me]

    # Une heure après la première consultation : une nouvelle ligne.
    clock.advance(60)
    assert (await client.get(path)).status_code == 200
    assert await _views(seed_sessions, incident_id) == [me, str(colleague_id), me]


async def test_only_the_detail_is_a_view(world: World, seed_sessions: Sessions) -> None:
    client = world.a.client
    incident = world.a.incidents[0]
    for suffix in ("/activity", "/playbook-progress"):
        assert (await client.get(f"{PREFIX}/incidents/{incident}{suffix}")).status_code == 200
    assert (await client.get(f"{PREFIX}/incidents")).status_code == 200
    assert await _views(seed_sessions, world.a.incident_ids[incident]) == []
    # Un identifiant de B : 404, et aucune ligne chez B.
    target = world.b.incidents[-1]
    assert (await client.get(f"{PREFIX}/incidents/{target}")).status_code == 404
    assert await _views(seed_sessions, world.b.incident_ids[target]) == []


async def test_a_failed_view_journal_never_fails_the_read(
    world: World,
    seed_sessions: Sessions,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    from clearsoc_api.services import journal

    secret_like = "détail-sensible-whsec_0123456789abcdef"

    async def failing(*_: Any, **__: Any) -> None:
        raise RuntimeError(secret_like)

    caplog.set_level(logging.DEBUG)
    client = world.a.client
    incident = world.a.incidents[0]
    witness = (await world.b.client.get(f"{PREFIX}/incidents/{world.b.incidents[0]}")).json()
    monkeypatch.setattr(journal, "_insert", failing)
    response = await client.get(f"{PREFIX}/incidents/{incident}")
    assert response.status_code == 200
    assert response.json()["id"] == incident
    assert set(response.json()) == set(witness)
    assert await _views(seed_sessions, world.a.incident_ids[incident]) == []

    # Échec noté techniquement : le type de l'exception, rien de ce que contenait la requête.
    failures = [r for r in caplog.records if "viewed" in r.getMessage()]
    assert failures, caplog.text
    assert all(r.levelno == logging.WARNING for r in failures)
    assert secret_like not in caplog.text
    assert "RuntimeError" in caplog.text
    assert response.json()["title"] not in caplog.text
    assert str(world.a.user_id) not in caplog.text

    # La panne passée, la consultation suivante est bien journalisée (pas de faux « déjà vu »).
    monkeypatch.undo()
    assert (await client.get(f"{PREFIX}/incidents/{incident}")).status_code == 200
    assert await _views(seed_sessions, world.a.incident_ids[incident]) == [str(world.a.user_id)]


async def test_a_redis_outage_never_fails_the_read(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    from redis.exceptions import ConnectionError as RedisConnectionError

    from clearsoc_api.services import views

    async def down(*_: Any, **__: Any) -> bool:
        raise RedisConnectionError("redis indisponible")

    monkeypatch.setattr(views, "claim_view", down)
    response = await world.a.client.get(f"{PREFIX}/incidents/{world.a.incidents[0]}")
    assert response.status_code == 200

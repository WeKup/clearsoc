"""Flux temps réel `GET /stream` (SSE, 2.8 C).

- L'organisation vient de la session, jamais d'un paramètre ni d'un en-tête.
- Un journal Redis plafonné par organisation (`notifications:{org}`) : la clé est construite
  depuis l'organisation du jeton vérifié. Chaque événement est relu sous RLS avant l'envoi
  (seconde barrière) : un événement qui vise une ressource d'une autre organisation n'est
  jamais transmis, même publié par erreur dans le mauvais journal.
- Messages minimaux : `{type, id}`, l'identifiant public de la ressource ; le front relit la
  donnée par l'API.
- Heartbeat (commentaire `: ping`), reprise BORNÉE via `Last-Event-ID` (au-delà : un
  événement `reset`, le front recharge), limite de connexions par utilisateur, fermeture à
  l'expiration du jeton, à sa révocation et au retrait du membre.
"""

import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any

import pytest
import redis.asyncio as aioredis
from fastapi import FastAPI
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sse_support import SseEvent, SseStream, access_token

from api_support import ClientFactory, MutableClock
from auth_support import PREFIX, UNAUTHORIZED, csrf, mint_access
from clearsoc_queue.notifications import Notification, channel_for, notify
from world import World, build_world

pytestmark = pytest.mark.docker
Sessions = async_sessionmaker[AsyncSession]

HEARTBEAT = 0.05
LIMIT = 3
REPLAY = 5
RETENTION = 12

Opener = Callable[..., Awaitable[SseStream]]


@pytest.fixture
def stream_app(make_app: Callable[..., FastAPI]) -> FastAPI:
    from clearsoc_api.security.settings import StreamSettings

    return make_app(
        stream=StreamSettings(
            heartbeat_seconds=HEARTBEAT,
            max_connections_per_user=LIMIT,
            max_replay=REPLAY,
            retention=RETENTION,
        )
    )


@pytest.fixture
async def world(make_client: ClientFactory, seed_sessions: Sessions) -> World:
    return await build_world(make_client, seed_sessions)


@pytest.fixture
async def open_stream(stream_app: FastAPI) -> AsyncIterator[Opener]:
    opened: list[SseStream] = []

    async def opener(
        token: str | None, *, ready: bool = True, app: FastAPI | None = None, **kwargs: Any
    ) -> SseStream:
        stream = SseStream(app or stream_app, access_token=token, **kwargs)
        opened.append(stream)
        status = await stream.open()
        if ready and status == 200:
            first = await stream.next()
            assert first.retry is not None, "le premier bloc fixe le délai de reconnexion"
        return stream

    yield opener
    for stream in opened:
        await stream.close()


def _incident(n: uuid.UUID) -> Notification:
    return Notification(type="incident.created", entity_id=n)


def _summary(events: list[SseEvent]) -> list[tuple[str | None, Any]]:
    return [(e.event, e.payload) for e in events]


# --- Accès ---------------------------------------------------------------------------------


async def test_the_stream_is_an_event_stream(world: World, open_stream: Opener) -> None:
    stream = await open_stream(access_token(world.a.client), ready=False)
    assert stream.status == 200
    assert stream.headers["content-type"].startswith("text/event-stream")
    assert stream.headers["cache-control"] == "no-store"
    assert stream.headers["x-accel-buffering"] == "no"
    first = await stream.next()
    assert first.retry is not None
    assert first.retry >= 1000


async def test_the_stream_requires_a_valid_session(
    world: World, open_stream: Opener, clock: MutableClock
) -> None:
    for token in (None, "", "pas-un-jwt", mint_access({"sub": "x"})):
        stream = await open_stream(token)
        assert stream.status == 401, token
        assert stream.headers["content-type"].startswith("application/json")
        assert b'"unauthorized"' in await stream.body()
    token = access_token(world.a.client)
    clock.advance(901)
    stream = await open_stream(token)
    assert stream.status == 401


async def test_the_organization_comes_from_the_session_only(
    world: World, open_stream: Opener, redis: aioredis.Redis
) -> None:
    token = access_token(world.a.client)
    for query in (f"organization_id={world.b.org_id}", f"org={world.b.org_id}", "channel=x"):
        stream = await open_stream(token, query=query)
        assert stream.status == 422, query
    # Un en-tête qui désignerait B est ignoré : le flux reste celui de A.
    stream = await open_stream(
        token, headers={"X-Organization-Id": str(world.b.org_id), "X-Org": str(world.b.org_id)}
    )
    b_incident = world.b.incident_ids["inc-1007"]
    await notify(redis, world.b.org_id, _incident(b_incident))
    await notify(redis, world.a.org_id, _incident(world.a.incident_ids["inc-1003"]))
    assert _summary(await stream.events(1)) == [
        ("incident.created", {"type": "incident.created", "id": "inc-1003"})
    ]


# --- Isolation -----------------------------------------------------------------------------


async def test_a_never_receives_an_event_of_b(
    world: World, open_stream: Opener, redis: aioredis.Redis
) -> None:
    a = await open_stream(access_token(world.a.client))
    b = await open_stream(access_token(world.b.client))

    # Chez B : un incident et une source de B.
    await notify(redis, world.b.org_id, _incident(world.b.incident_ids["inc-1007"]))
    await notify(
        redis, world.b.org_id, Notification(type="source.updated", entity_id=world.b.sources[0])
    )
    # Publiés PAR ERREUR dans le journal de A, mais visant des ressources de B : la relecture
    # sous RLS les écarte.
    await notify(redis, world.a.org_id, _incident(world.b.incident_ids["inc-1000"]))
    await notify(
        redis, world.a.org_id, Notification(type="source.updated", entity_id=world.b.sources[1])
    )
    # Et une ressource inconnue de tous.
    await notify(redis, world.a.org_id, _incident(uuid.uuid4()))
    await notify(redis, world.a.org_id, _incident(world.a.incident_ids["inc-1003"]))

    received = await a.events(1)
    assert _summary(received) == [
        ("incident.created", {"type": "incident.created", "id": "inc-1003"})
    ]
    assert await a.quiet(10 * HEARTBEAT) == []
    raw = repr(received)
    for marker in [*world.b.markers, *map(str, world.b.sources), str(world.b.org_id)]:
        assert marker not in raw

    assert _summary(await b.events(2)) == [
        ("incident.created", {"type": "incident.created", "id": "inc-1007"}),
        ("source.updated", {"type": "source.updated", "id": str(world.b.sources[0])}),
    ]
    assert await b.quiet(10 * HEARTBEAT) == []


async def test_a_last_event_id_of_b_never_replays_b(
    world: World, open_stream: Opener, redis: aioredis.Redis
) -> None:
    b_ids = [
        await notify(redis, world.b.org_id, _incident(world.b.incident_ids[f"inc-100{n}"]))
        for n in range(4)
    ]
    a_ids = [
        await notify(redis, world.a.org_id, _incident(world.a.incident_ids[f"inc-100{n}"]))
        for n in range(2)
    ]
    stream = await open_stream(access_token(world.a.client), headers={"Last-Event-ID": b_ids[0]})
    replayed = await stream.events(2)
    assert [e.id for e in replayed] == a_ids
    assert {e.payload["id"] for e in replayed} == {"inc-1000", "inc-1001"}
    assert await stream.quiet(10 * HEARTBEAT) == []


# --- Messages ------------------------------------------------------------------------------


async def test_messages_are_minimal(
    world: World, open_stream: Opener, redis: aioredis.Redis
) -> None:
    stream = await open_stream(access_token(world.a.client))
    event_id = await notify(redis, world.a.org_id, _incident(world.a.incident_ids["inc-1001"]))
    [event] = await stream.events(1)
    assert event.id == event_id
    assert event.event == "incident.created"
    assert event.data == '{"type":"incident.created","id":"inc-1001"}'
    # Rien de la ressource elle-même : ni titre, ni sévérité, ni UUID interne.
    assert str(world.a.incident_ids["inc-1001"]) not in event.data


async def test_only_known_and_readable_events_are_forwarded(
    world: World, open_stream: Opener, redis: aioredis.Redis
) -> None:
    stream = await open_stream(access_token(world.a.client))
    await notify(redis, world.a.org_id, Notification(type="alert.created", entity_id=uuid.uuid4()))
    await redis.xadd(channel_for(world.a.org_id), {"type": "incident.created", "entity_id": "*"})
    await redis.xadd(channel_for(world.a.org_id), {"garbage": "x" * 500})
    await notify(redis, world.a.org_id, _incident(world.a.incident_ids["inc-1002"]))
    assert [e.payload for e in await stream.events(1)] == [
        {"type": "incident.created", "id": "inc-1002"}
    ]


async def test_a_heartbeat_keeps_an_idle_stream_alive(world: World, open_stream: Opener) -> None:
    stream = await open_stream(access_token(world.a.client))
    pings = [await stream.next(wait=1) for _ in range(3)]
    assert all(p.comments == ["ping"] and p.data is None for p in pings)


# --- Reprise -------------------------------------------------------------------------------


async def test_resume_replays_what_was_missed(
    world: World, open_stream: Opener, redis: aioredis.Redis
) -> None:
    ids = [
        await notify(redis, world.a.org_id, _incident(world.a.incident_ids[f"inc-100{n}"]))
        for n in range(4)
    ]
    stream = await open_stream(access_token(world.a.client), headers={"Last-Event-ID": ids[0]})
    replayed = await stream.events(3)
    assert [e.id for e in replayed] == ids[1:]
    assert [e.payload["id"] for e in replayed] == ["inc-1001", "inc-1002", "inc-1003"]
    # Puis le direct.
    live = await notify(redis, world.a.org_id, _incident(world.a.incident_ids["inc-1000"]))
    assert [e.id for e in await stream.events(1)] == [live]


async def test_resume_is_bounded(world: World, open_stream: Opener, redis: aioredis.Redis) -> None:
    incident = world.a.incident_ids["inc-1000"]
    ids = [await notify(redis, world.a.org_id, _incident(incident)) for _ in range(REPLAY + 3)]
    # Trop d'événements manqués : aucun rejeu, un `reset` (le front recharge tout).
    stream = await open_stream(access_token(world.a.client), headers={"Last-Event-ID": ids[0]})
    [reset] = await stream.events(1)
    assert (reset.event, reset.payload) == ("reset", {"type": "reset"})
    assert await stream.quiet(5 * HEARTBEAT) == []
    live = await notify(redis, world.a.org_id, _incident(incident))
    assert [e.id for e in await stream.events(1)] == [live]


async def test_resume_from_a_trimmed_position_resets(
    world: World,
    open_stream: Opener,
    redis: aioredis.Redis,
    make_app: Callable[..., FastAPI],
) -> None:
    from clearsoc_api.security.settings import StreamSettings

    app = make_app(
        stream=StreamSettings(heartbeat_seconds=HEARTBEAT, max_replay=100, retention=RETENTION)
    )
    incident = world.a.incident_ids["inc-1000"]
    ids = [
        await notify(redis, world.a.org_id, _incident(incident), retention=RETENTION)
        for _ in range(RETENTION + 4)
    ]
    assert await redis.xlen(channel_for(world.a.org_id)) == RETENTION
    token = access_token(world.a.client)
    # Position effacée du journal : on ne sait pas ce qui manque.
    stream = await open_stream(token, app=app, headers={"Last-Event-ID": ids[1]})
    assert [e.event for e in await stream.events(1)] == ["reset"]
    # Position encore conservée : rejeu exact.
    stream = await open_stream(token, app=app, headers={"Last-Event-ID": ids[-3]})
    assert [e.id for e in await stream.events(2)] == ids[-2:]


@pytest.mark.parametrize(
    "last_event_id", ["abc", "1-2-3", "-1-0", "1" * 40 + "-0", "1736928000000-x", " 1-0", ""]
)
async def test_a_malformed_last_event_id_is_ignored(
    last_event_id: str, world: World, open_stream: Opener, redis: aioredis.Redis
) -> None:
    await notify(redis, world.a.org_id, _incident(world.a.incident_ids["inc-1000"]))
    stream = await open_stream(
        access_token(world.a.client), headers={"Last-Event-ID": last_event_id}
    )
    assert stream.status == 200
    assert await stream.quiet(5 * HEARTBEAT) == []
    live = await notify(redis, world.a.org_id, _incident(world.a.incident_ids["inc-1001"]))
    assert [e.id for e in await stream.events(1)] == [live]


async def test_a_future_last_event_id_cannot_freeze_the_stream(
    world: World, open_stream: Opener, redis: aioredis.Redis
) -> None:
    await notify(redis, world.a.org_id, _incident(world.a.incident_ids["inc-1000"]))
    stream = await open_stream(
        access_token(world.a.client), headers={"Last-Event-ID": "99999999999999-0"}
    )
    assert [e.event for e in await stream.events(1)] == ["reset"]
    live = await notify(redis, world.a.org_id, _incident(world.a.incident_ids["inc-1001"]))
    assert [e.id for e in await stream.events(1)] == [live]


# --- Connexions ----------------------------------------------------------------------------


async def test_connections_are_limited_per_user(world: World, open_stream: Opener) -> None:
    token = access_token(world.a.client)
    streams = [await open_stream(token) for _ in range(LIMIT)]
    assert all(s.status == 200 for s in streams)
    refused = await open_stream(token)
    assert refused.status == 429
    assert b'"too_many_streams"' in await refused.body()
    # Les autres utilisateurs ne sont pas concernés.
    assert (await open_stream(access_token(world.b.client))).status == 200
    # Un onglet fermé libère sa place.
    await streams[0].close()
    assert (await open_stream(token)).status == 200


async def test_the_stream_closes_when_the_token_expires(
    world: World, open_stream: Opener, clock: MutableClock
) -> None:
    stream = await open_stream(access_token(world.a.client))
    clock.advance(901)
    last = await stream.until_closed()
    assert _summary(last) == [("session.ended", {"type": "session.ended"})]
    assert stream.ended


async def test_the_stream_closes_when_the_session_is_revoked(
    world: World, open_stream: Opener
) -> None:
    client = world.a.client
    token = access_token(client)
    stream = await open_stream(token)
    assert (await client.post(f"{PREFIX}/auth/logout", headers=csrf(client))).status_code == 204
    assert _summary(await stream.until_closed()) == [("session.ended", {"type": "session.ended"})]
    again = await open_stream(token)
    assert again.status == 401


async def test_the_stream_closes_when_the_member_is_removed(
    world: World, open_stream: Opener, seed_sessions: Sessions
) -> None:
    stream = await open_stream(access_token(world.a.client))
    async with seed_sessions() as session, session.begin():
        await session.execute(
            text("DELETE FROM memberships WHERE organization_id = :o AND user_id = :u"),
            {"o": world.a.org_id, "u": world.a.user_id},
        )
    assert _summary(await stream.until_closed()) == [("session.ended", {"type": "session.ended"})]


async def test_anonymous_stream_is_refused(make_client: ClientFactory) -> None:
    anonymous = await make_client(ip="198.51.100.199")
    response = await anonymous.get(f"{PREFIX}/stream")
    assert response.status_code == 401
    assert response.json() == UNAUTHORIZED


# --- Les mutations de l'API publient ----------------------------------------------------------


async def test_mutations_publish_after_commit(
    world: World, open_stream: Opener, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = world.a.client
    stream = await open_stream(access_token(client))
    incident = world.a.incidents[0]

    assert (
        await client.post(f"{PREFIX}/incidents/{incident}/acknowledge", headers=csrf(client))
    ).status_code == 200
    assert _summary(await stream.events(1)) == [
        ("incident.updated", {"type": "incident.updated", "id": incident})
    ]
    assert (
        await client.put(
            f"{PREFIX}/incidents/{incident}/playbook-progress",
            json={"done": ["rotate"]},
            headers=csrf(client),
        )
    ).status_code == 200
    assert [e.payload for e in await stream.events(1)] == [
        {"type": "incident.updated", "id": incident}
    ]
    created = await client.post(
        f"{PREFIX}/sources", json={"service": "webhook", "name": "Alertes"}, headers=csrf(client)
    )
    assert created.status_code == 201
    source_id = created.json()["source"]["id"]
    assert [e.payload for e in await stream.events(1)] == [
        {"type": "source.updated", "id": source_id}
    ]
    aws = str(world.a.sources[0])
    assert (
        await client.post(f"{PREFIX}/sources/{aws}/reconnect", headers=csrf(client))
    ).status_code == 200
    assert [e.payload for e in await stream.events(1)] == [{"type": "source.updated", "id": aws}]

    # Ce qui ne change rien de visible pour l'équipe ne publie rien.
    assert (
        await client.put(
            f"{PREFIX}/me/notification-preferences",
            json={"email": True, "slack": True, "criticalOnly": True},
            headers=csrf(client),
        )
    ).status_code == 200
    assert (await client.get(f"{PREFIX}/incidents/{incident}")).status_code == 200
    assert await stream.quiet(10 * HEARTBEAT) == []

    # Une mutation annulée ne publie rien : la notification part après le commit.
    from clearsoc_api.services import journal

    async def failing(*_: Any, **__: Any) -> None:
        raise RuntimeError("journal indisponible")

    monkeypatch.setattr(journal, "_insert", failing)
    assert (
        await client.post(f"{PREFIX}/incidents/{incident}/resolve", headers=csrf(client))
    ).status_code == 500
    assert await stream.quiet(10 * HEARTBEAT) == []


async def test_a_publish_failure_never_fails_the_mutation(
    world: World, monkeypatch: pytest.MonkeyPatch, seed_sessions: Sessions
) -> None:
    from redis.exceptions import ConnectionError as RedisConnectionError

    from clearsoc_api.services import realtime

    async def down(*_: Any, **__: Any) -> str:
        raise RedisConnectionError("redis indisponible")

    monkeypatch.setattr(realtime, "notify", down)
    client = world.a.client
    incident = world.a.incidents[0]
    response = await client.post(f"{PREFIX}/incidents/{incident}/acknowledge", headers=csrf(client))
    assert response.status_code == 200
    async with seed_sessions() as session:
        status = (
            await session.execute(
                text("SELECT status FROM incidents WHERE id = :i"),
                {"i": world.a.incident_ids[incident]},
            )
        ).scalar_one()
    assert status == "acknowledged"


async def test_a_disabled_source_is_not_announced(
    world: World, open_stream: Opener, redis: aioredis.Redis, seed_sessions: Sessions
) -> None:
    stream = await open_stream(access_token(world.a.client))
    disabled, active = world.a.sources[:2]
    async with seed_sessions() as session, session.begin():
        await session.execute(
            text("UPDATE sources SET enabled = false WHERE id = :s"), {"s": disabled}
        )
    for source in (disabled, active):
        await notify(redis, world.a.org_id, Notification(type="source.updated", entity_id=source))
    assert [e.payload for e in await stream.events(1)] == [
        {"type": "source.updated", "id": str(active)}
    ]
    assert await stream.quiet(5 * HEARTBEAT) == []

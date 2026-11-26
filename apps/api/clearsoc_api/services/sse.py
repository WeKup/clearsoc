"""Flux temps réel `GET /stream` (SSE) : ce que l'organisation de la session doit relire.

Isolation, deux barrières indépendantes :
1. le journal lu est celui de l'organisation du JETON vérifié (`principal.organization_id`) ;
   aucun paramètre, en-tête ni identifiant d'événement ne choisit un autre journal ;
2. chaque événement est relu sous RLS (`tenant_session`) avant l'envoi, pour obtenir
   l'identifiant public de la ressource : une ressource d'une autre organisation, même
   publiée par erreur dans ce journal, est introuvable et rien n'est envoyé.

Messages minimaux : `id` (position dans le journal), `event` (type) et `data` =
`{"type", "id"}` avec l'identifiant PUBLIC (`inc-NNNN`, UUID de source). Le front relit la
ressource par l'API. Messages de contrôle sans `id` : `reset` (reprise impossible, tout
recharger) et `session.ended` (avant la fermeture par le serveur).

Reprise : `Last-Event-ID` (format `ms-seq` de Redis, sinon ignoré). Rejeu exact si la
position est encore couverte par le journal et qu'au plus `max_replay` événements manquent ;
sinon `reset`. Une position future (forgée) donne aussi `reset` : elle ne peut pas geler le
flux.

Durée de vie : à chaque tour (au plus `heartbeat_seconds`), le flux vérifie l'expiration du
jeton d'accès, sa révocation et l'appartenance à l'organisation, et renouvelle sa place
parmi les connexions de l'utilisateur (au plus `max_connections_per_user`).
"""

import json
import re
import uuid
from collections.abc import AsyncIterator
from typing import TYPE_CHECKING

import anyio
import redis.asyncio as aioredis
from sqlalchemy import select

from clearsoc_db.models import Incident, Source
from clearsoc_db.tenancy import tenant_session
from clearsoc_queue.notifications import Notification, bounds, read, trimmed_before, window

from ..deps import Principal, is_member
from .sessions import is_revoked

if TYPE_CHECKING:
    from ..app import ApiDeps

FORWARDED = ("incident.created", "incident.updated", "source.updated")
_EVENT_ID = re.compile(r"[0-9]{1,15}-[0-9]{1,10}", re.ASCII)
_SLOTS_PREFIX = "stream:connections:"
_BATCH = 50

# KEYS[1] : places de l'utilisateur (score = fin du bail). ARGV : maintenant, fin du bail,
# limite, identifiant de la connexion, durée de vie de la clé.
_TAKE_SLOT = """
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', ARGV[1])
if not redis.call('ZSCORE', KEYS[1], ARGV[4])
   and redis.call('ZCARD', KEYS[1]) >= tonumber(ARGV[3]) then
  return 0
end
redis.call('ZADD', KEYS[1], ARGV[2], ARGV[4])
redis.call('EXPIRE', KEYS[1], ARGV[5])
return 1
"""


def parse_event_id(raw: str | None) -> tuple[int, int] | None:
    if raw is None or not _EVENT_ID.fullmatch(raw):
        return None
    ms, seq = raw.split("-")
    return int(ms), int(seq)


def _order(event_id: str) -> tuple[int, int]:
    ms, _, seq = event_id.partition("-")
    return int(ms), int(seq or 0)


def _frame(event: str, payload: dict[str, str], event_id: str | None = None) -> str:
    data = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    head = f"id: {event_id}\n" if event_id is not None else ""
    return f"{head}event: {event}\ndata: {data}\n\n"


def _control(kind: str) -> str:
    return _frame(kind, {"type": kind})


# --- Places par utilisateur --------------------------------------------------------------


async def take_slot(deps: "ApiDeps", user_id: uuid.UUID, connection: str) -> bool:
    """Prend (ou renouvelle) la place de cette connexion. Faux si l'utilisateur est au plus."""
    settings = deps.stream
    now = deps.clock()
    taken = await deps.redis.eval(
        _TAKE_SLOT,
        1,
        f"{_SLOTS_PREFIX}{user_id}",
        repr(now),
        repr(now + settings.lease_seconds),
        settings.max_connections_per_user,
        connection,
        int(settings.lease_seconds) + 60,
    )
    return bool(taken)


async def free_slot(redis: aioredis.Redis, user_id: uuid.UUID, connection: str) -> None:
    await redis.zrem(f"{_SLOTS_PREFIX}{user_id}", connection)


# --- Reprise -------------------------------------------------------------------------------


async def _start(
    deps: "ApiDeps", org: uuid.UUID, last_event_id: str | None
) -> tuple[str, bool, list[tuple[str, Notification]]]:
    """Position de départ, `reset` à envoyer ou non, événements à rejouer."""
    _, top = await bounds(deps.redis, org)
    live = top or "0-0"
    wanted = parse_event_id(last_event_id)
    if wanted is None:
        return live, False, []
    if top is None or wanted > _order(top):
        return live, True, []  # journal vide ou expiré, ou position forgée dans le futur
    first_kept = await trimmed_before(deps.redis, org)
    if first_kept is not None and wanted < _order(first_kept):
        return live, True, []  # des événements après cette position ont pu être effacés
    after = f"{wanted[0]}-{wanted[1]}"
    missed = await window(deps.redis, org, after, count=deps.stream.max_replay + 1)
    if missed.seen > deps.stream.max_replay:
        return live, True, []
    return missed.last_id or after, False, missed.items


# --- Relecture sous RLS --------------------------------------------------------------------


async def _public_ids(
    deps: "ApiDeps", org: uuid.UUID, items: list[tuple[str, Notification]]
) -> list[str]:
    """Les messages à envoyer : seulement ce que l'organisation peut lire, sous RLS."""
    wanted = [(i, n) for i, n in items if n.type in FORWARDED]
    if not wanted:
        return []
    incidents = {n.entity_id for _, n in wanted if n.type.startswith("incident.")}
    sources = {n.entity_id for _, n in wanted if n.type.startswith("source.")}
    async with tenant_session(deps.sessions, org) as session:
        found: dict[uuid.UUID, str] = {}
        if incidents:
            rows = await session.execute(
                select(Incident.id, Incident.public_id).where(
                    Incident.organization_id == org, Incident.id.in_(incidents)
                )
            )
            found |= {r.id: r.public_id for r in rows}
        if sources:
            rows = await session.execute(
                select(Source.id).where(
                    Source.organization_id == org,
                    Source.id.in_(sources),
                    Source.enabled.is_(True),
                )
            )
            found |= {r.id: str(r.id) for r in rows}
    return [
        _frame(n.type, {"type": n.type, "id": found[n.entity_id]}, event_id)
        for event_id, n in wanted
        if n.entity_id in found
    ]


# --- Le flux -------------------------------------------------------------------------------


async def _still_valid(deps: "ApiDeps", principal: Principal) -> bool:
    if deps.clock() >= principal.expires_at:
        return False
    if await is_revoked(deps.redis, principal.session_id):
        return False
    return await is_member(deps, principal.user_id, principal.organization_id)


async def events(
    deps: "ApiDeps", principal: Principal, connection: str, last_event_id: str | None
) -> AsyncIterator[str]:
    """Le corps du flux. La place `connection` a été prise par la route ; rendue à la fin."""
    org = principal.organization_id
    settings = deps.stream
    try:
        cursor, reset, missed = await _start(deps, org, last_event_id)
        yield f"retry: {settings.retry_ms}\n\n"
        if reset:
            yield _control("reset")
        for frame in await _public_ids(deps, org, missed):
            yield frame
        while True:
            if not await _still_valid(deps, principal):
                yield _control("session.ended")
                return
            if not await take_slot(deps, principal.user_id, connection):
                return  # place perdue (bail expiré puis reprise par un autre onglet)
            batch = await read(
                deps.redis,
                org,
                cursor,
                count=_BATCH,
                block_ms=max(1, int(settings.heartbeat_seconds * 1000)),
            )
            if batch.last_id is None:
                yield ": ping\n\n"
                continue
            cursor = batch.last_id
            for frame in await _public_ids(deps, org, batch.items):
                yield frame
    finally:
        # Déconnexion du navigateur = annulation : la libération ne doit pas être annulée.
        with anyio.CancelScope(shield=True):
            await free_slot(deps.redis, principal.user_id, connection)

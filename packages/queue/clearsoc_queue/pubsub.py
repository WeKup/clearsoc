"""Notifications temps réel : un journal Redis plafonné par organisation (`notifications:{org_id}`).

Un Redis Stream par organisation, et non un canal pub/sub (plan, D-2.8 C) : le flux SSE doit
reprendre là où le navigateur s'était arrêté (`Last-Event-ID`), et un message pub/sub publié
pendant une reconnexion est perdu. Le journal garde les `retention` derniers événements
(tronquage exact), et disparaît après 7 jours sans événement.

L'isolation tient à la structure : la clé est construite à partir d'un UUID validé, et un
lecteur ne lit que la clé de son organisation. Aucun filtre à « penser à appliquer ». Une
notification ne porte qu'un type et un identifiant ; le front relit la donnée par l'API
(donc sous RLS). Une entrée illisible est ignorée, jamais fatale, mais fait avancer la
position de lecture.
"""

import uuid
from typing import Any, Literal, NamedTuple

import redis.asyncio as aioredis
from pydantic import BaseModel, ConfigDict, ValidationError
from redis.exceptions import ResponseError

NotificationType = Literal[
    "incident.created", "incident.updated", "source.updated", "alert.created"
]

DEFAULT_RETENTION = 1000
IDLE_EXPIRY_SECONDS = 7 * 24 * 3600


class Notification(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    type: NotificationType
    entity_id: uuid.UUID


class Batch(NamedTuple):
    # Dernière position lue, entrées illisibles comprises (None : rien de nouveau).
    last_id: str | None
    items: list[tuple[str, Notification]]
    # Entrées lues, illisibles comprises.
    seen: int = 0


def _batch(entries: list[Any]) -> Batch:
    items = [
        (_text(event_id), parsed)
        for event_id, fields in entries
        if (parsed := _parse(fields)) is not None
    ]
    return Batch(_text(entries[-1][0]) if entries else None, items, len(entries))


def channel_for(organization_id: uuid.UUID) -> str:
    if not isinstance(organization_id, uuid.UUID):
        raise TypeError("organization_id doit être un UUID")
    return f"notifications:{organization_id}"


def _text(value: Any) -> str:
    return value.decode() if isinstance(value, bytes) else str(value)


def _parse(fields: dict[Any, Any]) -> Notification | None:
    try:
        return Notification.model_validate(
            {_text(k): _text(v) for k, v in fields.items()}, strict=False
        )
    except (ValidationError, UnicodeDecodeError):
        return None


async def notify(
    redis: aioredis.Redis,
    organization_id: uuid.UUID,
    notification: Notification,
    *,
    retention: int = DEFAULT_RETENTION,
) -> str:
    """Ajoute la notification au journal de l'organisation ; renvoie son identifiant."""
    key = channel_for(organization_id)
    async with redis.pipeline(transaction=True) as pipe:
        pipe.xadd(
            key,
            {"type": notification.type, "entity_id": str(notification.entity_id)},
            maxlen=retention,
            approximate=False,
        )
        pipe.expire(key, IDLE_EXPIRY_SECONDS)
        event_id, _ = await pipe.execute()
    return _text(event_id)


async def read(
    redis: aioredis.Redis,
    organization_id: uuid.UUID,
    after: str,
    *,
    count: int,
    block_ms: int | None = None,
) -> Batch:
    """Les notifications postérieures à `after`, au plus `count` (bloquant si `block_ms`)."""
    found: Any = await redis.xread(
        {channel_for(organization_id): after}, count=count, block=block_ms
    )
    if not found:
        return Batch(None, [])
    # RESP2 (client par défaut) : [[clé, [(id, champs), …]]].
    return _batch(list(found[0][1]))


async def bounds(
    redis: aioredis.Redis, organization_id: uuid.UUID
) -> tuple[str | None, str | None]:
    """Identifiants du plus ancien et du plus récent événement encore conservés."""
    key = channel_for(organization_id)
    first = await redis.xrange(key, count=1)
    last = await redis.xrevrange(key, count=1)
    return (
        _text(first[0][0]) if first else None,
        _text(last[0][0]) if last else None,
    )


async def window(
    redis: aioredis.Redis, organization_id: uuid.UUID, after: str, *, count: int
) -> Batch:
    """Notifications postérieures à `after` (exclu), au plus `count`, sans bloquer (reprise)."""
    entries = await redis.xrange(channel_for(organization_id), min=f"({after}", count=count)
    return _batch(list(entries or []))


async def trimmed_before(redis: aioredis.Redis, organization_id: uuid.UUID) -> str | None:
    """Premier identifiant conservé si le plafond a déjà effacé des événements, sinon None.

    Le plafond efface toujours les plus anciens : une reprise depuis une position antérieure
    à ce premier identifiant a pu perdre des événements ; après, elle est exacte. (Redis 7 :
    `entries-added` compte tout ce qui a été ajouté, `length` ce qui reste.)
    """
    try:
        info = {
            _text(k): v for k, v in (await redis.xinfo_stream(channel_for(organization_id))).items()
        }
    except ResponseError:  # journal absent
        return None
    if int(info.get("entries-added", 0)) <= int(info.get("length", 0)):
        return None
    first = info.get("recorded-first-entry-id")
    if first is None and info.get("first-entry"):
        first = info["first-entry"][0]
    return _text(first) if first is not None else None

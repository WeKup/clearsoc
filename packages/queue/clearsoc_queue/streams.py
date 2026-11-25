"""Redis Streams : publication, consumer groups, reprise, file des échecs, MAXLEN.

Garanties, et leurs limites
---------------------------
- **Postgres est la source de vérité.** Un message ne contient que des identifiants
  (`organization_id`, `raw_event_id`, et `alert_id` pour le second flux) : jamais de
  payload, de credential ni de secret. Le consumer relit la donnée en base.
- **Livraison au moins une fois.** Un message non acquitté (crash, timeout) est repris
  par un autre consumer (XAUTOCLAIM) et peut donc être reçu DEUX fois. Le traitement est
  rendu idempotent par une clé métier par message (`StreamMessage.idempotency_key`) :
  verrou de courte durée contre deux consumers simultanés, marqueur « traité » une fois
  le handler terminé. Le marqueur évite un retraitement ; il ne remplace pas les
  contraintes d'unicité en base (le crash entre « handler fini » et « marqueur posé »
  reste possible). Les handlers écrivent donc de façon idempotente, avec
  `Delivery.idempotency_key` comme clé.
- **Message toxique** : après `max_deliveries` tentatives, ou tout de suite s'il est mal
  formé ou rejeté définitivement, il part dans `<flux>:dead` et est acquitté. Il ne
  bloque jamais le flux.
- **MAXLEN** : le flux est tronqué à `maxlen` entrées. Un consumer trop lent peut donc
  perdre des messages non lus. La base les a toujours : `clearsoc_queue.replay` les
  republie depuis `raw_events`. Le consumer logue un avertissement quand son retard
  approche la limite.
"""

import asyncio
import logging
import time
import uuid
from collections.abc import Awaitable, Callable, Mapping
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal, cast

import redis.asyncio as aioredis
from pydantic import BaseModel, ConfigDict, ValidationError, field_validator
from redis.exceptions import RedisError, ResponseError

from clearsoc_shared.ocsf import OcsfValidationError

log = logging.getLogger("clearsoc.queue")

STREAM_RAW_EVENTS = "raw_events"
STREAM_ALERTS_CLASSIFIED = "alerts_classified"
GROUP_TRIAGE = "triage"
GROUP_ANALYST = "analyst"

DEFAULT_MAXLEN = 100_000
DEAD_LETTER_MAXLEN = 10_000
BACKLOG_WARNING_RATIO = 0.8
DONE_MARKER_TTL_SECONDS = 7 * 24 * 3600  # aligné sur la rétention de raw_events

_REASON_MAX = 300

Redis = aioredis.Redis


def dead_letter_stream(stream: str) -> str:
    return f"{stream}:dead"


class PermanentFailure(Exception):  # noqa: N818 - lu comme un état (« échec permanent »)
    """Le handler signale que réessayer ne servira à rien : le message part en dead letter."""


class StreamMessage(BaseModel):
    """Le seul contenu autorisé d'un message : des identifiants, rien d'autre.

    `extra="forbid"` : un champ en plus (donc un secret glissé par erreur) est refusé à la
    publication comme à la lecture.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    organization_id: uuid.UUID
    raw_event_id: uuid.UUID
    alert_id: uuid.UUID | None = None
    schema_version: Literal[1] = 1

    @field_validator("schema_version", mode="before")
    @classmethod
    def _version_from_redis(cls, value: object) -> object:
        # Redis ne stocke que des chaînes : « 1 » doit être lu comme la version 1.
        return int(value) if isinstance(value, str) and value.isdigit() else value

    def to_fields(self) -> dict[str, str]:
        fields = {
            "schema_version": str(self.schema_version),
            "organization_id": str(self.organization_id),
            "raw_event_id": str(self.raw_event_id),
        }
        if self.alert_id is not None:
            fields["alert_id"] = str(self.alert_id)
        return fields

    @classmethod
    def from_fields(cls, fields: Mapping[str, str]) -> "StreamMessage":
        return cls.model_validate(dict(fields))

    @property
    def idempotency_key(self) -> str:
        """Clé métier : identique pour deux publications du même fait, quel que soit l'id Redis."""
        return f"{self.organization_id}:{self.raw_event_id}:{self.alert_id or '-'}"


@dataclass(frozen=True)
class Delivery:
    message: StreamMessage
    entry_id: str
    delivery_count: int

    @property
    def idempotency_key(self) -> str:
        return self.message.idempotency_key


Handler = Callable[[Delivery], Awaitable[None]]


async def publish(
    redis: Redis,
    stream: str,
    message: StreamMessage,
    *,
    maxlen: int = DEFAULT_MAXLEN,
    approximate: bool = True,
) -> str:
    """Ajoute un message et borne le flux à `maxlen` (approximatif par défaut : plus rapide)."""
    # redis-py type ses champs de façon trop étroite ; nos champs sont des chaînes.
    fields = cast(Any, message.to_fields())
    entry_id = await redis.xadd(stream, fields, maxlen=maxlen, approximate=approximate)
    return str(entry_id)


# --- Retard et MAXLEN ---------------------------------------------------------


@dataclass(frozen=True)
class Backlog:
    """Retard d'un groupe. `unread` = entrées pas encore livrées : celles que MAXLEN menace."""

    stream_length: int
    unread: int
    pending: int
    maxlen: int

    @property
    def ratio(self) -> float:
        return self.unread / self.maxlen if self.maxlen else 0.0


async def backlog(redis: Redis, stream: str, group: str, *, maxlen: int) -> Backlog:
    try:
        groups = await redis.xinfo_groups(stream)
    except ResponseError:  # flux inexistant : rien à lire, rien à perdre
        return Backlog(0, 0, 0, maxlen)
    length = int(await redis.xlen(stream))
    info = next((g for g in groups if g["name"] == group), None)
    if info is None:  # groupe pas encore créé : tout le flux est « non lu »
        return Backlog(length, length, 0, maxlen)
    unread = info.get("lag")
    if unread is None:  # Redis ne sait pas le calculer (entrées supprimées) : on compte
        rest = cast(
            list[Any],
            await redis.xrange(stream, min=f"({info['last-delivered-id']}", count=maxlen + 1),
        )
        unread = len(rest)
    return Backlog(length, int(unread), int(info["pending"]), maxlen)


async def warn_if_near_limit(
    redis: Redis,
    stream: str,
    group: str,
    *,
    maxlen: int,
    ratio: float = BACKLOG_WARNING_RATIO,
) -> bool:
    """Logue un avertissement si le retard approche MAXLEN. Renvoie True s'il a été émis."""
    state = await backlog(redis, stream, group, maxlen=maxlen)
    if state.ratio < ratio:
        return False
    log.warning(
        "Retard du consumer proche de MAXLEN : des messages non lus vont être tronqués. "
        "Postgres les a toujours : republier avec `python -m clearsoc_queue.replay`. "
        "stream=%s group=%s non_lus=%d en_cours=%d maxlen=%d (%.0f%%)",
        stream,
        group,
        state.unread,
        state.pending,
        maxlen,
        state.ratio * 100,
    )
    return True


# --- Consumer -----------------------------------------------------------------


def _short(text: str) -> str:
    return text if len(text) <= _REASON_MAX else text[: _REASON_MAX - 1] + "…"


class Consumer:
    """Un membre d'un consumer group.

    `poll_once()` fait une passe (messages orphelins, puis nouveaux) ; `run()` boucle
    jusqu'à l'arrêt demandé. Une exception du handler n'arrête jamais le consumer.
    """

    def __init__(
        self,
        redis: Redis,
        *,
        stream: str,
        group: str,
        name: str,
        handler: Handler,
        maxlen: int = DEFAULT_MAXLEN,
        max_deliveries: int = 5,
        min_idle_ms: int = 60_000,
        batch_size: int = 10,
        handler_timeout: float = 30.0,
        backlog_check_interval: float = 30.0,
        activity: Callable[[], AbstractContextManager[None]] = nullcontext,
    ) -> None:
        self._redis = redis
        # Phase de travail signalée à la pulsation des agents (une passe = un appel).
        self.activity = activity
        self.stream = stream
        self.group = group
        self.name = name
        self._handler = handler
        self.maxlen = maxlen
        self.max_deliveries = max_deliveries
        self.min_idle_ms = min_idle_ms
        self.batch_size = batch_size
        self.handler_timeout = handler_timeout
        # Le verrou doit survivre au handler, sinon un second consumer pourrait entrer.
        self._lease_ms = int((handler_timeout + 5) * 1000)
        self._backlog_check_interval = backlog_check_interval
        self._dead_stream = dead_letter_stream(stream)

    # Clés d'idempotence : une par (flux, groupe, message métier).
    def _key(self, kind: str, message: StreamMessage) -> str:
        return f"idem:{kind}:{self.stream}:{self.group}:{message.idempotency_key}"

    async def setup(self) -> None:
        """Crée le groupe depuis le début du flux (un message publié avant lui est lu)."""
        try:
            await self._redis.xgroup_create(self.stream, self.group, id="0", mkstream=True)
        except ResponseError as exc:
            if "BUSYGROUP" not in str(exc):
                raise

    async def poll_once(self, *, block_ms: int | None = None) -> int:
        """Une passe. Renvoie le nombre de messages vus (traités, ignorés ou rejetés)."""
        seen = await self._reclaim_orphans()
        response = cast(
            list[Any],
            await self._redis.xreadgroup(
                self.group, self.name, {self.stream: ">"}, count=self.batch_size, block=block_ms
            ),
        )
        for _stream, entries in response:
            for entry_id, fields in entries:
                await self._handle(entry_id, fields, delivery_count=1)
                seen += 1
        return seen

    async def run(self, stop: asyncio.Event) -> None:
        await self.setup()
        next_check = 0.0
        backoff = 1.0
        while not stop.is_set():
            try:
                if time.monotonic() >= next_check:
                    await warn_if_near_limit(
                        self._redis, self.stream, self.group, maxlen=self.maxlen
                    )
                    next_check = time.monotonic() + self._backlog_check_interval
                with self.activity():
                    await self.poll_once(block_ms=1000)
                backoff = 1.0
            except RedisError:
                log.exception("Redis indisponible, nouvel essai dans %.0f s", backoff)
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2, 30.0)

    async def _reclaim_orphans(self) -> int:
        """Reprend les messages livrés à un consumer qui ne les a pas acquittés."""
        seen = 0
        cursor = "0-0"
        for _ in range(10):  # au plus 10 pages par passe
            claimed = await self._redis.xautoclaim(
                self.stream,
                self.group,
                self.name,
                min_idle_time=self.min_idle_ms,
                start_id=cursor,
                count=self.batch_size,
            )
            cursor, entries = claimed[0], claimed[1]
            deleted = claimed[2] if len(claimed) > 2 else []
            if deleted:
                # Tronqués par MAXLEN alors qu'ils étaient en attente : on les sort de la liste.
                await self._redis.xack(self.stream, self.group, *deleted)
                log.warning(
                    "%d message(s) en attente tronqués par MAXLEN, à republier depuis "
                    "Postgres. stream=%s group=%s",
                    len(deleted),
                    self.stream,
                    self.group,
                )
            for entry_id, fields in entries:
                await self._handle(
                    entry_id, fields, delivery_count=await self._deliveries(entry_id)
                )
                seen += 1
            if cursor in ("0-0", b"0-0"):
                break
        return seen

    async def _deliveries(self, entry_id: str) -> int:
        rows = await self._redis.xpending_range(
            self.stream, self.group, min=entry_id, max=entry_id, count=1
        )
        return int(rows[0]["times_delivered"]) if rows else 1

    async def _handle(
        self, entry_id: str, fields: Mapping[str, str] | None, *, delivery_count: int
    ) -> None:
        if not fields:  # entrée supprimée entre-temps
            await self._ack(entry_id)
            return
        try:
            message = StreamMessage.from_fields(fields)
        except ValidationError:
            # Champs inconnus ou mal formés. On ne recopie aucune valeur : elle pourrait être
            # un secret. Seul l'identifiant d'entrée permet d'enquêter.
            await self._dead_letter(entry_id, None, "message mal formé (champs inattendus)", 0)
            return

        if delivery_count > self.max_deliveries:
            raw_cause = await self._redis.get(self._key("fail", message))
            cause = raw_cause.decode() if isinstance(raw_cause, bytes) else raw_cause or "inconnue"
            await self._dead_letter(
                entry_id,
                message,
                f"abandonné après {self.max_deliveries} tentatives (dernière erreur : {cause})",
                delivery_count,
            )
            return

        if await self._redis.exists(self._key("done", message)):
            await self._ack(entry_id)  # déjà traité (rejeu, double publication)
            return

        token = uuid.uuid4().hex
        lock_key = self._key("lock", message)
        if not await self._redis.set(lock_key, token, nx=True, px=self._lease_ms):
            return  # traité en ce moment par un autre consumer : on reverra l'entrée plus tard
        try:
            await self._run_handler(entry_id, message, delivery_count)
        finally:
            await self._release(lock_key, token)

    async def _run_handler(self, entry_id: str, message: StreamMessage, deliveries: int) -> None:
        delivery = Delivery(message, entry_id, deliveries)
        try:
            await asyncio.wait_for(self._handler(delivery), timeout=self.handler_timeout)
        except (PermanentFailure, OcsfValidationError) as exc:
            await self._dead_letter(entry_id, message, _short(str(exc)), deliveries)
            return
        except Exception as exc:  # noqa: BLE001 - un handler ne doit jamais faire tomber le consumer
            # Seul le TYPE de l'erreur est conservé : son texte peut contenir des données.
            await self._redis.set(self._key("fail", message), type(exc).__name__, ex=3600)
            log.warning(
                "Échec du traitement, nouvel essai après reprise. stream=%s entry=%s "
                "tentative=%d/%d erreur=%s",
                self.stream,
                entry_id,
                deliveries,
                self.max_deliveries,
                type(exc).__name__,
            )
            return
        await self._redis.set(self._key("done", message), "1", ex=DONE_MARKER_TTL_SECONDS)
        await self._ack(entry_id)

    async def _ack(self, entry_id: str) -> None:
        await self._redis.xack(self.stream, self.group, entry_id)

    async def _release(self, lock_key: str, token: str) -> None:
        # On ne supprime le verrou que s'il est encore le nôtre (le bail a pu expirer).
        script = (
            'if redis.call("get", KEYS[1]) == ARGV[1] then '
            'return redis.call("del", KEYS[1]) else return 0 end'
        )
        await self._redis.eval(script, 1, lock_key, token)

    async def _dead_letter(
        self, entry_id: str, message: StreamMessage | None, reason: str, deliveries: int
    ) -> None:
        """Déplace le message dans `<flux>:dead` et l'acquitte, de façon atomique."""
        entry: dict[str, str] = {
            "original_id": entry_id,
            "group": self.group,
            "consumer": self.name,
            "reason": _short(reason),
            "deliveries": str(deliveries),
            "failed_at": datetime.now(UTC).isoformat(),
        }
        if message is not None:
            entry.update(message.to_fields())  # seulement les champs autorisés
        async with self._redis.pipeline(transaction=True) as pipe:
            pipe.xadd(
                self._dead_stream, cast(Any, entry), maxlen=DEAD_LETTER_MAXLEN, approximate=True
            )
            pipe.xack(self.stream, self.group, entry_id)
            await pipe.execute()
        log.error(
            "Message envoyé en dead letter. stream=%s entry=%s raison=%s",
            self.stream,
            entry_id,
            _short(reason),
        )

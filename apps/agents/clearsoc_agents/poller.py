"""Poller : planifie `backfill()` puis `poll()` des connecteurs, source par source.

À chaque tour (`tick_seconds`) :
1. il liste les sources actives et réelles de toutes les organisations, par la seule voie
   possible sous RLS : `poller_list_sources()` (identifiants uniquement, migration 0006) ;
2. pour chaque source dont l'échéance est passée, il prend un **verrou Redis par source**
   (`SET NX PX`, jeton aléatoire, libération par compare-et-supprime) : deux pollers, dans ce
   processus ou un autre, n'interrogent jamais la même source en même temps. Le verrou expire
   seul si le processus meurt ;
3. il charge le connecteur sous la RLS de l'organisation de la source (`load_connector`,
   credentials déchiffrées), lance le backfill s'il n'est pas terminé, sinon le poll ;
4. succès : prochaine échéance à `POLL_INTERVAL`. Échec : **backoff exponentiel** par source
   (1 min, 2, 4… jusqu'à 1 h), avec gigue. Une source en échec ne bloque jamais les autres.

Le poller ne sait rien des sources : le registre choisit le connecteur, et une source qui
reçoit ses événements (mode push) ou dont le connecteur n'est pas disponible est simplement
réexaminée plus tard. Les erreurs ne sont loguées que par leur type.
"""

import asyncio
import logging
import random
import time
import uuid
from collections.abc import Awaitable, Callable
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum

import redis.asyncio as aioredis
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from clearsoc_agents.base import sleep_until_stopped
from clearsoc_connectors.base import BaseConnector, ConnectorMode, SyncResult
from clearsoc_connectors.registry import UnknownConnector, load_connector
from clearsoc_db.repositories.sources import PollableSource, list_pollable_sources
from clearsoc_shared.crypto import CredentialCipher
from clearsoc_shared.enums import SourceStatus

log = logging.getLogger("clearsoc.agents.poller")

# (organisation, source) → connecteur prêt à l'emploi.
ConnectorLoader = Callable[[uuid.UUID, uuid.UUID], Awaitable[BaseConnector]]

_RELEASE = (
    'if redis.call("get", KEYS[1]) == ARGV[1] then '
    'return redis.call("del", KEYS[1]) else return 0 end'
)


def connector_loader(
    sessions: async_sessionmaker[AsyncSession], redis: aioredis.Redis, cipher: CredentialCipher
) -> ConnectorLoader:
    async def load(organization_id: uuid.UUID, source_id: uuid.UUID) -> BaseConnector:
        return await load_connector(sessions, redis, cipher, organization_id, source_id)

    return load


@dataclass(frozen=True)
class PollerSettings:
    tick_seconds: float = 30.0
    lock_ttl_seconds: float = 15 * 60
    sync_timeout_seconds: float = 10 * 60
    base_backoff_seconds: float = 60.0
    max_backoff_seconds: float = 3600.0
    # Source en push ou connecteur indisponible : réexaminée au bout de ce délai.
    idle_recheck_seconds: float = 3600.0
    concurrency: int = 4


class Outcome(StrEnum):
    SYNCED = "synced"
    FAILED = "failed"
    LOCKED = "locked"  # une autre instance l'interroge en ce moment
    NOT_POLLED = "not_polled"  # push, indisponible ou introuvable


@dataclass
class _Schedule:
    next_due: float = 0.0
    failures: int = 0


@dataclass(frozen=True)
class SourceLock:
    redis: aioredis.Redis
    source_id: uuid.UUID
    ttl_seconds: float
    token: str = field(default_factory=lambda: uuid.uuid4().hex)

    @property
    def key(self) -> str:
        return f"poller:lock:{self.source_id}"

    async def acquire(self) -> bool:
        acquired = await self.redis.set(
            self.key, self.token, nx=True, px=int(self.ttl_seconds * 1000)
        )
        return bool(acquired)

    async def release(self) -> None:
        # Seulement s'il est encore le nôtre : le bail a pu expirer et passer à un autre.
        await self.redis.eval(_RELEASE, 1, self.key, self.token)


class Poller:
    name = "poller"

    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        redis: aioredis.Redis,
        loader: ConnectorLoader,
        *,
        settings: PollerSettings | None = None,
        clock: Callable[[], float] = time.monotonic,
        utcnow: Callable[[], datetime] = lambda: datetime.now(UTC),
        jitter: Callable[[], float] = random.random,
        activity: Callable[[], AbstractContextManager[None]] = nullcontext,
    ) -> None:
        # Phase de travail signalée à la pulsation des agents (un tour = un appel).
        self.activity = activity
        self.sessions = sessions
        self.redis = redis
        self.loader = loader
        self.settings = settings or PollerSettings()
        self.clock = clock
        self.utcnow = utcnow
        self.jitter = jitter
        self._schedules: dict[uuid.UUID, _Schedule] = {}

    async def run(self, stop: asyncio.Event) -> None:
        while not stop.is_set():
            try:
                with self.activity():
                    await self.tick()
            except Exception as exc:  # noqa: BLE001 - un tour raté ne doit pas arrêter le poller
                log.error("Tour du poller en échec (%s)", type(exc).__name__)
            if await sleep_until_stopped(stop, self.settings.tick_seconds):
                return

    async def tick(self) -> dict[uuid.UUID, Outcome]:
        async with self.sessions() as session, session.begin():
            sources = await list_pollable_sources(session)
        now = self.clock()
        due = [s for s in sources if self._schedule(s.source_id).next_due <= now]
        gate = asyncio.Semaphore(self.settings.concurrency)

        async def guarded(source: PollableSource) -> tuple[uuid.UUID, Outcome]:
            async with gate:
                return source.source_id, await self.poll_source(source)

        return dict(await asyncio.gather(*(guarded(s) for s in due)))

    def next_due(self, source_id: uuid.UUID) -> float:
        return self._schedule(source_id).next_due

    def _schedule(self, source_id: uuid.UUID) -> _Schedule:
        return self._schedules.setdefault(source_id, _Schedule())

    async def poll_source(self, source: PollableSource) -> Outcome:
        lock = SourceLock(self.redis, source.source_id, self.settings.lock_ttl_seconds)
        if not await lock.acquire():
            return Outcome.LOCKED
        schedule = self._schedule(source.source_id)
        try:
            connector = await self.loader(source.organization_id, source.source_id)
            if connector.MODE is not ConnectorMode.POLL:
                return self._idle(schedule)
            result = await asyncio.wait_for(
                self._sync(connector), timeout=self.settings.sync_timeout_seconds
            )
        except (UnknownConnector, LookupError):
            return self._idle(schedule)
        except Exception as exc:  # noqa: BLE001 - une source en échec n'arrête pas les autres
            log.warning(
                "Synchronisation en échec (%s)",
                type(exc).__name__,
                extra={"source_id": str(source.source_id)},
            )
            return self._failed(schedule)
        finally:
            await lock.release()
        if result.status is not SourceStatus.ONLINE:
            return self._failed(schedule)
        schedule.failures = 0
        schedule.next_due = self.clock() + connector.POLL_INTERVAL.total_seconds()
        return Outcome.SYNCED

    async def _sync(self, connector: BaseConnector) -> SyncResult:
        await connector.connect()
        try:
            backfill = connector.context.sync_state.get("backfill") or {}
            if not backfill.get("done"):
                # Période stable d'un tour à l'autre : sinon le backfill repartirait du début.
                since = _parse(backfill.get("since")) or (
                    self.utcnow() - timedelta(days=connector.BACKFILL_DAYS)
                )
                return await connector.backfill(since)
            return await connector.poll()
        finally:
            await connector.disconnect()

    def _failed(self, schedule: _Schedule) -> Outcome:
        schedule.failures += 1
        step = min(
            self.settings.max_backoff_seconds,
            self.settings.base_backoff_seconds * 2.0 ** (schedule.failures - 1),
        )
        # Gigue « égale » : entre la moitié et la totalité du palier.
        schedule.next_due = self.clock() + step / 2 + self.jitter() * step / 2
        return Outcome.FAILED

    def _idle(self, schedule: _Schedule) -> Outcome:
        schedule.next_due = self.clock() + self.settings.idle_recheck_seconds
        return Outcome.NOT_POLLED


def _parse(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None

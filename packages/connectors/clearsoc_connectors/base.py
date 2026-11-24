"""Socle commun des connecteurs : un connecteur concret n'écrit que ce qui est propre à sa source.

Ce qu'un connecteur implémente (5 méthodes) :
- `connect()` / `disconnect()` : ouvrir et fermer son client (HTTP, boto3…) ;
- `validate_permissions()` : vérifier ce qui est vérifiable des droits de la credential
  (lecture seule, périmètre) ;
- `fetch_page(since=…, cursor=…, backfill=…)` : UNE page d'événements bruts et le curseur
  de la suivante (`None` = fin) ;
- `normalize(record)` : un événement brut → `OcsfEvent`.

Ce que la base fournit :
- `poll()` et `backfill(since)` : boucle de pages, curseur sauvegardé en base après chaque
  page (reprise après interruption), passage par `ingest()` pour chaque événement ;
- retry avec backoff exponentiel et gigue sur `TransientError` (en respectant `retry_after`) ;
- limite de débit côté client (`RATE_LIMIT`), appliquée à chaque appel ;
- statut de la source : `syncing` pendant le backfill, `online` après un succès, `error`
  avec un message actionnable sinon.

Garanties et limites
--------------------
- **Reprise** : le curseur est enregistré APRÈS l'ingestion de sa page. Une interruption au
  milieu d'une page la fait relire au redémarrage : livraison au moins une fois. Les doublons
  éventuels sont absorbés en aval par la déduplication (`dedupe_hash`, D-3).
- **Messages d'erreur** : seul `ConnectorError.user_message`, écrit par le connecteur, est
  montré à l'utilisateur et stocké dans `sources.error`. Le texte d'une exception
  inattendue n'est jamais stocké ni logué (il peut contenir une URL signée ou un jeton) :
  seulement son type.
- **Un événement invalide** (normalisation refusée) est écarté et compté, il ne bloque pas
  la synchronisation.
"""

import asyncio
import logging
import random
import time
from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any, ClassVar, TypeVar

import redis.asyncio as aioredis
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from clearsoc_db.models import Source
from clearsoc_db.tenancy import tenant_session
from clearsoc_shared.enums import IncidentOrigin, Service, SourceStatus
from clearsoc_shared.ocsf import OcsfEvent, OcsfValidationError

from .ingest import SourceRef, ingest

log = logging.getLogger("clearsoc.connectors")

T = TypeVar("T")

UNEXPECTED_ERROR_MESSAGE = (
    "La synchronisation s'est interrompue sur une erreur inattendue. Elle reprendra au"
    " prochain cycle, là où elle s'était arrêtée. Si l'erreur persiste, contactez le support."
)
# Au-delà, une demande d'attente (`Retry-After`) n'est plus attendue : on abandonne ce cycle.
MAX_RETRY_AFTER_SECONDS = 15 * 60


# --- Déclarations d'un connecteur --------------------------------------------


@dataclass(frozen=True)
class Permission:
    """Une permission demandée chez le client, et pourquoi (affichée par `GET /connectors`)."""

    name: str
    reason: str


class ConnectorMode(StrEnum):
    POLL = "poll"  # ClearSOC interroge l'API de la source
    PUSH = "push"  # la source envoie ses événements (webhook)


@dataclass(frozen=True)
class RateLimit:
    """Au plus `max_calls` appels par `per_seconds`, avec une rafale de `max_calls`."""

    max_calls: int
    per_seconds: float


@dataclass(frozen=True)
class RetryPolicy:
    max_attempts: int = 5
    base_delay: float = 1.0
    max_delay: float = 60.0


@dataclass(frozen=True)
class PermissionReport:
    """Résultat de `validate_permissions`. `message` est actionnable, sans secret."""

    ok: bool
    missing: tuple[str, ...] = ()
    excessive: tuple[str, ...] = ()
    message: str | None = None


@dataclass(frozen=True)
class RawRecord:
    """Un événement tel que renvoyé par la source, avant normalisation."""

    event_type: str
    payload: dict[str, Any]


@dataclass(frozen=True)
class Page:
    records: Sequence[RawRecord]
    next_cursor: str | None


@dataclass(frozen=True)
class SyncResult:
    status: SourceStatus
    ingested: int = 0
    rejected: int = 0
    pages: int = 0


# --- Erreurs -----------------------------------------------------------------


class ConnectorError(Exception):
    """Erreur prévue par le connecteur. `user_message` est montré tel quel : jamais de secret."""

    def __init__(self, user_message: str) -> None:
        super().__init__(user_message)
        self.user_message = user_message


class TransientError(ConnectorError):
    """Réessayable : timeout, 5xx, limite de débit de la source (`retry_after` en secondes)."""

    def __init__(self, user_message: str, *, retry_after: float | None = None) -> None:
        super().__init__(user_message)
        self.retry_after = retry_after


class PermanentError(ConnectorError):
    """Réessayer ne servira à rien sans action de l'utilisateur (credential révoquée…)."""


# --- Contexte d'exécution ----------------------------------------------------


def _utcnow() -> datetime:
    return datetime.now(UTC)


@dataclass
class ConnectorContext:
    """Tout ce dont un connecteur a besoin. L'horloge et l'attente sont injectables (tests)."""

    source: SourceRef
    sessions: async_sessionmaker[AsyncSession]
    redis: aioredis.Redis
    credentials: dict[str, Any] = field(default_factory=dict, repr=False)
    # Sel des empreintes de credentials de l'organisation (0007), lu par le rôle des agents :
    # le connecteur calcule l'empreinte d'une valeur complète avant de la masquer.
    entity_salt: str | None = field(default=None, repr=False)
    field_mapping: dict[str, Any] = field(default_factory=dict)
    sync_state: dict[str, Any] = field(default_factory=dict)
    clock: Callable[[], datetime] = _utcnow
    monotonic: Callable[[], float] = time.monotonic
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep
    jitter: Callable[[], float] = random.random


class _Throttle:
    """Seau à jetons : `max_calls` d'un coup, puis un appel tous les `per_seconds / max_calls`."""

    def __init__(self, rule: RateLimit, context: ConnectorContext) -> None:
        self._capacity = float(rule.max_calls)
        self._refill_per_second = rule.max_calls / rule.per_seconds
        self._tokens = self._capacity
        self._context = context
        self._last = context.monotonic()

    async def acquire(self) -> None:
        while True:
            now = self._context.monotonic()
            self._tokens = min(
                self._capacity, self._tokens + (now - self._last) * self._refill_per_second
            )
            self._last = now
            if self._tokens >= 1:
                self._tokens -= 1
                return
            await self._context.sleep((1 - self._tokens) / self._refill_per_second)


# --- Le socle ----------------------------------------------------------------


class BaseConnector(ABC):
    SERVICE: ClassVar[Service]
    DISPLAY_NAME: ClassVar[str]
    MODE: ClassVar[ConnectorMode] = ConnectorMode.POLL
    # False : visible dans le catalogue mais pas encore utilisable (GCP, D-13).
    AVAILABLE: ClassVar[bool] = True
    # Liste EXACTE de ce qui est demandé chez le client, chaque entrée avec sa raison.
    REQUIRED_PERMISSIONS: ClassVar[tuple[Permission, ...]]
    BACKFILL_DAYS: ClassVar[int] = 90
    POLL_INTERVAL: ClassVar[timedelta] = timedelta(minutes=5)
    RATE_LIMIT: ClassVar[RateLimit] = RateLimit(max_calls=60, per_seconds=60)
    RETRY: ClassVar[RetryPolicy] = RetryPolicy()

    def __init__(self, context: ConnectorContext) -> None:
        self.context = context
        self._throttle = _Throttle(self.RATE_LIMIT, context)

    # --- À implémenter par chaque connecteur ---

    @abstractmethod
    async def connect(self) -> None: ...

    @abstractmethod
    async def validate_permissions(self) -> PermissionReport: ...

    @abstractmethod
    async def fetch_page(self, *, since: datetime, cursor: str | None, backfill: bool) -> Page:
        """Une page d'événements postérieurs à `since`, à partir de `cursor` (None = début)."""

    @abstractmethod
    def normalize(self, record: RawRecord) -> OcsfEvent: ...

    @abstractmethod
    async def disconnect(self) -> None: ...

    # --- Fourni par la base ---

    async def call(self, operation: Callable[[], Awaitable[T]]) -> T:
        """Un appel à la source : limite de débit, puis retry avec backoff sur TransientError."""
        policy = self.RETRY
        for attempt in range(1, policy.max_attempts + 1):
            await self._throttle.acquire()
            try:
                return await operation()
            except TransientError as exc:
                if attempt == policy.max_attempts:
                    raise
                delay = self._backoff(attempt, exc.retry_after)
                if delay is None:
                    raise
                log.info(
                    "Appel à la source en échec temporaire, nouvel essai dans %.1f s (%d/%d)",
                    delay,
                    attempt,
                    policy.max_attempts,
                    extra={"source_id": str(self.context.source.source_id)},
                )
                await self.context.sleep(delay)
        raise AssertionError("unreachable")  # pragma: no cover

    def _backoff(self, attempt: int, retry_after: float | None) -> float | None:
        policy = self.RETRY
        exponential = min(policy.max_delay, policy.base_delay * 2.0 ** (attempt - 1))
        # Gigue « égale » : entre la moitié et la totalité du délai, pour désynchroniser les
        # connecteurs qui échouent en même temps.
        delay = exponential / 2 + self.context.jitter() * exponential / 2
        if retry_after is not None:
            if retry_after > MAX_RETRY_AFTER_SECONDS:
                return None
            delay = max(delay, retry_after)
        return delay

    async def poll(self) -> SyncResult:
        """Événements récents, depuis la fin du dernier poll réussi."""
        self._require_poll()
        state = dict(self.context.sync_state.get("poll") or {})
        started = self.context.clock()
        default_since = started - self.POLL_INTERVAL
        since = _parse_time(state.get("since")) or default_since
        result = await self._sync("poll", state, since, IncidentOrigin.LIVE)
        if result.status is SourceStatus.ONLINE:
            # Le prochain poll repart de l'heure de DÉBUT de celui-ci : rien ne se perd entre deux.
            await self._save_state("poll", {"since": started.isoformat(), "cursor": None})
        return result

    async def backfill(self, since: datetime) -> SyncResult:
        """Historique depuis `since` (borné à `BACKFILL_DAYS`). Reprend là où il s'était arrêté."""
        self._require_poll()
        floor = self.context.clock() - timedelta(days=self.BACKFILL_DAYS)
        since = max(since, floor)
        state = dict(self.context.sync_state.get("backfill") or {})
        if _parse_time(state.get("since")) != since:
            # Nouveau backfill (ou autre période) : on repart du début.
            state = {"since": since.isoformat(), "cursor": None, "done": False}
        elif state.get("done"):
            return SyncResult(status=SourceStatus.ONLINE)

        await self._set_status(SourceStatus.SYNCING)
        result = await self._sync("backfill", state, since, IncidentOrigin.BACKFILL)
        if result.status is SourceStatus.ONLINE:
            await self._save_state("backfill", {**state, "cursor": None, "done": True})
        return result

    async def _sync(
        self, key: str, state: dict[str, Any], since: datetime, origin: IncidentOrigin
    ) -> SyncResult:
        cursor: str | None = state.get("cursor")
        ingested = rejected = pages = 0
        try:
            while True:
                page = await self.call(self._page_fetcher(since, cursor, origin))
                for record in page.records:
                    if await self._ingest(record, origin):
                        ingested += 1
                    else:
                        rejected += 1
                pages += 1
                cursor = page.next_cursor
                if cursor is None:
                    break
                # Curseur enregistré APRÈS l'ingestion de la page : reprise au pire sur la page.
                state = {**state, "cursor": cursor}
                await self._save_state(key, state)
        except ConnectorError as exc:
            await self._set_status(SourceStatus.ERROR, exc.user_message)
            log.warning(
                "Synchronisation %s en erreur (%s)",
                key,
                type(exc).__name__,
                extra={"source_id": str(self.context.source.source_id)},
            )
            return SyncResult(SourceStatus.ERROR, ingested, rejected, pages)
        except Exception as exc:
            await self._set_status(SourceStatus.ERROR, UNEXPECTED_ERROR_MESSAGE)
            # Pas de traceback : le message de l'exception peut contenir un secret.
            log.error(
                "Synchronisation %s interrompue par %s",
                key,
                type(exc).__name__,
                extra={"source_id": str(self.context.source.source_id)},
            )
            raise
        await self._set_status(SourceStatus.ONLINE, synced=True)
        return SyncResult(SourceStatus.ONLINE, ingested, rejected, pages)

    def _page_fetcher(
        self, since: datetime, cursor: str | None, origin: IncidentOrigin
    ) -> Callable[[], Awaitable[Page]]:
        async def fetch() -> Page:
            return await self.fetch_page(
                since=since, cursor=cursor, backfill=origin is IncidentOrigin.BACKFILL
            )

        return fetch

    async def _ingest(self, record: RawRecord, origin: IncidentOrigin) -> bool:
        try:
            event = self.normalize(record)
        except (OcsfValidationError, ValueError) as exc:
            log.warning(
                "Événement écarté à la normalisation (%s, %s)",
                record.event_type,
                type(exc).__name__,
                extra={"source_id": str(self.context.source.source_id)},
            )
            return False
        await ingest(
            self.context.sessions,
            self.context.redis,
            self.context.source,
            payload=record.payload,
            event=event,
            event_type=record.event_type,
            origin=origin,
            received_at=self.context.clock(),
        )
        return True

    def _require_poll(self) -> None:
        if self.MODE is not ConnectorMode.POLL:
            raise NotImplementedError(
                f"{self.SERVICE} reçoit ses événements, il ne les interroge pas"
            )

    async def report_feature(
        self, name: str, *, available: bool, message: str | None = None
    ) -> None:
        """Une fonctionnalité de la source est-elle disponible ? (offre, permission absente…)

        Une fonctionnalité indisponible n'est pas une erreur de source : la source reste en
        ligne, et `message` (actionnable, sans secret) est publié par `feature_notice`.
        L'état n'est écrit que s'il change.
        """
        features = dict(self.context.sync_state.get(FEATURES_KEY) or {})
        entry = {"available": available, "message": None if available else message}
        if features.get(name) == entry:
            return
        features[name] = entry
        await self._save_state(FEATURES_KEY, features)

    async def _save_state(self, key: str, value: dict[str, Any]) -> None:
        # Un seul poller par source (verrou du runner, 2.6) : lecture-modification-écriture sûre.
        self.context.sync_state = {**self.context.sync_state, key: value}
        await self._update_source(sync_state=self.context.sync_state)

    async def _set_status(
        self, status: SourceStatus, error: str | None = None, *, synced: bool = False
    ) -> None:
        values: dict[str, Any] = {"status": status.value, "error": error}
        if synced:
            values["last_sync_at"] = self.context.clock()
        await self._update_source(**values)

    async def _update_source(self, **values: Any) -> None:
        source = self.context.source
        async with tenant_session(self.context.sessions, source.organization_id) as session:
            await session.execute(
                update(Source).where(Source.id == source.source_id).values(**values)
            )


def _parse_time(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


# Clé de `sync_state` : fonctionnalités d'une source et leur disponibilité (D-12).
FEATURES_KEY = "features"
_MAX_NOTICE_LENGTH = 1_000


def feature_notice(sync_state: Mapping[str, Any]) -> str | None:
    """Messages des fonctionnalités indisponibles d'une source en ligne (`ApiSource.notice`).

    L'état vient de la base : une forme inattendue ne donne aucun message, jamais une erreur.
    """
    features = sync_state.get(FEATURES_KEY)
    if not isinstance(features, Mapping):
        return None
    messages: list[str] = []
    for name in sorted(k for k in features if isinstance(k, str)):
        entry = features[name]
        if not isinstance(entry, Mapping) or entry.get("available") is not False:
            continue
        message = entry.get("message")
        if isinstance(message, str) and 0 < len(message) <= _MAX_NOTICE_LENGTH:
            messages.append(message)
    return " ".join(dict.fromkeys(messages)) or None

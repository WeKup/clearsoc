"""Agent Triage : `raw_events` → alerte classée → `alerts_classified`.

Pipeline, pour chaque événement :

1. **Lecture** de `raw_events.normalized` en base, sous la RLS de l'organisation du message.
   Rien d'autre n'est lu : ni le payload brut, ni le nom de la source.
2. **Signaux** comptés avant la dédup (D-3) : les échecs d'authentification d'une IP, sur une
   fenêtre glissante de 5 minutes, par organisation (`AuthFailureCounter`, Redis).
3. **Classification** (`rules.classify`, fonctions pures) : sévérité + règles déclenchées.
4. **Suppression** : une règle de faux positif peut marquer l'alerte (`alerts.suppressed_by`).
   Aucune règle en Phase 1 : l'étape existe pour que la phase 2 n'ait qu'à la remplir. Une
   alerte supprimée est conservée, mais pas publiée.
5. **Émission** : écriture de l'alerte, dédupliquée par `(organization_id, dedupe_hash)`,
   puis publication de son identifiant sur `alerts_classified`.

Un échec d'authentification isolé ne crée pas d'alerte : c'est un signal compté. Seul le
dépassement du seuil (R-BRUTEFORCE) en crée une, agrégée : une par IP et par tranche de
5 minutes, avec le compte exact.

Idempotence : un message peut être traité deux fois (crash entre la fin du traitement et le
marqueur « traité », 2.4). La clé d'unicité `(organization_id, dedupe_hash)` garantit une
seule alerte ; le compteur de brute force est un ensemble (le même événement compté deux fois
ne compte qu'une fois) ; et l'alerte n'est republiée que si c'est CET événement qui l'a créée.
"""

import hashlib
import json
import logging
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import redis.asyncio as aioredis
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from clearsoc_agents.base import BaseAgent, RetryPolicy
from clearsoc_agents.rules import (
    BRUTEFORCE_WINDOW_SECONDS,
    R_BRUTEFORCE,
    Classification,
    Signals,
    classify,
    is_auth_failure,
    is_auth_success,
    source_ip,
)
from clearsoc_agents.text import bounded
from clearsoc_db.models import Alert, RawEvent
from clearsoc_db.tenancy import tenant_session
from clearsoc_queue.streams import (
    GROUP_TRIAGE,
    STREAM_ALERTS_CLASSIFIED,
    STREAM_RAW_EVENTS,
    Delivery,
    PermanentFailure,
    StreamMessage,
    publish,
)
from clearsoc_shared.ocsf import OcsfEvent, parse_ocsf

log = logging.getLogger("clearsoc.agents.triage")

DEDUPE_BUCKET_SECONDS = 5 * 60
TITLE_MAX = 200
DESCRIPTION_MAX = 2_000
_HASH_VERSION = 1

BRUTEFORCE_TITLE = "Échecs d'authentification répétés depuis la même adresse IP"


# --- Déduplication (D-3) ------------------------------------------------------


_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def _epoch_ms(at: datetime) -> int:
    # Arithmétique entière : `timestamp() * 1000` peut perdre une milliseconde (flottants).
    return (at - _EPOCH) // timedelta(milliseconds=1)


def _bucket(at: datetime) -> int:
    return (at - _EPOCH) // timedelta(seconds=DEDUPE_BUCKET_SECONDS)


def _digest(parts: list[object]) -> str:
    # Tableau JSON : sérialisation sans ambiguïté (« a|b » + « c » ≠ « a » + « b|c »).
    raw = json.dumps(parts, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(raw.encode()).hexdigest()


def dedupe_hash(organization_id: uuid.UUID, source_id: uuid.UUID, event: OcsfEvent) -> str:
    """D-3 : H(organisation, source, classe, activité, IP ou « - », ressource ou id d'origine,
    tranche de 5 minutes).

    L'organisation et la source y figurent : deux clients ne partagent jamais une alerte, et
    deux sources d'un même client non plus (la corrélation, elle, les réunit en incident).
    Sans IP ni ressource, l'id d'origine distingue deux findings du même type.
    """
    resource = event.resource.uid if event.resource is not None else None
    return _digest(
        [
            _HASH_VERSION,
            str(organization_id),
            str(source_id),
            event.class_uid,
            event.activity_id,
            source_ip(event) or "-",
            resource or event.metadata.original_event_id or "-",
            _bucket(event.time),
        ]
    )


def bruteforce_dedupe_hash(organization_id: uuid.UUID, ip: str, at: datetime) -> str:
    """Une alerte de brute force par organisation, IP et tranche de 5 minutes. Pas de source :
    le compteur porte sur l'IP, toutes sources de l'organisation confondues (D-3)."""
    return _digest([_HASH_VERSION, str(organization_id), R_BRUTEFORCE, ip, _bucket(at)])


# --- Compteur d'échecs d'authentification -------------------------------------

# KEYS[1] : ensemble trié de l'IP. ARGV : heure de l'événement (ms), identifiant de
# l'événement, fenêtre (ms), durée de vie de la clé (ms), nombre maximal d'entrées.
# Renvoie le nombre d'échecs dans [heure - fenêtre, heure].
_COUNT_SCRIPT = """
local at = tonumber(ARGV[1])
redis.call('ZADD', KEYS[1], at, ARGV[2])
local size = redis.call('ZCARD', KEYS[1])
local cap = tonumber(ARGV[5])
if size > cap then redis.call('ZREMRANGEBYRANK', KEYS[1], 0, size - cap - 1) end
redis.call('PEXPIRE', KEYS[1], tonumber(ARGV[4]))
return redis.call('ZCOUNT', KEYS[1], at - tonumber(ARGV[3]), at)
"""


class AuthFailureCounter:
    """Échecs d'authentification par IP sur une fenêtre glissante, dans Redis."""

    def __init__(
        self,
        redis: aioredis.Redis,
        *,
        window_seconds: int = BRUTEFORCE_WINDOW_SECONDS,
        max_entries: int = 10_000,
    ) -> None:
        self._redis = redis
        self._script = redis.register_script(_COUNT_SCRIPT)
        self.window_seconds = window_seconds
        self.max_entries = max_entries

    @staticmethod
    def key(organization_id: uuid.UUID, ip: str) -> str:
        # Construite depuis un UUID et une IP canonique (validée par l'OCSF) : rien d'autre.
        return f"triage:authfail:{organization_id}:{ip}"

    async def record(
        self, organization_id: uuid.UUID, ip: str, event_key: str, at: datetime
    ) -> int:
        window_ms = self.window_seconds * 1000
        count = await self._script(
            keys=[self.key(organization_id, ip)],
            args=[_epoch_ms(at), event_key, window_ms, 2 * window_ms, self.max_entries],
        )
        return int(count)

    async def count(self, organization_id: uuid.UUID, ip: str, at: datetime) -> int:
        """Échecs de l'IP dans `[at - fenêtre, at]`, sans rien enregistrer (lecture seule)."""
        at_ms = _epoch_ms(at)
        window_ms = self.window_seconds * 1000
        return int(
            await self._redis.zcount(self.key(organization_id, ip), at_ms - window_ms, at_ms)
        )


# --- Suppression --------------------------------------------------------------

# (organisation, événement, classification) → identifiant de la règle qui supprime, ou None.
Suppressor = Callable[[uuid.UUID, OcsfEvent, Classification], Awaitable[uuid.UUID | None]]


async def no_suppression(
    organization_id: uuid.UUID, event: OcsfEvent, classification: Classification
) -> uuid.UUID | None:
    """Phase 1 : aucune règle de suppression."""
    return None


# --- Agent --------------------------------------------------------------------


@dataclass(frozen=True)
class _Stored:
    source_id: uuid.UUID
    event_type: str
    event: OcsfEvent


class TriageAgent(BaseAgent):
    name = "triage"
    stream = STREAM_RAW_EVENTS
    group = GROUP_TRIAGE

    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        redis: aioredis.Redis,
        *,
        counter: AuthFailureCounter | None = None,
        suppressor: Suppressor = no_suppression,
        retry: RetryPolicy | None = None,
    ) -> None:
        super().__init__(retry=retry)
        self.sessions = sessions
        self.redis = redis
        self.counter = counter or AuthFailureCounter(redis)
        self.suppressor = suppressor

    async def process(self, delivery: Delivery) -> None:
        message = delivery.message
        if message.alert_id is not None:
            raise PermanentFailure("message d'alerte reçu sur le flux raw_events")
        org = message.organization_id
        stored = await self._load(org, message.raw_event_id)
        event = stored.event

        # 2. Signaux, comptés avant la dédup.
        signals = Signals()
        ip = source_ip(event)
        if is_auth_failure(event) and ip is not None:
            signals = Signals(
                auth_failures_in_window=await self.counter.record(
                    org, ip, _event_key(stored, message.raw_event_id), event.time
                )
            )
        elif is_auth_success(event) and ip is not None:
            # Connexion réussie : les échecs de la même IP qui la précèdent (R-BRUTEFORCE-SUCCESS).
            signals = Signals(auth_failures_in_window=await self.counter.count(org, ip, event.time))

        # 3. Classification.
        classification = classify(event, signals)
        if is_auth_failure(event) and not classification.rule_ids:
            return  # échec isolé : compté, pas d'alerte

        # 4. Suppression.
        suppressed_by = await self.suppressor(org, event, classification)

        # 5. Émission.
        alert_id, ours = await self._emit(message, stored, classification, signals, suppressed_by)
        if ours and suppressed_by is None:
            await publish(
                self.redis,
                STREAM_ALERTS_CLASSIFIED,
                StreamMessage(
                    organization_id=org, raw_event_id=message.raw_event_id, alert_id=alert_id
                ),
            )

    async def _load(self, org: uuid.UUID, raw_event_id: uuid.UUID) -> _Stored:
        async with tenant_session(self.sessions, org) as session:
            row = (
                await session.execute(
                    select(RawEvent.source_id, RawEvent.event_type, RawEvent.normalized).where(
                        RawEvent.id == raw_event_id
                    )
                )
            ).one_or_none()
        if row is None:
            # Purgé, ou d'une autre organisation que celle du message (la RLS le cache).
            raise PermanentFailure("événement introuvable dans l'organisation du message")
        return _Stored(row.source_id, row.event_type, parse_ocsf(row.normalized))

    async def _emit(
        self,
        message: StreamMessage,
        stored: _Stored,
        classification: Classification,
        signals: Signals,
        suppressed_by: uuid.UUID | None,
    ) -> tuple[uuid.UUID, bool]:
        """Écrit l'alerte. Renvoie son id, et si elle appartient à cet événement (à publier)."""
        org = message.organization_id
        event = stored.event
        ip = source_ip(event)
        aggregated = R_BRUTEFORCE in classification.rule_ids and ip is not None
        values = {
            "organization_id": org,
            "source_id": stored.source_id,
            "raw_event_id": message.raw_event_id,
            "event_type": stored.event_type,
            "severity": classification.severity.value,
            "source_ip": ip,
            "title": alert_title(event, aggregated),
            "description": bounded(event.message, DESCRIPTION_MAX, multiline=True),
            "rule_ids": list(classification.rule_ids),
            "occurred_at": event.time,
            "last_occurred_at": event.time,
            "event_count": signals.auth_failures_in_window if aggregated else 1,
            "suppressed_by": suppressed_by,
        }
        if aggregated and ip is not None:
            values["dedupe_hash"] = bruteforce_dedupe_hash(org, ip, event.time)
            statement = (
                insert(Alert)
                .values(**values)
                .on_conflict_do_update(
                    index_elements=[Alert.organization_id, Alert.dedupe_hash],
                    # Le compte de la fenêtre glissante, jamais une addition : rejouer un
                    # événement redonne le même compte, l'alerte ne bouge pas.
                    set_={
                        "event_count": func.greatest(
                            Alert.event_count, insert(Alert).excluded.event_count
                        ),
                        "last_occurred_at": func.greatest(
                            Alert.last_occurred_at, insert(Alert).excluded.last_occurred_at
                        ),
                    },
                )
                .returning(Alert.id, Alert.raw_event_id)
            )
        else:
            values["dedupe_hash"] = dedupe_hash(org, stored.source_id, event)
            statement = (
                insert(Alert)
                .values(**values)
                .on_conflict_do_nothing(index_elements=[Alert.organization_id, Alert.dedupe_hash])
                .returning(Alert.id, Alert.raw_event_id)
            )
        async with tenant_session(self.sessions, org) as session:
            row = (await session.execute(statement)).one_or_none()
            if row is None:  # doublon : l'alerte existe déjà
                row = (
                    await session.execute(
                        select(Alert.id, Alert.raw_event_id).where(
                            Alert.dedupe_hash == values["dedupe_hash"]
                        )
                    )
                ).one()
        return row.id, row.raw_event_id == message.raw_event_id


def _event_key(stored: _Stored, raw_event_id: uuid.UUID) -> str:
    """Identité d'un événement pour le compteur : l'id d'origine s'il existe (un backfill qui
    relit une page ne compte pas deux fois le même échec), sinon l'id du raw_event."""
    original = stored.event.metadata.original_event_id
    if original is not None:
        return f"{stored.source_id}:{original}"
    return f"raw:{raw_event_id}"


def alert_title(event: OcsfEvent, aggregated: bool) -> str:
    """Titre de l'alerte : celui du finding, sinon le message, sinon un titre fixe."""
    if aggregated:
        return BRUTEFORCE_TITLE
    finding_title = event.finding.title if event.finding is not None else None
    for candidate in (finding_title, event.message):
        if candidate and candidate.strip():
            text = bounded(candidate, TITLE_MAX)
            if text:
                return text
    return "Événement de sécurité"

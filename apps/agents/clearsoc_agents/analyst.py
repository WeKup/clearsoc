"""Agent Analyst : `alerts_classified` → incident (création ou rattachement), attaque, notification.

Pour chaque alerte, UNE transaction de l'organisation (`tenant_session`) :

1. **Verrou de l'organisation** (`pg_advisory_xact_lock`) : les analyses d'une même
   organisation sont sérialisées. Sans lui, deux alertes de la même IP traitées en même temps
   ne se verraient pas et ouvriraient deux incidents. Les autres organisations ne sont pas
   ralenties.
2. **Idempotence** : une alerte déjà reliée à un incident ne fait plus rien. En base, une
   alerte n'appartient qu'à un incident (`incident_alerts` unique par alerte) et l'incident
   ouvert par une alerte porte `idempotency_key = alert:<id>` : un double traitement
   (crash avant le marqueur « traité », 2.4) ne peut pas créer un second incident.
3. **Corrélation** (`correlation.py`) : même organisation, même chaîne (réelle ou démo),
   même IP ou même ressource, 15 minutes, jamais un incident résolu (D-28).
4. **Rattachement** à l'incident trouvé : compte, première et dernière vue, sévérité la plus
   haute, raisons, chronologie, entités. Ou **création** : numéro par organisation sans
   course (D-5), incident, lien, chronologie (déclencheur), entités et entrée `created` du
   journal. Une alerte `info` n'ouvre jamais d'incident : elle ne fait que rejoindre un
   incident corrélé (décision du 2026-11-07).
5. **Attaque** sur la carte si l'alerte s'y prête (`attacks.py`, D-16).

Tout est écrit dans cette transaction, ou rien. La notification temps réel part après la
validation : une notification perdue ne fait rien perdre (le front relit l'API).

L'Analyst ne lit que l'alerte, l'OCSF de son événement et l'identité affichable de la source
(nom, service, région) : le service est recopié dans la chronologie pour l'affichage, il ne
décide jamais de rien.
"""

import logging
import uuid
from dataclasses import dataclass
from typing import Any

import redis.asyncio as aioredis
from redis.exceptions import RedisError
from sqlalchemy import func, literal, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from clearsoc_agents.attacks import (
    Geolocator,
    attack_type,
    is_mappable_ip,
    is_mappable_severity,
    label_for,
    no_geolocation,
    origin_from_event,
)
from clearsoc_agents.base import BaseAgent, RetryPolicy
from clearsoc_agents.correlation import Entity, entities_of, find_correlated_incident
from clearsoc_agents.incident_text import reasoning_for, summary_for
from clearsoc_db.models import (
    Alert,
    Attack,
    Incident,
    IncidentActivity,
    IncidentAlert,
    IncidentEntity,
    IncidentTimelineEvent,
    RawEvent,
    Source,
)
from clearsoc_db.repositories.incidents import allocate_incident_number
from clearsoc_db.tenancy import tenant_session
from clearsoc_queue.pubsub import Notification, NotificationType, notify
from clearsoc_queue.streams import (
    GROUP_ANALYST,
    STREAM_ALERTS_CLASSIFIED,
    Delivery,
    PermanentFailure,
)
from clearsoc_shared.enums import ActivityAction, ActorType, IncidentOrigin, Severity
from clearsoc_shared.ocsf import OcsfEvent, parse_ocsf
from clearsoc_shared.regions import region_location

log = logging.getLogger("clearsoc.agents.analyst")
ACTOR_ID = "analyst"
_RANK = {
    Severity.INFO.value: 0,
    Severity.SAFE.value: 1,
    Severity.WARNING.value: 2,
    Severity.CRITICAL.value: 3,
}


@dataclass(frozen=True)
class Analysis:
    incident_id: uuid.UUID | None
    created: bool = False
    attached: bool = False


@dataclass(frozen=True)
class _SourceView:
    name: str
    service: str
    region: str | None
    is_demo: bool


class AnalystAgent(BaseAgent):
    name = "analyst"
    stream = STREAM_ALERTS_CLASSIFIED
    group = GROUP_ANALYST

    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        redis: aioredis.Redis,
        *,
        geolocate: Geolocator = no_geolocation,
        retry: RetryPolicy | None = None,
    ) -> None:
        super().__init__(retry=retry)
        self.sessions = sessions
        self.redis = redis
        self.geolocate = geolocate

    async def process(self, delivery: Delivery) -> None:
        message = delivery.message
        if message.alert_id is None:
            raise PermanentFailure("message sans alerte sur alerts_classified")
        result = await self.analyze(message.organization_id, message.alert_id)
        await self._notify(message.organization_id, result)

    async def analyze(self, org: uuid.UUID, alert_id: uuid.UUID) -> Analysis:
        async with tenant_session(self.sessions, org) as session:
            await _lock_organization(session, org)
            alert = (
                await session.execute(
                    select(Alert).where(Alert.organization_id == org, Alert.id == alert_id)
                )
            ).scalar_one_or_none()
            if alert is None:
                raise PermanentFailure("alerte introuvable dans l'organisation du message")
            if alert.suppressed_by is not None:
                return Analysis(None)
            linked = (
                await session.execute(
                    select(IncidentAlert.incident_id).where(
                        IncidentAlert.organization_id == org, IncidentAlert.alert_id == alert_id
                    )
                )
            ).scalar_one_or_none()
            if linked is not None:
                return Analysis(linked)  # déjà traitée : rien à refaire, rien à notifier
            event, origin = await _load_event(session, org, alert.raw_event_id)
            source = await _load_source(session, org, alert.source_id)
            entities = entities_of(event, _ip(alert))
            incident_id = await find_correlated_incident(
                session, org, entities, alert.occurred_at, is_demo=source.is_demo
            )
            if incident_id is not None:
                await _attach(session, org, incident_id, alert, source, entities)
                created = False
            elif alert.severity == Severity.INFO.value:
                return Analysis(None)  # une info n'ouvre pas d'incident
            else:
                incident_id = await _create(session, org, alert, source, entities, origin)
                created = True
            if event is not None:
                await self._record_attack(session, org, incident_id, alert, source, event)
        return Analysis(incident_id, created=created, attached=not created)

    async def _record_attack(
        self,
        session: AsyncSession,
        org: uuid.UUID,
        incident_id: uuid.UUID,
        alert: Alert,
        source: _SourceView,
        event: OcsfEvent,
    ) -> None:
        ip = _ip(alert)
        kind = attack_type(event, alert.rule_ids)
        if kind is None or ip is None or not is_mappable_severity(alert.severity):
            return
        if not is_mappable_ip(ip, demo=source.is_demo):
            return
        target = region_location(source.region)
        origin = origin_from_event(event) or await self.geolocate(ip)
        if origin is None or target is None:
            return
        await _insert_attack(
            session,
            {
                "organization_id": org,
                "source_id": alert.source_id,
                "incident_id": incident_id,
                "alert_id": alert.id,
                "ip": ip,
                "country_name": origin.country_name,
                "country_code": origin.country_code,
                "origin_lon": origin.lon,
                "origin_lat": origin.lat,
                "target_name": source.name,
                "target_lon": target.lon,
                "target_lat": target.lat,
                "attack_type": kind.value,
                "label": label_for(event, kind),
                "severity": alert.severity,
                "at": alert.occurred_at,
            },
        )

    async def _notify(self, org: uuid.UUID, result: Analysis) -> None:
        if result.incident_id is None or not (result.created or result.attached):
            return
        kind: NotificationType = "incident.created" if result.created else "incident.updated"
        try:
            await notify(self.redis, org, Notification(type=kind, entity_id=result.incident_id))
        except RedisError as exc:
            log.warning("Notification temps réel non envoyée (%s)", type(exc).__name__)


def _ip(alert: Alert) -> str | None:
    return str(alert.source_ip) if alert.source_ip is not None else None


async def _lock_organization(session: AsyncSession, org: uuid.UUID) -> None:
    """Sérialise les analyses de l'organisation jusqu'à la fin de la transaction.

    Clé distincte de celle du journal (`incident_activity:<org>`, 0002) : l'Analyst prend
    toujours la sienne AVANT d'écrire dans le journal, jamais l'inverse.
    """
    key = literal(f"analyst:{org}")
    await session.execute(select(func.pg_advisory_xact_lock(func.hashtextextended(key, 0))))


async def _load_event(
    session: AsyncSession, org: uuid.UUID, raw_event_id: uuid.UUID | None
) -> tuple[OcsfEvent | None, str]:
    """L'OCSF de l'événement et son origine. Purgé (7 jours) : None, l'alerte suffit."""
    if raw_event_id is None:
        return None, IncidentOrigin.LIVE.value
    row = (
        await session.execute(
            select(RawEvent.normalized, RawEvent.origin).where(
                RawEvent.organization_id == org, RawEvent.id == raw_event_id
            )
        )
    ).one_or_none()
    if row is None:
        return None, IncidentOrigin.LIVE.value
    return parse_ocsf(row.normalized), row.origin


async def _load_source(session: AsyncSession, org: uuid.UUID, source_id: uuid.UUID) -> _SourceView:
    row = (
        await session.execute(
            select(Source.name, Source.service, Source.region, Source.is_demo).where(
                Source.organization_id == org, Source.id == source_id
            )
        )
    ).one()
    return _SourceView(row.name, row.service, row.region, row.is_demo)


async def _create(
    session: AsyncSession,
    org: uuid.UUID,
    alert: Alert,
    source: _SourceView,
    entities: list[Entity],
    origin: str,
) -> uuid.UUID:
    number = await allocate_incident_number(session)  # verrou de ligne, jamais max() + 1
    incident = Incident(
        id=uuid.uuid4(),
        organization_id=org,
        number=number,
        title=alert.title,
        severity=alert.severity,
        summary_json=summary_for(alert.title, alert.severity, entities),
        reasoning=reasoning_for(alert.rule_ids),
        playbook_json=[],
        origin=origin,
        is_demo=source.is_demo,
        alert_count=1,
        first_seen=alert.occurred_at,
        last_seen=alert.last_occurred_at,
        trigger_source_id=alert.source_id,
        idempotency_key=f"alert:{alert.id}",
    )
    session.add(incident)
    await session.flush()
    await _link(session, org, incident.id, alert.id)
    await _insert_timeline(session, org, incident.id, alert, source, is_trigger=True)
    await _insert_entities(session, org, incident.id, entities)
    await _insert_activity(session, org, incident.id, alert, origin)
    return incident.id


async def _attach(
    session: AsyncSession,
    org: uuid.UUID,
    incident_id: uuid.UUID,
    alert: Alert,
    source: _SourceView,
    entities: list[Entity],
) -> None:
    incident = (
        await session.execute(
            select(Incident).where(Incident.organization_id == org, Incident.id == incident_id)
        )
    ).scalar_one()
    known_rules = (
        await session.execute(
            select(func.unnest(Alert.rule_ids))
            .join(
                IncidentAlert,
                (IncidentAlert.alert_id == Alert.id)
                & (IncidentAlert.organization_id == Alert.organization_id),
            )
            .where(IncidentAlert.organization_id == org, IncidentAlert.incident_id == incident_id)
        )
    ).scalars()
    incident.alert_count += 1
    incident.first_seen = min(incident.first_seen, alert.occurred_at)
    incident.last_seen = max(incident.last_seen, alert.last_occurred_at)
    if _RANK[alert.severity] > _RANK[incident.severity]:
        incident.severity = alert.severity
    # Raisons : celles des règles qui ont déclenché sur les alertes de l'incident, rien d'autre.
    incident.reasoning = reasoning_for([*known_rules, *alert.rule_ids])
    await _link(session, org, incident_id, alert.id)
    await _insert_timeline(session, org, incident_id, alert, source, is_trigger=False)
    await _insert_entities(session, org, incident_id, entities)


async def _link(
    session: AsyncSession, org: uuid.UUID, incident_id: uuid.UUID, alert_id: uuid.UUID
) -> None:
    session.add(IncidentAlert(organization_id=org, incident_id=incident_id, alert_id=alert_id))
    await session.flush()


async def _insert_timeline(
    session: AsyncSession,
    org: uuid.UUID,
    incident_id: uuid.UUID,
    alert: Alert,
    source: _SourceView,
    *,
    is_trigger: bool,
) -> None:
    session.add(
        IncidentTimelineEvent(
            organization_id=org,
            incident_id=incident_id,
            at=alert.occurred_at,
            title=alert.title,
            source_service=source.service,
            source_name=source.name,
            is_trigger=is_trigger,
        )
    )
    await session.flush()


async def _insert_entities(
    session: AsyncSession, org: uuid.UUID, incident_id: uuid.UUID, entities: list[Entity]
) -> None:
    if not entities:
        return
    await session.execute(
        insert(IncidentEntity)
        .values(
            [
                {
                    "organization_id": org,
                    "incident_id": incident_id,
                    "kind": e.kind.value,
                    "value": e.value,
                    "role": e.role,
                }
                for e in entities
            ]
        )
        .on_conflict_do_nothing(index_elements=["incident_id", "kind", "value"])
    )


async def _insert_activity(
    session: AsyncSession, org: uuid.UUID, incident_id: uuid.UUID, alert: Alert, origin: str
) -> None:
    session.add(
        IncidentActivity(
            organization_id=org,
            incident_id=incident_id,
            actor_type=ActorType.AGENT.value,
            actor_id=ACTOR_ID,
            action=ActivityAction.CREATED.value,
            metadata_={
                "alert_id": str(alert.id),
                "rule_ids": list(alert.rule_ids),
                "origin": origin,
            },
        )
    )
    await session.flush()


async def _insert_attack(session: AsyncSession, values: dict[str, Any]) -> None:
    await session.execute(
        insert(Attack)
        .values(**values)
        .on_conflict_do_nothing(index_elements=[Attack.organization_id, Attack.alert_id])
    )

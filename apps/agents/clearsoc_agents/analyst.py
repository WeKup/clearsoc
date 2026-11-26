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
   haute, chronologie, entités. Ou **création** : numéro par organisation sans course (D-5),
   incident, lien, chronologie (déclencheur), entités et entrée `created` du journal. Une
   alerte `info` n'ouvre jamais d'incident : elle ne fait que rejoindre un incident corrélé
   (décision du 2026-11-07).
   Dans les deux cas, le **texte** (résumé, raisons, playbook) est produit par le provider
   `template` à partir de toutes les alertes de l'incident (2.7) : l'incident est complet dès
   sa création, et son texte suit chaque nouvelle alerte.
5. **Attaque** sur la carte si l'alerte s'y prête (`attacks.py`, D-16).

Tout est écrit dans cette transaction, ou rien. La notification temps réel part après la
validation : une notification perdue ne fait rien perdre (le front relit l'API).

L'Analyst ne lit que l'alerte, l'OCSF de son événement et l'identité affichable de la source
(nom, service, région) : le service est recopié dans la chronologie pour l'affichage, il ne
décide jamais de rien.
"""

import logging
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from functools import partial
from typing import Any

import redis.asyncio as aioredis
from redis.exceptions import RedisError
from sqlalchemy import func, literal, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from clearsoc_agents.attacks import (
    NO_ORIGIN_POSITION,
    Geolocator,
    attack_type,
    is_mappable_ip,
    is_mappable_severity,
    label_for,
    localize_event,
    no_geolocation,
    note_unplaced,
    origin_from_event,
)
from clearsoc_agents.base import BaseAgent, RetryPolicy
from clearsoc_agents.correlation import (
    ROLE_FINDING,
    Entity,
    entities_of,
    find_correlated_incident,
)
from clearsoc_agents.llm.context import MAX_CONTEXT_ALERTS, AlertFacts, build_context
from clearsoc_agents.llm.template import TemplateProvider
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
from clearsoc_queue.notifications import Notification, NotificationType, notify
from clearsoc_queue.streams import (
    GROUP_ANALYST,
    STREAM_ALERTS_CLASSIFIED,
    Delivery,
    PermanentFailure,
)
from clearsoc_shared.enums import (
    ActivityAction,
    ActorType,
    EntityKind,
    IncidentOrigin,
    Severity,
    TextSource,
)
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
    # Faux pour la réémission d'un finding déjà rattaché, sans hausse de sévérité : l'incident
    # en garde la trace, mais personne n'est prévenu une nouvelle fois.
    notify: bool = True


# Position d'origine d'un événement pour l'affichage (voir `AnalystAgent._localize`).
Localizer = Callable[[OcsfEvent | None], Awaitable[OcsfEvent | None]]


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
        text: TemplateProvider | None = None,
        retry: RetryPolicy | None = None,
    ) -> None:
        super().__init__(retry=retry)
        self.sessions = sessions
        self.redis = redis
        self.geolocate = geolocate
        self.text = text or TemplateProvider()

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
            event = await self._localize(event, demo=source.is_demo)
            entities = entities_of(event, _ip(alert))
            finding = _finding_key(alert, event)
            if finding is not None:
                entities.append(Entity(EntityKind.FINDING, finding, ROLE_FINDING))
            incident_id = await find_correlated_incident(
                session, org, entities, alert.occurred_at, is_demo=source.is_demo
            )
            notify = True
            if incident_id is not None:
                reemitted = finding is not None and await _has_finding(
                    session, org, incident_id, finding
                )
                raised = await _attach(
                    session,
                    org,
                    incident_id,
                    alert,
                    event,
                    source,
                    entities,
                    self.text,
                    partial(self._localize, demo=source.is_demo),
                )
                notify = raised or not reemitted
                created = False
            elif alert.severity == Severity.INFO.value:
                return Analysis(None)  # une info n'ouvre pas d'incident
            else:
                incident_id = await _create(
                    session, org, alert, event, source, entities, origin, self.text
                )
                created = True
            if event is not None:
                await self._record_attack(session, org, incident_id, alert, source, event)
        return Analysis(incident_id, created=created, attached=not created, notify=notify)

    async def _localize(self, event: OcsfEvent | None, *, demo: bool) -> OcsfEvent | None:
        """Position d'origine de l'événement pour l'affichage : scénario (démo) ou base locale."""
        return await localize_event(event, demo=demo, geolocate=self.geolocate)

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
        # Sans région (beaucoup de sources n'en ont pas) : pas de position de cible, l'attaque est
        # tout de même enregistrée (point sans ligne). La cible n'est jamais une condition.
        target = region_location(source.region)
        # `event` est déjà localisé (`_localize`) : position du scénario pour la démo, de la base
        # locale pour une source réelle. Sans endpoint pour porter la position (adresse de
        # l'acteur seulement), une source réelle est interrogée ici ; jamais l'événement.
        origin = origin_from_event(event)
        endpoint = event.src_endpoint
        if origin is None and not source.is_demo and (endpoint is None or endpoint.ip != ip):
            origin = await self.geolocate(ip)
        if origin is None:
            note_unplaced(
                NO_ORIGIN_POSITION, kind=kind, severity=alert.severity, service=source.service
            )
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
                "target_lon": target.lon if target else None,
                "target_lat": target.lat if target else None,
                "attack_type": kind.value,
                "label": label_for(event, kind),
                "severity": alert.severity,
                "at": alert.occurred_at,
            },
        )

    async def _notify(self, org: uuid.UUID, result: Analysis) -> None:
        if result.incident_id is None or not (result.created or result.attached):
            return
        if not result.notify:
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


def _finding_key(alert: Alert, event: OcsfEvent | None) -> str | None:
    """Identité du finding chez sa source (`finding.uid`), propre à la source de l'alerte."""
    if event is None or event.finding is None or not event.finding.uid:
        return None
    return f"{alert.source_id}:{event.finding.uid}"


async def _has_finding(
    session: AsyncSession, org: uuid.UUID, incident_id: uuid.UUID, finding: str
) -> bool:
    """Le même finding est-il déjà rattaché à cet incident (réémission par la source) ?"""
    found = await session.execute(
        select(IncidentEntity.value).where(
            IncidentEntity.organization_id == org,
            IncidentEntity.incident_id == incident_id,
            IncidentEntity.kind == EntityKind.FINDING.value,
            IncidentEntity.value == finding,
        )
    )
    return found.first() is not None


def event_cve(event: OcsfEvent | None) -> str | None:
    """La CVE de l'événement, dans ses champs structurés (`vulnerabilities[].cve.uid`, sinon
    `finding.cve_uids`), jamais dans un titre. Recopiée sur l'incident (0011), lue par le feed."""
    if event is None:
        return None
    if event.vulnerabilities:
        return event.vulnerabilities[0].cve.uid
    if event.finding is not None and event.finding.cve_uids:
        return event.finding.cve_uids[0]
    return None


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


def _alert_facts(alert: Alert, event: OcsfEvent | None, source_name: str) -> AlertFacts:
    return AlertFacts(
        title=alert.title,
        severity=Severity(alert.severity),
        rule_ids=tuple(alert.rule_ids),
        occurred_at=alert.occurred_at,
        last_occurred_at=alert.last_occurred_at,
        event_count=alert.event_count,
        source_ip=_ip(alert),
        source_name=source_name,
        event=event,
    )


def _apply_text(incident: Incident, rendered_text: Any) -> None:
    # Titre rédigé par le template ; le titre brut de la source reste dans l'alerte et dans la
    # chronologie (`incident_timeline.title`).
    incident.title = rendered_text.title
    incident.summary_json = rendered_text.summary_json()
    incident.reasoning = list(rendered_text.reasoning)
    incident.playbook_json = rendered_text.playbook_json()
    incident.text_source = TextSource.TEMPLATE.value


async def _create(
    session: AsyncSession,
    org: uuid.UUID,
    alert: Alert,
    event: OcsfEvent | None,
    source: _SourceView,
    entities: list[Entity],
    origin: str,
    text: TemplateProvider,
) -> uuid.UUID:
    number = await allocate_incident_number(session)  # verrou de ligne, jamais max() + 1
    context = build_context(
        f"inc-{number}",
        [_alert_facts(alert, event, source.name)],
        origin=IncidentOrigin(origin),
        is_demo=source.is_demo,
    )
    rendered = text.render(context).text
    incident = Incident(
        id=uuid.uuid4(),
        organization_id=org,
        number=number,
        title=rendered.title,
        severity=alert.severity,
        summary_json=rendered.summary_json(),
        reasoning=list(rendered.reasoning),
        playbook_json=rendered.playbook_json(),
        text_source=TextSource.TEMPLATE.value,
        origin=origin,
        is_demo=source.is_demo,
        alert_count=1,
        first_seen=alert.occurred_at,
        last_seen=alert.last_occurred_at,
        trigger_source_id=alert.source_id,
        idempotency_key=f"alert:{alert.id}",
        cve=event_cve(event),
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
    event: OcsfEvent | None,
    source: _SourceView,
    entities: list[Entity],
    text: TemplateProvider,
    localize: Localizer,
) -> bool:
    """Rattache l'alerte. Renvoie vrai si la sévérité de l'incident a monté."""
    incident = (
        await session.execute(
            select(Incident).where(Incident.organization_id == org, Incident.id == incident_id)
        )
    ).scalar_one()
    incident.alert_count += 1
    incident.first_seen = min(incident.first_seen, alert.occurred_at)
    incident.last_seen = max(incident.last_seen, alert.last_occurred_at)
    raised = _RANK[alert.severity] > _RANK[incident.severity]
    if raised:
        incident.severity = alert.severity
    if incident.cve is None:
        incident.cve = event_cve(event)
    await _link(session, org, incident_id, alert.id)
    await _insert_timeline(session, org, incident_id, alert, source, is_trigger=False)
    await _insert_entities(session, org, incident_id, entities)
    # Le texte suit l'incident : raisons tirées des règles de TOUTES ses alertes, rien d'autre.
    alerts, trigger_index = await _incident_alerts(session, org, incident, localize)
    context = build_context(
        # Pas `incident.public_id` : colonne calculée par la base, expirée par le flush et
        # rechargée paresseusement (interdit en async). Même formule que la colonne.
        f"inc-{incident.number}",
        alerts,
        trigger_index=trigger_index,
        origin=IncidentOrigin(incident.origin),
        is_demo=incident.is_demo,
        alert_count=incident.alert_count,
    )
    _apply_text(incident, text.render(context).text)
    return raised


async def _incident_alerts(
    session: AsyncSession, org: uuid.UUID, incident: Incident, localize: Localizer
) -> tuple[list[AlertFacts], int]:
    """Le déclencheur et les alertes les plus récentes de l'incident, avec leur événement OCSF
    (None s'il a été purgé). Renvoie aussi la position du déclencheur dans la liste."""
    trigger_id = (incident.idempotency_key or "").removeprefix("alert:")
    statement = (
        select(Alert, RawEvent.normalized, Source.name)
        .join(
            IncidentAlert,
            (IncidentAlert.alert_id == Alert.id)
            & (IncidentAlert.organization_id == Alert.organization_id),
        )
        .join(Source, (Source.id == Alert.source_id) & (Source.organization_id == org))
        .outerjoin(
            RawEvent,
            (RawEvent.id == Alert.raw_event_id) & (RawEvent.organization_id == org),
        )
        .where(IncidentAlert.organization_id == org, IncidentAlert.incident_id == incident.id)
    )
    trigger_rows = (
        (await session.execute(statement.where(Alert.id == uuid.UUID(trigger_id)))).all()
        if trigger_id
        else []
    )
    recent = (
        await session.execute(
            statement.order_by(Alert.occurred_at.desc(), Alert.id.desc()).limit(MAX_CONTEXT_ALERTS)
        )
    ).all()
    rows = list(trigger_rows) + [
        r for r in recent if not trigger_rows or r[0].id != trigger_rows[0][0].id
    ]
    facts = [
        _alert_facts(
            row[0], await localize(parse_ocsf(row[1]) if row[1] is not None else None), row[2]
        )
        for row in rows
    ]
    if not trigger_rows:  # incident sans déclencheur connu : le plus ancien en tient lieu
        oldest = min(range(len(facts)), key=lambda i: facts[i].occurred_at)
        return facts, oldest
    return facts, 0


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

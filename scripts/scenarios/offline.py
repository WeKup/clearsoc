"""Rejeu d'un scénario sans base ni Redis : Triage puis Analyst, en mémoire.

Sert à `preview_texts` et aux tests golden, qui doivent tourner sur l'hôte sans Docker (D-19).
Les décisions sont celles des agents, importées et non recopiées : `classify` (règles),
`alert_title`, `entities_of`, `correlation_keys`, la fenêtre de corrélation, le seuil et la
fenêtre de brute force. Seule la mécanique de stockage est refaite ici (compteur d'échecs,
déduplication, recherche de l'incident corrélé).

Ordre de traitement : tout le Triage, puis tout l'Analyst, comme la suite de bout en bout
(`test_scenarios_pipeline.py`) qui vérifie que la base produit exactement les mêmes textes.
"""

from dataclasses import dataclass, field
from datetime import datetime, timedelta

from clearsoc_agents.correlation import CORRELATION_WINDOW, correlation_keys, entities_of
from clearsoc_agents.llm.context import AlertFacts, IncidentContext, build_context
from clearsoc_agents.llm.template import TemplateProvider
from clearsoc_agents.llm.templates._common import Rendered
from clearsoc_agents.rules import (
    BRUTEFORCE_WINDOW_SECONDS,
    R_BRUTEFORCE,
    Signals,
    classify,
    is_auth_failure,
    is_auth_success,
    source_ip,
)
from clearsoc_agents.triage import DEDUPE_BUCKET_SECONDS, alert_title
from clearsoc_shared.enums import Severity
from clearsoc_shared.ocsf import OcsfEvent
from scripts.scenarios import Scenario, ScenarioSource

FIRST_INCIDENT_NUMBER = 1000
# Sel des empreintes de credentials : sans effet sur les textes, seulement sur la corrélation.
OFFLINE_SALT = "offline"


def _bucket(at: datetime) -> int:
    return int(at.timestamp()) // DEDUPE_BUCKET_SECONDS


@dataclass
class _Alert:
    source: ScenarioSource
    event: OcsfEvent
    severity: Severity
    rule_ids: tuple[str, ...]
    occurred_at: datetime
    last_occurred_at: datetime
    event_count: int
    ip: str | None

    def facts(self) -> AlertFacts:
        aggregated = R_BRUTEFORCE in self.rule_ids and self.ip is not None
        return AlertFacts(
            title=alert_title(self.event, aggregated),
            severity=self.severity,
            rule_ids=self.rule_ids,
            occurred_at=self.occurred_at,
            last_occurred_at=self.last_occurred_at,
            event_count=self.event_count,
            source_ip=self.ip,
            source_name=self.source.name,
            event=self.event,
        )


@dataclass
class _Incident:
    number: int
    alerts: list[_Alert]
    first_seen: datetime
    last_seen: datetime
    keys: set[tuple[str, str]] = field(default_factory=set)


@dataclass(frozen=True)
class OfflineIncident:
    public_id: str
    context: IncidentContext
    rendered: Rendered


def triage(scenario: Scenario) -> list[_Alert]:
    """Les alertes publiées, dans l'ordre de publication (comme `alerts_classified`)."""
    window = timedelta(seconds=BRUTEFORCE_WINDOW_SECONDS)
    failures: dict[str, dict[str, datetime]] = {}
    alerts: dict[tuple[object, ...], _Alert] = {}
    published: list[_Alert] = []
    for item in scenario.events:
        event = item.event
        ip = source_ip(event)
        signals = Signals()
        if is_auth_failure(event) and ip is not None:
            seen = failures.setdefault(ip, {})
            seen[f"{item.source.key}:{event.metadata.original_event_id}"] = event.time
            count = sum(1 for at in seen.values() if event.time - window <= at <= event.time)
            signals = Signals(auth_failures_in_window=count)
        elif is_auth_success(event) and ip is not None:
            seen = failures.get(ip, {})
            count = sum(1 for at in seen.values() if event.time - window <= at <= event.time)
            signals = Signals(auth_failures_in_window=count)
        classification = classify(event, signals)
        if is_auth_failure(event) and not classification.rule_ids:
            continue
        aggregated = R_BRUTEFORCE in classification.rule_ids and ip is not None
        resource = event.resource.uid if event.resource is not None else None
        key: tuple[object, ...] = (
            ("bruteforce", ip, _bucket(event.time))
            if aggregated
            else (
                item.source.key,
                event.class_uid,
                event.activity_id,
                ip or "-",
                resource or event.metadata.original_event_id or "-",
                _bucket(event.time),
            )
        )
        existing = alerts.get(key)
        if existing is not None:
            if aggregated:
                existing.event_count = max(existing.event_count, signals.auth_failures_in_window)
                existing.last_occurred_at = max(existing.last_occurred_at, event.time)
            continue
        alert = _Alert(
            source=item.source,
            event=event,
            severity=classification.severity,
            rule_ids=classification.rule_ids,
            occurred_at=event.time,
            last_occurred_at=event.time,
            event_count=signals.auth_failures_in_window if aggregated else 1,
            ip=ip,
        )
        alerts[key] = alert
        published.append(alert)
    return published


def analyst(alerts: list[_Alert]) -> list[_Incident]:
    incidents: list[_Incident] = []
    for alert in alerts:
        keys = set(correlation_keys(entities_of(alert.event, alert.ip, OFFLINE_SALT)))
        candidates = [
            incident
            for incident in incidents
            if incident.keys & keys
            and incident.first_seen - CORRELATION_WINDOW
            <= alert.occurred_at
            <= incident.last_seen + CORRELATION_WINDOW
        ]
        if candidates:
            incident = max(candidates, key=lambda i: (i.last_seen, i.number))
            incident.alerts.append(alert)
            incident.first_seen = min(incident.first_seen, alert.occurred_at)
            incident.last_seen = max(incident.last_seen, alert.last_occurred_at)
            incident.keys |= keys
        elif alert.severity != Severity.INFO:
            incidents.append(
                _Incident(
                    number=FIRST_INCIDENT_NUMBER + len(incidents),
                    alerts=[alert],
                    first_seen=alert.occurred_at,
                    last_seen=alert.last_occurred_at,
                    keys=keys,
                )
            )
    return incidents


def replay(scenario: Scenario, provider: TemplateProvider | None = None) -> list[OfflineIncident]:
    """Les incidents du scénario, avec leur contexte et leur texte, par numéro croissant."""
    provider = provider or TemplateProvider()
    results = []
    for incident in analyst(triage(scenario)):
        public_id = f"inc-{incident.number}"
        context = build_context(public_id, [a.facts() for a in incident.alerts], is_demo=True)
        results.append(OfflineIncident(public_id, context, provider.render(context)))
    return results

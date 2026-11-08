"""Construction de contextes d'incident pour les tests des templates (sans base).

Une alerte de test est classée par les VRAIES règles (`classify`) : un test ne peut pas
fabriquer une raison que le Triage ne produirait pas.
"""

from datetime import timedelta
from typing import Any

from agents_support import T0, event
from clearsoc_agents.llm.context import AlertFacts, IncidentContext, build_context
from clearsoc_agents.llm.templates._facts import Facts
from clearsoc_agents.rules import R_BRUTEFORCE, Signals, classify, source_ip
from clearsoc_agents.triage import alert_title
from clearsoc_shared.enums import IncidentOrigin
from clearsoc_shared.ocsf import OcsfEvent


def alert_of(
    ev: OcsfEvent,
    *,
    failures: int = 0,
    last_after: timedelta = timedelta(0),
    source_name: str = "prod-eu-west-3",
) -> AlertFacts:
    """L'alerte que le Triage créerait pour `ev` (`failures` : échecs comptés sur 5 min)."""
    classification = classify(ev, Signals(auth_failures_in_window=failures))
    aggregated = R_BRUTEFORCE in classification.rule_ids
    return AlertFacts(
        title=alert_title(ev, aggregated),
        severity=classification.severity,
        rule_ids=classification.rule_ids,
        occurred_at=ev.time,
        last_occurred_at=ev.time + last_after,
        event_count=failures if aggregated else 1,
        source_ip=source_ip(ev),
        source_name=source_name,
        event=ev,
    )


def context_of(
    *alerts: AlertFacts,
    incident_id: str = "inc-1000",
    origin: IncidentOrigin = IncidentOrigin.LIVE,
) -> IncidentContext:
    return build_context(incident_id, list(alerts), origin=origin, is_demo=True)


def facts_of(*alerts: AlertFacts, **kwargs: Any) -> Facts:
    return Facts(context_of(*alerts, **kwargs))


# --- Événements types ---------------------------------------------------------------


def secret_event(**fields: Any) -> OcsfEvent:
    base: dict[str, Any] = {
        "class_uid": 2004,
        "category_uid": 2,
        "activity_id": 1,
        "severity_id": 3,
        "time": T0,
        "message": "Secret détecté",
        "resource": {"type": "repository", "name": "acme-corp/api-gateway", "visibility": "public"},
        "finding": {
            "title": "Clé d'accès exposée",
            "types": ["secret-exposed"],
            "file_path": "config/.env",
            "commit_uid": "a3f9c1e7d2b84f6091c5e3a7b2d4f8e1c6a9b0d3",
            "credential_uid": "AKIAIOSFODNN7EXAMPLE",
            "validity": "active",
        },
        "metadata": {"service": "github", "original_event_id": "secret-1"},
    }
    return event(**_merge(base, fields))


def vuln_event(cvss: float = 8.8, cve: str = "CVE-2023-4863", **fields: Any) -> OcsfEvent:
    base: dict[str, Any] = {
        "class_uid": 2002,
        "category_uid": 2,
        "activity_id": 1,
        "severity_id": 4,
        "time": T0,
        "message": "Dépendance vulnérable",
        "resource": {"type": "repository", "name": "acme-corp/web-app"},
        "finding": {
            "title": "sharp vulnerability in libwebp dependency",
            "cvss_score": cvss,
            "cve_uids": [cve],
            "package": {"name": "sharp", "version": "0.32.5", "fixed_in_version": "0.32.6"},
            "file_path": "services/image-renderer/package.json",
        },
        "metadata": {"service": "github", "original_event_id": "vuln-1"},
    }
    return event(**_merge(base, fields))


def failure_event(ip: str = "203.0.113.42", at_seconds: float = 0, **fields: Any) -> OcsfEvent:
    base: dict[str, Any] = {
        "class_uid": 3002,
        "category_uid": 3,
        "activity_id": 1,
        "status_id": 2,
        "severity_id": 2,
        "time": T0 + timedelta(seconds=at_seconds),
        "message": "Failed password",
        "actor": {"user": "root"},
        "src_endpoint": {"ip": ip, "geo": {"country_code": "CN", "country_name": "Chine"}},
        "resource": {"type": "ec2-instance", "name": "bastion-prod-01"},
        "metadata": {"service": "aws", "original_event_id": f"fail-{at_seconds}"},
    }
    return event(**_merge(base, fields))


def success_event(ip: str = "203.0.113.42", at_seconds: float = 600, **fields: Any) -> OcsfEvent:
    return failure_event(
        ip,
        at_seconds,
        **_merge({"status_id": 1, "severity_id": 1, "actor": {"user": "deploy"}}, fields),
    )


def exposure_event(**fields: Any) -> OcsfEvent:
    base: dict[str, Any] = {
        "class_uid": 2003,
        "category_uid": 2,
        "activity_id": 1,
        "severity_id": 3,
        "time": T0,
        "message": "Bucket public",
        "actor": {"user": "deploy-bot"},
        "resource": {"type": "s3-bucket", "name": "acme-prod-exports"},
        "finding": {"title": "Bucket lisible par tous", "types": ["public-exposure"]},
        "metadata": {"service": "aws", "original_event_id": "exposure-1"},
    }
    return event(**_merge(base, fields))


def exfiltration_event(**fields: Any) -> OcsfEvent:
    base: dict[str, Any] = {
        "class_uid": 2004,
        "category_uid": 2,
        "activity_id": 1,
        "severity_id": 4,
        "time": T0,
        "message": "Lecture anormale",
        "actor": {"user": "deploy-bot", "credential_uid": "AKIAIOSFODNN7EXAMPLE"},
        "src_endpoint": {"ip": "198.51.100.23", "geo": {"country_name": "Pays-Bas"}},
        "resource": {"type": "s3-bucket", "name": "acme-prod-uploads"},
        "finding": {"title": "Lecture anormale d'objets", "types": ["exfiltration"]},
        "count": 214,
        "start_time": T0,
        "end_time": T0 + timedelta(minutes=3),
        "metadata": {"service": "aws", "original_event_id": "exfil-1"},
    }
    return event(**_merge(base, fields))


def usage_event(**fields: Any) -> OcsfEvent:
    base: dict[str, Any] = {
        "class_uid": 2004,
        "category_uid": 2,
        "activity_id": 1,
        "severity_id": 4,
        "time": T0,
        "message": "Appel depuis une adresse malveillante",
        "actor": {"user": "deploy-bot", "credential_uid": "AKIAIOSFODNN7EXAMPLE"},
        "src_endpoint": {"ip": "198.51.100.23", "geo": {"country_name": "Pays-Bas"}},
        "finding": {"title": "Appel depuis une adresse de la liste de menaces"},
        "metadata": {"service": "aws", "original_event_id": "usage-1"},
    }
    return event(**_merge(base, fields))


def _merge(base: dict[str, Any], extra: dict[str, Any]) -> dict[str, Any]:
    result = dict(base)
    for key, value in extra.items():
        if value is None:
            result.pop(key, None)
        elif isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _merge(result[key], value)
        else:
            result[key] = value
    return result

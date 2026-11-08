"""Règles de classification de l'Agent Triage : des fonctions pures sur un `OcsfEvent`.

Une règle ne lit que des champs OCSF, jamais le nom de la source : une règle écrite pour un
finding de secret s'applique à tout connecteur qui produit ce finding. Elle ne fait aucune
entrée-sortie. Ce qui demande un état (le nombre d'échecs d'authentification d'une IP) est
compté par le Triage AVANT la classification et passé dans `Signals` (D-3).

Priorité (D-2) : les règles sont évaluées dans l'ordre de `RULES`. La première qui correspond
donne la sévérité. Toutes celles qui correspondent sont gardées, dans cet ordre : ce sont
les seules raisons qu'un incident pourra donner (`reasoning`).

Identifiants stables : ils sont stockés dans `alerts.rule_ids` et réutilisés par les templates.
Ne jamais renommer un identifiant existant ; en ajouter un nouveau si le sens change.
"""

from collections.abc import Callable
from dataclasses import dataclass

from clearsoc_shared.enums import Severity
from clearsoc_shared.ocsf import (
    FindingType,
    OcsfCategory,
    OcsfClass,
    OcsfEvent,
    OcsfSeverity,
    OcsfStatus,
)

# R-BRUTEFORCE : « plus de 10 échecs d'authentification depuis la même IP en 5 minutes ».
BRUTEFORCE_THRESHOLD = 10
BRUTEFORCE_WINDOW_SECONDS = 5 * 60

VULN_CRITICAL_CVSS = 9.0
VULN_HIGH_CVSS = 7.0


@dataclass(frozen=True)
class Signals:
    """Faits qui ne tiennent pas dans un seul événement, comptés avant la classification."""

    # Échecs d'authentification de la même IP sur la fenêtre glissante : celui-ci compris pour un
    # échec, ceux qui le précèdent pour une connexion réussie (R-BRUTEFORCE-SUCCESS).
    auth_failures_in_window: int = 0


@dataclass(frozen=True)
class Rule:
    id: str
    severity: Severity
    matches: Callable[[OcsfEvent, Signals], bool]


@dataclass(frozen=True)
class Classification:
    severity: Severity
    # Règles qui ont réellement déclenché, par ordre de priorité. Vide = aucune (info).
    rule_ids: tuple[str, ...]

    @property
    def primary_rule(self) -> str | None:
        return self.rule_ids[0] if self.rule_ids else None


# --- Prédicats sur l'événement ------------------------------------------------


def is_finding(event: OcsfEvent) -> bool:
    return event.category_uid == OcsfCategory.FINDINGS


def is_vulnerability_finding(event: OcsfEvent) -> bool:
    return event.class_uid == OcsfClass.VULNERABILITY_FINDING


def has_finding_type(event: OcsfEvent, finding_type: FindingType) -> bool:
    return event.finding is not None and finding_type.value in event.finding.types


def cvss(event: OcsfEvent) -> float | None:
    return event.finding.cvss_score if event.finding is not None else None


def is_auth_failure(event: OcsfEvent) -> bool:
    return event.class_uid == OcsfClass.AUTHENTICATION and event.status_id == OcsfStatus.FAILURE


def is_auth_success(event: OcsfEvent) -> bool:
    return event.class_uid == OcsfClass.AUTHENTICATION and event.status_id == OcsfStatus.SUCCESS


def source_ip(event: OcsfEvent) -> str | None:
    """L'IP d'origine : celle de l'endpoint source, sinon celle de l'acteur (déjà canonique)."""
    if event.src_endpoint is not None and event.src_endpoint.ip is not None:
        return event.src_endpoint.ip
    return event.actor.ip if event.actor is not None else None


# --- Règles -------------------------------------------------------------------


def secret_exposed(event: OcsfEvent, _: Signals) -> bool:
    """Finding de secret ou de credential exposé. Toujours critique, même dans un dépôt
    privé (D-2)."""
    return is_finding(event) and has_finding_type(event, FindingType.SECRET_EXPOSED)


def bruteforce_success(event: OcsfEvent, signals: Signals) -> bool:
    """Connexion réussie depuis une IP qui vient de dépasser le seuil de brute force : plus de
    10 échecs de la même IP, dans la même organisation, sur les 5 minutes qui précèdent."""
    return (
        is_auth_success(event)
        and source_ip(event) is not None
        and signals.auth_failures_in_window > BRUTEFORCE_THRESHOLD
    )


def vuln_critical(event: OcsfEvent, _: Signals) -> bool:
    """Finding de vulnérabilité avec un score CVSS de 9 ou plus."""
    score = cvss(event)
    return is_vulnerability_finding(event) and score is not None and score >= VULN_CRITICAL_CVSS


def vuln_high(event: OcsfEvent, _: Signals) -> bool:
    """Finding de vulnérabilité avec un score CVSS de 7 à 9 exclu (D-2)."""
    score = cvss(event)
    return (
        is_vulnerability_finding(event)
        and score is not None
        and VULN_HIGH_CVSS <= score < VULN_CRITICAL_CVSS
    )


def source_high(event: OcsfEvent, _: Signals) -> bool:
    """La source elle-même classe l'événement « High » ou plus. Les vulnérabilités en sont
    exclues : leur gravité est jugée sur le CVSS, sinon R-VULN-* ne servirait jamais (D-2)."""
    return event.severity_id >= OcsfSeverity.HIGH and not is_vulnerability_finding(event)


def public_exposure(event: OcsfEvent, _: Signals) -> bool:
    """Finding de configuration qui expose une ressource à Internet (bucket, pare-feu)."""
    return is_finding(event) and has_finding_type(event, FindingType.PUBLIC_EXPOSURE)


def bruteforce(event: OcsfEvent, signals: Signals) -> bool:
    """Plus de 10 échecs d'authentification depuis la même IP en 5 minutes (compte fourni)."""
    return (
        is_auth_failure(event)
        and source_ip(event) is not None
        and signals.auth_failures_in_window > BRUTEFORCE_THRESHOLD
    )


R_SECRET_EXPOSED = "R-SECRET-EXPOSED"  # noqa: S105 - identifiant de règle, pas un secret
R_BRUTEFORCE_SUCCESS = "R-BRUTEFORCE-SUCCESS"
R_VULN_CRITICAL = "R-VULN-CRITICAL"
R_VULN_HIGH = "R-VULN-HIGH"
R_SOURCE_HIGH = "R-SOURCE-HIGH"
R_PUBLIC_EXPOSURE = "R-PUBLIC-EXPOSURE"
R_BRUTEFORCE = "R-BRUTEFORCE"

# Ordre de priorité (D-2). R-BRUTEFORCE-SUCCESS suit R-SECRET-EXPOSED (ajout du 2026-11-08) ;
# R-VULN-HIGH suit R-VULN-CRITICAL (elles s'excluent) ;
# R-PUBLIC-EXPOSURE passe après R-SOURCE-HIGH : une exposition que la source juge elle-même
# élevée reste critique.
RULES: tuple[Rule, ...] = (
    Rule(R_SECRET_EXPOSED, Severity.CRITICAL, secret_exposed),
    Rule(R_BRUTEFORCE_SUCCESS, Severity.CRITICAL, bruteforce_success),
    Rule(R_VULN_CRITICAL, Severity.WARNING, vuln_critical),
    Rule(R_VULN_HIGH, Severity.WARNING, vuln_high),
    Rule(R_SOURCE_HIGH, Severity.CRITICAL, source_high),
    Rule(R_PUBLIC_EXPOSURE, Severity.WARNING, public_exposure),
    Rule(R_BRUTEFORCE, Severity.WARNING, bruteforce),
)
RULE_IDS: frozenset[str] = frozenset(rule.id for rule in RULES)


def classify(event: OcsfEvent, signals: Signals = Signals()) -> Classification:  # noqa: B008 - Signals est immuable
    """Sévérité de la première règle qui correspond, et toutes les règles qui ont déclenché."""
    matched = [rule for rule in RULES if rule.matches(event, signals)]
    if not matched:
        return Classification(Severity.INFO, ())
    return Classification(matched[0].severity, tuple(rule.id for rule in matched))

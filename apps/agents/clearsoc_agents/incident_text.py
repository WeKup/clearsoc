"""Texte de base d'un incident, en attendant les templates de l'étape 2.7.

L'incident doit être complet dès sa création (titre, résumé, raisons). Ce module produit le
minimum honnête, sans rien inventer :

- `reasoning` : UNE raison par règle qui a réellement déclenché, et aucune autre. Chaque
  raison est un texte fixe, lié à sa règle par `RULE_REASONS` : aucune valeur de log n'y entre ;
- `summary_json` : le titre de l'alerte déclencheuse, un impact fixe par sévérité, et les
  entités concernées (déjà bornées) ;
- `playbook_json` : vide. Un playbook générique serait du remplissage ; les étapes propres à
  la ressource arrivent avec les templates (2.7).

L'étape 2.7 remplace ce module par le `LLMProvider` (provider `template` par défaut).
"""

from collections.abc import Iterable
from typing import Any

from clearsoc_agents.correlation import Entity
from clearsoc_agents.rules import (
    R_BRUTEFORCE,
    R_PUBLIC_EXPOSURE,
    R_SECRET_EXPOSED,
    R_SOURCE_HIGH,
    R_VULN_CRITICAL,
    R_VULN_HIGH,
    RULES,
)
from clearsoc_shared.enums import EntityKind, Severity

MAX_REASONS = 4
MAX_EXPOSED_LINES = 6

RULE_REASONS: dict[str, str] = {
    R_SECRET_EXPOSED: "Un secret ou un identifiant d'accès a été détecté en clair.",
    R_VULN_CRITICAL: "Une dépendance présente une vulnérabilité de score CVSS 9 ou plus.",
    R_VULN_HIGH: "Une dépendance présente une vulnérabilité de score CVSS compris entre 7 et 9.",
    R_SOURCE_HIGH: "La source a elle-même classé cet événement à un niveau de gravité élevé.",
    R_PUBLIC_EXPOSURE: "Une ressource est exposée publiquement sur Internet.",
    R_BRUTEFORCE: ("Plus de 10 échecs d'authentification depuis la même adresse IP en 5 minutes."),
}

IMPACT: dict[str, str] = {
    Severity.CRITICAL.value: "Gravité critique : une action rapide est recommandée.",
    Severity.WARNING.value: "Gravité modérée : à vérifier dans la journée.",
    Severity.INFO.value: "Information : aucune action immédiate n'est requise.",
    Severity.SAFE.value: "Aucun risque identifié.",
}

_ENTITY_LABELS = {
    EntityKind.USER: "Compte",
    EntityKind.IP: "Adresse IP",
    EntityKind.RESOURCE: "Ressource",
}
_PRIORITY = {rule.id: index for index, rule in enumerate(RULES)}


def ordered_rules(rule_ids: Iterable[str]) -> list[str]:
    """Règles distinctes, dans l'ordre de priorité de `RULES`. Un identifiant inconnu est ignoré."""
    return sorted({r for r in rule_ids if r in _PRIORITY}, key=_PRIORITY.__getitem__)


def reasoning_for(rule_ids: Iterable[str]) -> list[str]:
    return [RULE_REASONS[r] for r in ordered_rules(rule_ids)][:MAX_REASONS]


def summary_for(title: str, severity: str, entities: list[Entity]) -> dict[str, Any]:
    lines = [f"{_ENTITY_LABELS[e.kind]} : {e.value}" for e in entities][:MAX_EXPOSED_LINES]
    return {
        "happened": title,
        "impact": IMPACT[severity],
        "exposed": {"heading": "Éléments concernés", "lines": lines},
    }

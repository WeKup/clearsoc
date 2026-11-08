"""Briques communes aux templates : le brouillon (`Draft`) et les raisons par règle.

Un template remplit un `Draft` : chaque raison y porte son **fondement** (`R-…` pour une règle
déclenchée, `fact:…` pour un fait observé de `FACTS`). Le fondement n'est pas affiché ; il sert
au test qui relie chaque raison à une règle ou à un fait réel, et à rien d'autre.

`rule_reason` donne, pour chaque règle, une raison factuelle : un template l'emploie pour les
règles secondaires de l'incident (une exposition qui subit aussi un brute force…), et écrit
lui-même la raison de sa règle principale.
"""

from dataclasses import dataclass, field

from clearsoc_agents.llm.base import (
    HAPPENED_MAX,
    IMPACT_MAX,
    LINE_MAX,
    MAX_REASONS,
    REASON_MAX,
    STEP_DESCRIPTION_MAX,
    STEP_TITLE_MAX,
    TITLE_MAX,
    IncidentText,
)
from clearsoc_agents.llm.templates import _fr as fr
from clearsoc_agents.llm.templates._facts import Facts, clean, fit
from clearsoc_agents.rules import (
    BRUTEFORCE_THRESHOLD,
    R_BRUTEFORCE,
    R_BRUTEFORCE_SUCCESS,
    R_PUBLIC_EXPOSURE,
    R_SECRET_EXPOSED,
    R_SOURCE_HIGH,
    R_VULN_CRITICAL,
    R_VULN_HIGH,
)


@dataclass(frozen=True)
class Rendered:
    text: IncidentText
    template: str
    # Fondement de chaque raison, dans l'ordre de `text.reasoning`.
    reason_basis: tuple[str, ...]


@dataclass
class Draft:
    title: str
    happened: str
    impact: str
    heading: str
    lines: list[str]
    reasons: list[tuple[str, str]] = field(default_factory=list)
    steps: list[tuple[str, str]] = field(default_factory=list)

    def reason(self, basis: str, text: str | None) -> None:
        """Ajoute une raison, sauf si elle est vide ou si 4 raisons sont déjà retenues."""
        if text and len(self.reasons) < MAX_REASONS:
            self.reasons.append((basis, text))

    def step(self, title: str, description: str) -> None:
        self.steps.append((title, description))

    def build(self, template: str) -> Rendered:
        text = IncidentText.model_validate(
            {
                "title": fit(self.title, TITLE_MAX),
                "summary": {
                    "happened": fit(self.happened, HAPPENED_MAX),
                    "impact": fit(self.impact, IMPACT_MAX),
                    "exposed": {
                        "heading": self.heading,
                        "lines": [fit(line, LINE_MAX) for line in self.lines[:4]],
                    },
                },
                "reasoning": [fit(text, REASON_MAX) for _, text in self.reasons],
                "playbook": [
                    {
                        "id": f"step-{n}",
                        "title": fit(title, STEP_TITLE_MAX),
                        "description": fit(description, STEP_DESCRIPTION_MAX),
                    }
                    for n, (title, description) in enumerate(self.steps[:5], start=1)
                ],
            }
        )
        return Rendered(text, template, tuple(basis for basis, _ in self.reasons))


# Valeurs dans un titre : assez courtes pour que le titre tienne en 80 caractères.
TITLE_VALUE_MAX = 36


def title_value(value: str) -> str:
    """Une valeur déjà nettoyée, raccourcie pour un titre (« acme-corp/api-gat… »)."""
    return fit(value, TITLE_VALUE_MAX)


def noun_title(noun: str, name: str) -> str:
    """« Bucket acme-prod-exports », « Instance analytics-db-01 » : sans article, capitalisé."""
    bare = noun.removeprefix("le ").removeprefix("la ").removeprefix("l'").removeprefix("les ")
    return f"{fr.capitalize(bare)} {title_value(name)}"


def sentence(*parts: str | None) -> str:
    """Assemble les morceaux présents d'une phrase, sans espace double ni morceau vide."""
    return " ".join(p for p in parts if p)


def secondary_reasons(draft: Draft, facts: Facts, *, skip: tuple[str, ...]) -> None:
    """Une raison pour chaque règle déclenchée que le template n'a pas déjà expliquée."""
    for rule_id in facts.rule_ids:
        if rule_id not in skip:
            draft.reason(rule_id, rule_reason(facts, rule_id))


def rule_reason(facts: Facts, rule_id: str) -> str | None:
    """Une raison factuelle pour `rule_id`, tirée de l'alerte qui l'a déclenchée."""
    alert = facts.alert_with_rule(rule_id)
    if alert is None:
        return None
    # Le titre de l'alerte peut être vide après nettoyage : jamais écrit s'il manque.
    title = facts.title_of(alert)
    said = f" : {title}" if title else ""
    if rule_id == R_SECRET_EXPOSED:
        where = facts.resource.phrase if facts.resource else f"la source {facts.source_name}"
        return f"Un secret en clair a été trouvé dans {where}{said}."
    if rule_id in (R_VULN_CRITICAL, R_VULN_HIGH):
        if facts.cve is None or facts.cvss is None:
            return None
        target = facts.package_phrase or (facts.resource.phrase if facts.resource else None)
        on = f" sur {target}" if target else ""
        return (
            f"La vulnérabilité {facts.cve}{on} a un score CVSS de {fr.decimal(facts.cvss)} sur 10."
        )
    if rule_id == R_SOURCE_HIGH:
        level = facts.source_severity or "élevé"
        source = clean(alert.source_name)
        who = f"La source {source}" if source else "La source"
        what = f"l'événement {title}" if title else "cet événement"
        return f"{who} classe {what} au niveau de gravité {level}."
    if rule_id == R_PUBLIC_EXPOSURE:
        if facts.resource is None:
            return None
        exposed = fr.agree(facts.resource.feminine, "exposé", "exposée")
        return f"{fr.capitalize(facts.resource.phrase)} est {exposed} à Internet{said}."
    if rule_id == R_BRUTEFORCE_SUCCESS:
        if facts.ip is None:
            return None
        return (
            f"Une connexion a réussi depuis {facts.ip} juste après une série d'échecs depuis la "
            "même adresse : cela peut indiquer qu'un mot de passe a été trouvé."
        )
    if rule_id == R_BRUTEFORCE:
        if facts.ip is None:
            return None
        return (
            f"L'adresse {facts.ip} a dépassé le seuil de brute force : au moins "
            f"{fr.plural(facts.max_failures, 'échec')} d'authentification en 5 minutes, pour un "
            f"seuil de {BRUTEFORCE_THRESHOLD}."
        )
    return None


def level_reason(facts: Facts, why: str) -> str:
    """La raison qui explique le niveau retenu (« d'où le niveau Attention »)."""
    return f"{fr.capitalize(why)}, d'où le niveau {facts.severity_label}."

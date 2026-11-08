"""Templates d'incident : un module par type, choisi d'après les règles déclenchées.

Chaque module déclare `NAME`, `REQUIRED` (nom → présent ?), `OPTIONAL`, `applies(facts)` et
`render(facts)`. Le choix (`choose`) :

1. le premier template de `SPECIALIZED` qui s'applique à la règle principale de l'incident
   (et, pour R-SOURCE-HIGH, à la forme de l'OCSF : lecture massive, connexion…) ;
2. s'il lui manque un champ requis : `generic`.

Le rendu (`render_text`) ne lève jamais : un template qui produit un texte refusé par
`IncidentText` cède la place à `generic`, et `generic` lui-même a un dernier recours fait de
phrases fixes (`minimal`).
"""

import logging
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from clearsoc_agents.llm.templates import (
    exposed_secret,
    generic,
    mass_download,
    public_exposure,
    ssh_bruteforce,
    suspicious_login,
    vuln_critical,
)
from clearsoc_agents.llm.templates._common import Draft, Rendered
from clearsoc_agents.llm.templates._facts import Facts

log = logging.getLogger("clearsoc.agents.templates")


@dataclass(frozen=True)
class Template:
    name: str
    required: Mapping[str, Callable[[Facts], object]]
    applies: Callable[[Facts], bool]
    render: Callable[[Facts], Rendered]

    def missing(self, facts: Facts) -> list[str]:
        return [name for name, present in self.required.items() if not present(facts)]


def _template(module: object) -> Template:
    return Template(
        name=module.NAME,  # type: ignore[attr-defined]
        required=module.REQUIRED,  # type: ignore[attr-defined]
        applies=module.applies,  # type: ignore[attr-defined]
        render=module.render,  # type: ignore[attr-defined]
    )


# Ordre : du plus spécifique au moins spécifique. R-SOURCE-HIGH a deux formes reconnues.
SPECIALIZED: tuple[Template, ...] = tuple(
    _template(m)
    for m in (
        exposed_secret,
        vuln_critical,
        mass_download,
        suspicious_login,
        public_exposure,
        ssh_bruteforce,
    )
)
GENERIC = _template(generic)
TEMPLATES: dict[str, Template] = {t.name: t for t in (*SPECIALIZED, GENERIC)}


def choose(facts: Facts) -> Template:
    for template in SPECIALIZED:
        if template.applies(facts):
            return GENERIC if template.missing(facts) else template
    return GENERIC


def render_text(facts: Facts) -> Rendered:
    template = choose(facts)
    for candidate in (template, GENERIC) if template is not GENERIC else (GENERIC,):
        try:
            return candidate.render(facts)
        # Large exprès : un défaut de template ne doit jamais empêcher la création d'un
        # incident (le message partirait en dead letter). Les tests de propriétés le traquent.
        except Exception as exc:  # noqa: BLE001
            # Jamais la valeur fautive : le texte peut contenir une donnée de log.
            log.warning("Template refusé, repli (%s, %s)", candidate.name, type(exc).__name__)
    return minimal(facts)


def minimal(facts: Facts) -> Rendered:
    """Dernier recours : uniquement des phrases fixes, l'heure et le niveau. Toujours valide."""
    draft = Draft(
        title=f"Événement de sécurité à examiner (niveau {facts.severity_label})",
        happened=(
            "La source a remonté un événement de sécurité, retenu par les règles de ClearSOC "
            "et regroupé dans cet incident."
        ),
        impact="Le détail de l'événement n'a pas pu être mis en forme : consultez la source.",
        heading="Éléments concernés",
        lines=[f"niveau : {facts.severity_label}"],
    )
    draft.reason(
        "fact:severity",
        f"Le niveau {facts.severity_label} découle des règles déclenchées par l'événement.",
    )
    draft.reason(
        "fact:severity",
        "Le texte détaillé n'a pas pu être produit : la chronologie de l'incident reste la "
        "référence.",
    )
    draft.step(
        "Lire l'événement d'origine",
        "Ouvrez l'événement déclencheur dans la source et "
        "identifiez l'action exacte et son auteur.",
    )
    draft.step(
        "Identifier l'auteur",
        "Déterminez qui ou quoi a déclenché l'événement : compte, "
        "service, déploiement ou adresse externe.",
    )
    draft.step(
        "Vérifier la ressource",
        "Contrôlez que la ressource concernée est dans l'état "
        "attendu : configuration, droits, dernières modifications.",
    )
    draft.step(
        "Décider de la suite",
        "Si l'action est légitime, résolvez l'incident en notant "
        "pourquoi ; sinon, escaladez-le avec ce que vous avez trouvé.",
    )
    return draft.build("minimal")

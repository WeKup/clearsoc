"""Template générique : tout incident qu'aucun autre ne couvre, ou dont un champ requis manque.

Il n'a aucun champ requis au-delà de l'alerte déclencheuse (titre, source, heure) et ne doit
jamais échouer. Il n'écrit que ce que l'incident contient : le constat de la source, l'adresse,
le compte et la ressource s'ils sont connus, une raison par règle déclenchée.
"""

from clearsoc_agents.llm.templates import _fr as fr
from clearsoc_agents.llm.templates._common import (
    Draft,
    Rendered,
    rule_reason,
    sentence,
    title_value,
)
from clearsoc_agents.llm.templates._facts import Facts
from clearsoc_agents.llm.templates._variants import pick
from clearsoc_shared.enums import Severity

NAME = "generic"
_ALERT_KIND = {
    Severity.CRITICAL: "critique",
    Severity.WARNING: "à vérifier",
    Severity.INFO: "d'information",
    Severity.SAFE: "sans risque",
}
REQUIRED: dict[str, object] = {}
OPTIONAL = ("adresse", "compte", "ressource", "autres alertes")


def applies(facts: Facts) -> bool:
    return True


def render(f: Facts) -> Rendered:
    when = fr.moment(f.first_seen, with_day=f.with_day)
    source = f.source_name
    details = []
    if f.ip_phrase:
        details.append(f"depuis {f.ip_phrase}")
    if f.actor:
        details.append(f"pour le compte {f.actor}")
    if f.resource:
        details.append(f"sur {f.resource.phrase}")
    detail = (", " + ", ".join(details)) if details else ""
    opening = pick(
        f.incident_id,
        "generic.happened",
        [
            f"La source {source} a remonté {f.trigger_title} {when}{detail}.",
            f"{fr.capitalize(when)}, la source {source} a signalé {f.trigger_title}{detail}.",
        ],
    )
    grouped = None
    if f.context.alert_count > 1:
        grouped = (
            f"{fr.plural(f.context.alert_count, 'alerte')} liées sont regroupées dans cet "
            f"incident, {fr.span(f.first_seen, f.last_seen, with_day=f.with_day)}."
        )
    happened = sentence(opening, grouped)

    subject = (
        f.resource.phrase
        if f.resource
        else (f"le compte {f.actor}" if f.actor else "les ressources concernées")
    )
    if f.severity == Severity.CRITICAL:
        impact = (
            f"Incident classé Critique : tant qu'il n'est pas expliqué, considérez "
            f"{subject} comme potentiellement compromis."
        )
        if f.resource and f.resource.feminine:
            impact = impact.removesuffix("compromis.") + "compromise."
    else:
        impact = (
            f"À vérifier dans la journée : l'événement ne prouve pas une attaque, mais il "
            f"concerne {subject} et mérite une explication."
        )

    lines = [f"constat : {f.trigger_title}"]
    if f.ip_phrase:
        lines.append(f.ip_phrase)
    if f.actor or f.resource:
        lines.append(" · ".join(p for p in (f.actor, f.resource.name if f.resource else None) if p))
    lines.append(f"{source} · {fr.timestamp_utc(f.first_seen)}")
    kind = _ALERT_KIND[f.severity]
    if f.resource:
        title = f"Alerte {kind} sur {f.resource.noun} {title_value(f.resource.name)}"
    elif f.ip:
        title = f"Alerte {kind} depuis {title_value(f.ip)}"
    elif f.actor:
        title = f"Alerte {kind} pour le compte {title_value(f.actor)}"
    else:
        title = f"Alerte {kind} de la source {title_value(source)}"
    draft = Draft(title, happened, impact, "Éléments concernés", lines)

    for rule_id in f.rule_ids:
        draft.reason(rule_id, rule_reason(f, rule_id))
    if len(f.source_names) >= 2:
        draft.reason(
            "fact:multi-source",
            f"Le même élément apparaît dans plusieurs sources ({fr.join_and(f.source_names)}) "
            "dans la même fenêtre de 15 minutes : ClearSOC les a regroupées.",
        )
    draft.reason(
        "fact:severity",
        f"Le niveau {f.severity_label} découle des règles déclenchées ; aucun autre élément "
        "connu de ClearSOC ne permet, à ce stade, de le relever ou de l'abaisser.",
    )
    if len(draft.reasons) < 2:
        draft.reason(
            "fact:severity",
            f"L'événement a été retenu par {source} : il est conservé pour garder une trace "
            "complète de ce qui s'est passé.",
        )

    draft.step(
        "Lire l'événement d'origine",
        f"Ouvrez {f.trigger_title} dans {source} ({fr.timestamp_utc(f.first_seen)}) et "
        "identifiez l'action exacte et son auteur.",
    )
    if f.ip:
        draft.step(
            f"Qualifier {f.ip}",
            f"Déterminez si {f.ip} appartient à votre infrastructure, à un prestataire connu ou à "
            "un tiers ; bloquez-la si elle n'a rien à faire là.",
        )
    elif f.actor:
        draft.step(
            "Contacter le propriétaire du compte",
            f"Demandez à la personne ou à l'équipe responsable du compte {f.actor} si l'action "
            "vient d'elle.",
        )
    else:
        draft.step(
            "Identifier l'auteur",
            f"Cherchez dans {source} qui ou quoi a déclenché l'événement : compte, service, "
            "déploiement.",
        )
    target = f.resource.phrase if f.resource else "les ressources concernées"
    draft.step(
        "Vérifier l'état de la ressource",
        f"Contrôlez que {target} est dans l'état attendu : configuration, droits, dernières "
        "modifications.",
    )
    draft.step(
        "Décider de la suite",
        "Si l'action est légitime, résolvez l'incident en notant pourquoi ; sinon, escaladez-le "
        "avec ce que vous avez trouvé.",
    )
    return draft.build(NAME)

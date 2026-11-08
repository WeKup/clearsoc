"""Lecture massive de données (R-SOURCE-HIGH sur un finding `exfiltration`).

Requis : la ressource lue, et au moins un élément sur l'auteur (compte ou adresse).
Optionnels : volume (`count`) et fenêtre (`start_time`, `end_time`) donnés par la source,
credential utilisée, pays.

Le volume est celui que la source a compté (`count` OCSF) : « 214 lectures ». Sans lui, le
texte ne donne aucun chiffre.
"""

from clearsoc_agents.llm.templates import _fr as fr
from clearsoc_agents.llm.templates._common import (
    Draft,
    Rendered,
    secondary_reasons,
    sentence,
    title_value,
)
from clearsoc_agents.llm.templates._facts import Facts, quoted
from clearsoc_agents.llm.templates._variants import pick
from clearsoc_agents.rules import R_SOURCE_HIGH

NAME = "mass_download"
SCRIPT_RATE_PER_MINUTE = 20
REQUIRED = {
    "ressource lue": lambda f: f.resource is not None,
    "auteur (compte ou adresse)": lambda f: f.actor is not None or f.ip is not None,
}
OPTIONAL = ("volume", "fenêtre", "credential", "pays")


def applies(facts: Facts) -> bool:
    return facts.primary_rule == R_SOURCE_HIGH and facts.exfiltration_event is not None


def _exfiltration_title(f: Facts) -> str:
    event = f.exfiltration_event
    if event is not None and event.finding is not None:
        title = quoted(event.finding.title)
        if title:
            return title
    return f.trigger_title


def render(f: Facts) -> Rendered:
    resource = f.resource
    if resource is None:  # requis : `choose` ne l'appelle pas sans
        raise ValueError("ressource requise")
    count = f.activity_count
    window = f.activity_window
    reads = fr.plural(count, "lecture") if count else None
    lasted = fr.duration(f.activity_duration) if f.activity_duration is not None else None
    who = f"le compte {f.actor}" if f.actor else f"l'adresse {f.ip_phrase}"
    origin = f" depuis {f.ip_phrase}" if f.actor and f.ip_phrase else ""
    key = f" avec la clé {f.used_credential}" if f.used_credential else ""
    when = (
        fr.span(window[0], window[1], with_day=f.with_day)
        if window
        else fr.moment(f.first_seen, with_day=f.with_day)
    )
    volume = f" {reads} en {lasted}" if reads and lasted else (f" {reads}" if reads else "")

    if reads:
        opening = pick(
            f.incident_id,
            "download.happened",
            [
                f"{fr.capitalize(who)} a effectué{volume} sur "
                f"{resource.phrase}{key}{origin}, {when}.",
                f"{fr.capitalize(resource.phrase)} a subi{volume} {when}, par {who}{key}{origin}.",
            ],
        )
    else:
        opening = (
            f"{fr.capitalize(resource.phrase)} a été lu en masse {when} par {who}{key}{origin}."
            if not resource.feminine
            else f"{fr.capitalize(resource.phrase)} a été lue en masse {when} par "
            f"{who}{key}{origin}."
        )
    exfil_title = _exfiltration_title(f)
    before = None
    if f.exfiltration_event is not f.trigger_event and f.trigger_event is not None:
        before = (
            f"Juste avant, {fr.moment(f.first_seen, with_day=f.with_day)}, la même source avait "
            f"signalé {f.trigger_title}."
        )
    happened = sentence(opening, f"La source signale {exfil_title}.", before)

    impact = pick(
        f.incident_id,
        "download.impact",
        [
            f"Considérez le contenu {fr.of(resource.phrase)} comme copié hors de votre contrôle "
            "tant que l'origine de ces lectures n'est pas expliquée.",
            f"Si ces lectures ne sont pas légitimes, les données {fr.of(resource.phrase)} sont "
            "déjà entre d'autres mains : la question est de savoir quelles données.",
        ],
    )

    lines = [resource.name]
    if reads:
        lines.append(f"{reads} en {lasted}" if lasted else reads)
    identity = " · ".join(p for p in (f.actor, f.used_credential) if p)
    if identity:
        lines.append(identity)
    if f.ip_phrase:
        lines.append(f.ip_phrase)
    by = f" par {title_value(f.actor)}" if f.actor else f" depuis {f.ip}"
    title = f"Lecture massive {fr.of(resource.noun)} {title_value(resource.name)}{by}"
    draft = Draft(title, happened, impact, "Données concernées", lines)

    level = f.source_severity or "élevé"
    draft.reason(
        R_SOURCE_HIGH,
        f"La source juge l'activité grave : {exfil_title}, au niveau de gravité {level}.",
    )
    duration = f.activity_duration
    if count and duration is not None and duration.total_seconds() >= 60:
        # Débit calculé sur la durée AFFICHÉE : « 214 lectures en 3 minutes, soit environ 71 ».
        per_minute = round(count / fr.displayed_minutes(duration))
    else:
        per_minute = 0
    # Seulement au-delà d'un rythme qu'aucune consultation à la main n'atteint.
    if count and per_minute >= SCRIPT_RATE_PER_MINUTE:
        draft.reason(
            "fact:volume",
            f"Le rythme est celui d'un script : {reads} en {lasted}, soit environ "
            f"{fr.number(per_minute)} par minute, bien plus qu'une consultation manuelle.",
        )
    if f.actor:
        credential = f" (clé {f.used_credential})" if f.used_credential else ""
        draft.reason(
            "fact:actor",
            f"Les lectures sont faites sous l'identité {f.actor}{credential} : si ce compte ne "
            f"lit pas d'habitude {resource.phrase}, ses accès sont probablement entre d'autres "
            "mains.",
        )
    secondary_reasons(draft, f, skip=(R_SOURCE_HIGH,))
    if len(draft.reasons) < 2:
        draft.reason(
            "fact:severity",
            f"Le niveau {f.severity_label} vient de la gravité donnée par la source ; ClearSOC ne "
            "connaît pas encore les habitudes de ce compte pour confirmer ou écarter l'alerte.",
        )

    if f.used_credential:
        draft.step(
            "Couper l'accès",
            f"Désactivez la clé {f.used_credential}"
            + (f" du compte {f.actor}" if f.actor else "")
            + " pour arrêter les lectures en cours, puis remplacez-la.",
        )
    elif f.actor:
        draft.step(
            "Suspendre le compte",
            f"Retirez temporairement au compte {f.actor} le droit de lire {resource.phrase}, "
            "le temps "
            "de comprendre qui l'utilise.",
        )
    if f.ip:
        draft.step(
            f"Bloquer {f.ip}",
            f"Refusez {f.ip} dans la politique d'accès {fr.of(resource.phrase)} ou au pare-feu, "
            "en attendant la fin de l'enquête.",
        )
    span = (
        fr.span(window[0], window[1], with_day=f.with_day)
        if window
        else fr.since(f.first_seen, with_day=f.with_day)
    )
    draft.step(
        "Lister les objets lus",
        f"Exportez les journaux d'accès {fr.of(resource.phrase)} {span} pour savoir exactement "
        "quelles données ont été lues.",
    )
    draft.step(
        "Évaluer les données",
        "Repérez les données personnelles parmi ce qui a été lu : une notification à la CNIL "
        "peut être requise sous 72 h.",
    )
    actor = f"le compte {f.actor}" if f.actor else "ce compte"
    draft.step(
        "Retrouver l'origine de l'accès",
        f"Établissez comment {actor} a obtenu ses accès (clé exposée, poste compromis, "
        "dépendance piégée) pour fermer la porte d'entrée.",
    )
    return draft.build(NAME)

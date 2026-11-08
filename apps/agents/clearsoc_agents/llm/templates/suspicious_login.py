"""Connexion ou usage d'identité jugé grave par la source (R-SOURCE-HIGH).

Deux formes, selon l'OCSF du déclencheur :
- une **connexion réussie** (classe Authentication, `status_id` = succès) ;
- un **usage d'identité** : un appel fait par un compte depuis une adresse (finding de
  détection ou activité d'API avec `actor` et IP), souvent avec une clé (`credential_uid`).

Requis : le compte et l'adresse d'origine.
Optionnels : pays, credential (masquée), ressource visée.

ClearSOC ne connaît pas encore l'historique d'un compte (adresses habituelles, horaires) : le
texte ne dit jamais « inhabituel » de lui-même. Il cite le constat de la source et dit ce qui
manque pour trancher.
"""

from clearsoc_agents.llm.templates import _fr as fr
from clearsoc_agents.llm.templates._common import (
    Draft,
    Rendered,
    secondary_reasons,
    sentence,
    title_value,
)
from clearsoc_agents.llm.templates._facts import Facts
from clearsoc_agents.llm.templates._variants import pick
from clearsoc_agents.rules import R_SOURCE_HIGH
from clearsoc_shared.ocsf import OcsfClass, OcsfStatus

NAME = "suspicious_login"
REQUIRED = {
    "compte": lambda f: f.actor is not None,
    "adresse d'origine": lambda f: f.ip is not None,
}
OPTIONAL = ("pays", "credential", "ressource visée")


def _is_login(f: Facts) -> bool:
    event = f.trigger_event
    return (
        event is not None
        and event.class_uid == OcsfClass.AUTHENTICATION
        and event.status_id == OcsfStatus.SUCCESS
    )


def applies(facts: Facts) -> bool:
    event = facts.trigger_event
    if facts.primary_rule != R_SOURCE_HIGH or event is None or event.actor is None:
        return False
    return _is_login(facts) or (event.actor.user is not None and facts.ip is not None)


def render(f: Facts) -> Rendered:
    actor = str(f.actor)
    origin = f.ip_phrase or str(f.ip)
    when = fr.moment(f.first_seen, with_day=f.with_day)
    title = f.finding_title or f.trigger_title
    key = f.used_credential
    on = f" sur {f.resource.phrase}" if f.resource else ""

    if _is_login(f):
        opening = pick(
            f.incident_id,
            "login.happened",
            [
                f"Une connexion au compte {actor} a réussi depuis {origin} {when}{on}.",
                f"{fr.capitalize(when)}, le compte {actor} s'est connecté depuis {origin}{on}.",
            ],
        )
    elif key:
        opening = pick(
            f.incident_id,
            "usage.happened",
            [
                f"La clé {key} du compte {actor} a été utilisée depuis {origin} {when}{on}.",
                f"{fr.capitalize(when)}, le compte {actor} a agi depuis {origin} avec la clé "
                f"{key}{on}.",
            ],
        )
    else:
        opening = f"Le compte {actor} a agi depuis {origin} {when}{on}."
    happened = sentence(opening, f"La source signale {title}.")

    impact = pick(
        f.incident_id,
        "login.impact",
        [
            f"Si cet appel ne vient pas de vous, les accès du compte {actor} sont entre "
            "d'autres mains : tout ce que ce compte peut faire est à risque.",
            f"Tant que l'origine n'est pas confirmée, traitez le compte {actor} comme "
            "compromis : l'auteur de l'appel dispose de tous ses droits.",
        ],
    )

    lines = [f"{actor} · {key}" if key else actor, origin]
    if f.resource:
        lines.append(f.resource.name)
    lines.append(fr.timestamp_utc(f.first_seen))
    who, where = title_value(actor), title_value(str(f.ip))
    if _is_login(f):
        incident_title = f"Connexion au compte {who} depuis {where}"
    elif key:
        incident_title = f"Clé du compte {who} utilisée depuis {where}"
    else:
        incident_title = f"Activité du compte {who} depuis {where}"
    draft = Draft(incident_title, happened, impact, "Identité concernée", lines)

    level = f.source_severity or "élevé"
    draft.reason(
        R_SOURCE_HIGH,
        f"La source juge l'événement grave : {title}, au niveau de gravité {level}.",
    )
    if key:
        draft.reason(
            "fact:credential",
            f"L'appel est signé avec la clé {key} et non avec une session interactive : une clé "
            "fonctionne pour quiconque la possède, où qu'il soit.",
        )
    secondary_reasons(draft, f, skip=(R_SOURCE_HIGH,))
    draft.reason(
        "fact:severity",
        f"Le niveau {f.severity_label} vient de la gravité donnée par la source : ClearSOC ne "
        f"connaît pas encore les adresses habituelles du compte {actor} pour confirmer ou écarter "
        "l'alerte.",
    )

    draft.step(
        "Confirmer avec le propriétaire du compte",
        f"Demandez à la personne ou à l'équipe responsable du compte {actor} si l'appel "
        f"{when} depuis {f.ip} vient d'elle.",
    )
    if key:
        draft.step(
            "Désactiver la clé",
            f"Si la réponse est non, désactivez {key} immédiatement, puis créez-en une nouvelle "
            "pour les usages légitimes.",
        )
    else:
        draft.step(
            "Couper les sessions",
            f"Si la réponse est non, fermez les sessions du compte {actor}, changez son "
            "mot de passe et "
            "vérifiez son second facteur.",
        )
    draft.step(
        f"Bloquer {f.ip}",
        f"Refusez {f.ip} au pare-feu ou dans les politiques d'accès en attendant la réponse.",
    )
    draft.step(
        "Lister les actions du compte",
        f"Recensez tout ce que le compte {actor} a fait "
        f"{fr.since(f.first_seen, with_day=f.with_day)} : "
        "lectures, créations de comptes ou de clés, changements de droits.",
    )
    return draft.build(NAME)

"""Ressource exposée à Internet (R-PUBLIC-EXPOSURE) : bucket public, port ouvert à tous.

Ce template s'ajoute aux six de la spec : sans lui, deux incidents sur sept de la nuit de démo
(bucket public, pare-feu ouvert) tomberaient sur `generic`.

Requis : la ressource exposée et le constat de la source (titre du finding).
Optionnels : l'auteur du changement, un brute force corrélé sur la même ressource (l'exposition
est déjà visée), une connexion réussie.
"""

from clearsoc_agents.llm.templates import _fr as fr
from clearsoc_agents.llm.templates._common import (
    Draft,
    Rendered,
    level_reason,
    noun_title,
    secondary_reasons,
    sentence,
    title_value,
)
from clearsoc_agents.llm.templates._facts import Facts
from clearsoc_agents.llm.templates._variants import pick
from clearsoc_agents.rules import BRUTEFORCE_THRESHOLD, R_BRUTEFORCE, R_PUBLIC_EXPOSURE
from clearsoc_shared.ocsf import FindingType

NAME = "public_exposure"
REQUIRED = {
    "ressource exposée": lambda f: f.resource is not None,
    "constat de la source": lambda f: f.finding_event(FindingType.PUBLIC_EXPOSURE) is not None,
}
OPTIONAL = ("auteur du changement", "brute force corrélé", "connexion réussie")


def _outside_access(noun: str) -> str:
    """Ce qu'on cherche dans les journaux : des lectures pour un stockage, des connexions pour
    une machine, des accès sinon."""
    if noun == "le bucket":
        return "toute lecture ou écriture"
    if noun in ("l'instance", "la machine", "la base de données"):
        return "toute connexion"
    return "tout accès"


def applies(facts: Facts) -> bool:
    return facts.primary_rule == R_PUBLIC_EXPOSURE


def render(f: Facts) -> Rendered:
    resource = f.resource
    if resource is None:  # requis : `choose` ne l'appelle pas sans
        raise ValueError("ressource requise")
    finding = f.finding_event(FindingType.PUBLIC_EXPOSURE)
    title = f.finding_title or f.trigger_title
    exposed_at = finding.time if finding is not None else f.first_seen
    exposed = fr.agree(resource.feminine, "exposé", "exposée")
    when = fr.since(exposed_at, with_day=f.with_day)
    brute = f.bruteforce_alerts

    opening = pick(
        f.incident_id,
        "exposure.happened",
        [
            f"{fr.capitalize(resource.phrase)} est {exposed} à Internet {when} : la source "
            f"signale {title}.",
            f"{fr.capitalize(when)}, {resource.phrase} est {exposed} publiquement, d'après le "
            f"constat {title}.",
        ],
    )
    by = f"La modification est attribuée à {f.actor}." if f.actor and not brute else None
    tested = None
    if brute and f.bruteforce_ip:
        first_brute = min(a.occurred_at for a in brute)
        delay = first_brute - exposed_at
        lead = (
            f"{fr.duration_words(delay)} plus tard"
            if delay.total_seconds() >= 60
            else "Dans la foulée"
        )
        tested = (
            f"{lead}, {f.bruteforce_ip} a dépassé le seuil de brute force sur la même "
            f"ressource, avec au moins {fr.plural(f.max_failures, 'échec')} d'authentification "
            "en 5 minutes."
        )
    happened = sentence(opening, tested or by)

    if f.auth_success is not None:
        impact = (
            f"L'exposition a déjà servi : une connexion a réussi depuis {f.bruteforce_ip} sur "
            f"{resource.phrase}, qui doit être traitée comme compromise."
        )
    elif brute:
        impact = (
            f"L'exposition est déjà visée : {f.bruteforce_ip} essaie des mots de passe sur "
            f"{resource.phrase}. Tant que l'exposition dure, l'accès repose sur la solidité de "
            "ces mots de passe."
        )
    else:
        impact = pick(
            f.incident_id,
            "exposure.impact",
            [
                f"{fr.capitalize(resource.phrase)} est joignable depuis Internet : toute "
                "personne qui connaît ou devine son adresse peut tenter d'y accéder.",
                f"Tant que l'exposition dure, {resource.phrase} est à la portée de n'importe "
                "quel scanner d'Internet.",
            ],
        )

    lines = [resource.name, f"constat : {title}"]
    if f.actor:
        lines.append(f"modifié par {f.actor} · {fr.timestamp_utc(exposed_at)}")
    else:
        lines.append(f"{exposed} depuis {fr.timestamp_utc(exposed_at)}")
    if brute and f.bruteforce_ip:
        lines.append(f"{f.bruteforce_ip} · au moins {fr.plural(f.max_failures, 'échec')} en 5 min")
    incident_title = f"{noun_title(resource.noun, resource.name)} {exposed} publiquement"
    if brute and f.bruteforce_ip:
        incident_title += f", brute force depuis {title_value(f.bruteforce_ip)}"
    draft = Draft(incident_title, happened, impact, "Ressource exposée", lines)

    draft.reason(
        R_PUBLIC_EXPOSURE,
        pick(
            f.incident_id,
            "exposure.reason",
            [
                f"L'exposition est explicite : la source constate {title} sur "
                f"{resource.phrase}, ce n'est pas une déduction de ClearSOC.",
                f"La configuration rend {resource.phrase} accessible à tout Internet ({title}), "
                "ce qui est rarement voulu hors d'un site public.",
            ],
        ),
    )
    if f.actor and not brute:
        draft.reason(
            "fact:actor",
            f"Le changement est identifié : il vient de {f.actor} "
            f"{fr.moment(exposed_at, with_day=f.with_day)}, ce qui permet de retrouver le "
            "déploiement ou la personne en cause.",
        )
    if brute and f.bruteforce_ip:
        delay = min(a.occurred_at for a in brute) - exposed_at
        draft.reason(
            R_BRUTEFORCE,
            f"L'exposition est déjà visée : {f.bruteforce_ip} a dépassé le seuil de brute "
            f"force ({BRUTEFORCE_THRESHOLD} échecs en 5 minutes) {fr.duration(delay)} après "
            "l'ouverture, sur la même ressource.",
        )
    secondary_reasons(draft, f, skip=(R_PUBLIC_EXPOSURE, R_BRUTEFORCE))
    if f.auth_success is None and brute:
        draft.reason(
            "fact:no-auth-success",
            level_reason(f, f"aucune connexion réussie depuis {f.bruteforce_ip} n'a été remontée"),
        )
    elif f.auth_success is not None:
        draft.reason(
            "fact:auth-success",
            f"Une connexion a réussi depuis {f.bruteforce_ip} "
            f"{fr.moment(f.auth_success.occurred_at, with_day=f.with_day)}, pendant que la "
            "ressource était exposée.",
        )
    else:
        draft.reason(
            "fact:severity",
            level_reason(
                f,
                f"ClearSOC n'a reçu aucun signal d'accès malveillant {fr.to(resource.phrase)}",
            ),
        )

    if resource.noun == "le bucket":
        draft.step(
            "Fermer l'accès public",
            f"Réactivez le blocage de l'accès public sur {resource.name} et retirez toute "
            "règle de la politique du bucket qui autorise tout le monde.",
        )
    else:
        draft.step(
            "Fermer l'accès public",
            f"Restreignez les règles qui ouvrent {resource.phrase} à tout Internet aux seules "
            "adresses qui en ont besoin (réseau interne, VPN).",
        )
    if brute and f.bruteforce_ip:
        draft.step(
            f"Bloquer {f.bruteforce_ip}",
            f"Refusez {f.bruteforce_ip} au pare-feu, puis changez les mots de passe des comptes "
            f"{fr.of(resource.phrase)}.",
        )
    since = fr.since(exposed_at, with_day=f.with_day)
    draft.step(
        f"Auditer les accès {since}",
        f"Parcourez les journaux d'accès {fr.of(resource.phrase)} {since} pour repérer "
        f"{_outside_access(resource.noun)} venant de l'extérieur.",
    )
    author = f" ({f.actor})" if f.actor else ""
    draft.step(
        "Corriger à la source",
        f"Retrouvez le changement qui a ouvert l'accès{author} et corrigez-le là où il est "
        "défini (code d'infrastructure, console), sinon il reviendra au prochain déploiement.",
    )
    if not brute:
        draft.step(
            "Évaluer les données exposées",
            f"Listez ce que contient {resource.phrase} ; s'il s'agit de données personnelles, "
            "prévenez votre DPO.",
        )
    draft.step(
        "Empêcher la récidive",
        "Ajoutez un contrôle qui refuse toute ressource publique avant déploiement (politique "
        "d'organisation ou vérification en CI).",
    )
    return draft.build(NAME)

"""Brute force (R-BRUTEFORCE), et connexion réussie juste après (R-BRUTEFORCE-SUCCESS, critique).

Le nom suit la spec, mais le template couvre tout brute force (SSH, console, base de données) :
il ne nomme un protocole que si la donnée le dit, ce qu'aucun champ OCSF de la Phase 1 ne fait.

Requis : l'adresse d'origine et au moins une alerte de brute force.
Optionnels : cible (ressource, sinon compte essayé), pays, nombre de périodes de 5 minutes au-
dessus du seuil, connexion réussie depuis la même adresse (alerte reliée à l'incident).

Ce qu'on sait, et ce qu'on ne sait pas : chaque alerte porte le plus grand nombre d'échecs vu
sur 5 minutes glissantes. C'est un minimum (« au moins 120 »), jamais un total. L'absence de
connexion réussie est dite comme une observation (« aucune n'a été remontée »), pas comme un
fait établi.
"""

from datetime import datetime, timedelta

from clearsoc_agents.llm.templates import _fr as fr
from clearsoc_agents.llm.templates._common import (
    Draft,
    Rendered,
    level_reason,
    secondary_reasons,
    sentence,
    title_value,
)
from clearsoc_agents.llm.templates._facts import Facts
from clearsoc_agents.llm.templates._variants import pick
from clearsoc_agents.rules import BRUTEFORCE_THRESHOLD, R_BRUTEFORCE, R_BRUTEFORCE_SUCCESS

NAME = "ssh_bruteforce"
REQUIRED = {
    "adresse d'origine": lambda f: f.bruteforce_ip is not None,
    "alerte de brute force": lambda f: bool(f.bruteforce_alerts),
}
OPTIONAL = ("cible", "pays", "périodes au-dessus du seuil", "connexion réussie")


def _span_length(first: datetime, last: datetime) -> str:
    """« 17 minutes » : la durée lue sur l'intervalle affiché (HH:MM), pas celle des secondes."""
    minutes = fr.displayed_span_minutes(first, last)
    if minutes == 0:
        return "moins d'une minute"
    return fr.duration(timedelta(minutes=minutes))


def applies(facts: Facts) -> bool:
    return facts.primary_rule in (R_BRUTEFORCE_SUCCESS, R_BRUTEFORCE)


def render(f: Facts) -> Rendered:
    ip = str(f.bruteforce_ip)
    who = f.phrase_of(ip) or ip
    target = f.bruteforce_target
    on = f" sur {target}" if target else ""
    failures = fr.plural(f.max_failures, "échec")
    windows = len(f.bruteforce_alerts)
    first = min(a.occurred_at for a in f.bruteforce_alerts)
    last = max(a.last_occurred_at for a in f.bruteforce_alerts)
    lasted = last - first
    period = (
        fr.span(first, last, with_day=f.with_day)
        if lasted.total_seconds() >= 60
        else fr.moment(first, with_day=f.with_day)
    )
    # Connexion réussie depuis la même IP : critique si elle suit le brute force dans la fenêtre
    # (R-BRUTEFORCE-SUCCESS), simple fait observé sinon.
    success = f.auth_success
    success_user = f.auth_success_user
    after_bruteforce = R_BRUTEFORCE_SUCCESS in f.rule_ids
    success_at = fr.moment(success.occurred_at, with_day=f.with_day) if success else ""
    on_account = f" sur le compte {success_user}" if success_user else ""

    named = f" ({title_value(f.bruteforce_target_name)})" if f.bruteforce_target_name else ""
    if success is not None:
        title = f"Connexion réussie après brute force depuis {title_value(ip)}{named}"
    else:
        title = f"Brute force depuis {title_value(ip)}{named}"

    opening = pick(
        f.incident_id,
        "bruteforce.happened",
        [
            f"{fr.capitalize(period)}, {who} a enchaîné les échecs d'authentification{on}, avec "
            f"au moins {failures} en 5 minutes.",
            f"L'adresse {who} a tenté de s'authentifier{on} {period} : au moins {failures} en "
            f"5 minutes, pour un seuil d'alerte de {BRUTEFORCE_THRESHOLD}.",
        ],
    )
    if success is not None:
        follow = f"Une connexion a ensuite réussi depuis la même adresse {success_at}{on_account}."
    else:
        follow = "Aucune connexion réussie depuis cette adresse n'a été remontée par vos sources."
    happened = sentence(opening, follow)

    if success is not None:
        account = f"le compte {success_user}" if success_user else "le compte utilisé"
        impact = (
            f"Une connexion a réussi après une série d'échecs : considérez {account} comme "
            "compromis tant que cette connexion n'est pas expliquée."
        )
    else:
        impact = pick(
            f.incident_id,
            "bruteforce.impact",
            [
                "Un compte protégé par un second facteur résiste à cette attaque ; un compte à "
                "mot de passe seul peut céder à la prochaine tentative.",
                "Si l'un des comptes visés a un mot de passe faible ou déjà divulgué ailleurs, "
                "une seule tentative de plus suffit pour entrer.",
            ],
        )

    lines = [who, f"au moins {failures} en 5 min · seuil {BRUTEFORCE_THRESHOLD}"]
    if target:
        lines.append(f"cible : {target}")
    if success is not None:
        lines.append(
            f"connexion réussie : {success_user or 'compte inconnu'} · "
            f"{fr.timestamp_utc(success.occurred_at)}"
        )
    else:
        lines.append("aucune connexion réussie remontée")
    draft = Draft(title, happened, impact, "Activité observée", lines)

    if success is not None and after_bruteforce:
        draft.reason(
            R_BRUTEFORCE_SUCCESS,
            f"Une connexion a réussi depuis {ip} {success_at}{on_account}, alors que la même "
            "adresse venait de dépasser le seuil de brute force : cela peut indiquer qu'un mot "
            "de passe a été trouvé, d'où le niveau Critique.",
        )
    elif success is not None:
        draft.reason(
            "fact:auth-success",
            f"Une connexion a réussi depuis {ip} {success_at}{on_account}, après les échecs : "
            "cela peut indiquer qu'un mot de passe a été trouvé.",
        )
    draft.reason(
        R_BRUTEFORCE,
        pick(
            f.incident_id,
            "bruteforce.reason",
            [
                f"Le volume dépasse l'erreur humaine : au moins {failures} en 5 minutes depuis "
                f"la même adresse, pour un seuil de {BRUTEFORCE_THRESHOLD}.",
                f"Personne ne se trompe {fr.number(f.max_failures)} fois de mot de passe en 5 "
                f"minutes : c'est le rythme d'un outil automatique, bien au-delà du seuil de "
                f"{BRUTEFORCE_THRESHOLD}.",
            ],
        ),
    )
    if windows >= 2:
        draft.reason(
            "fact:repeated",
            f"L'attaque dure : le seuil a été franchi à {fr.number(windows)} reprises en "
            f"{_span_length(first, last)} ({fr.span(first, last, with_day=f.with_day)}). Ce "
            "n'est pas un pic isolé.",
        )
    secondary_reasons(draft, f, skip=(R_BRUTEFORCE_SUCCESS, R_BRUTEFORCE))
    if success is None:
        draft.reason(
            "fact:no-auth-success",
            level_reason(f, f"aucune connexion réussie depuis {ip} n'a été remontée"),
        )
    elif after_bruteforce:
        pass  # le lien et le niveau sont déjà expliqués par la raison de R-BRUTEFORCE-SUCCESS
    else:
        draft.reason(
            "fact:severity",
            f"Le niveau {f.severity_label} vient de la règle de brute force seule : la connexion "
            "n'a pas suivi le seuil dans la fenêtre de 5 minutes, mais elle doit être vérifiée "
            "en premier.",
        )

    protected = target or "le service visé"
    draft.step(
        f"Bloquer {ip}",
        f"Refusez {ip} au pare-feu ou dans les règles d'accès qui protègent {protected}, le "
        "temps de l'enquête.",
    )
    if success is not None:
        account = success_user or "le compte connecté"
        draft.step(
            "Couper la session ouverte",
            f"Fermez les sessions éventuellement encore ouvertes par le compte {account} depuis "
            f"{fr.time_utc(success.occurred_at)}, puis changez son mot de passe et ses clés.",
        )
        draft.step(
            "Examiner l'activité après la connexion",
            f"Listez les commandes, accès et modifications du compte {account} sur {protected} "
            f"{fr.since(success.occurred_at, with_day=f.with_day)}.",
        )
    else:
        draft.step(
            "Vérifier les comptes visés",
            f"Contrôlez que les utilisateurs visés sur {protected} ont un mot de passe "
            "robuste et un "
            "second facteur ; désactivez ceux qui ne servent plus.",
        )
        draft.step(
            "Chercher une connexion réussie",
            f"Recherchez dans les journaux {fr.of(protected)} toute authentification "
            "réussie depuis "
            f"{ip}, {fr.span(first, last, with_day=f.with_day)} et dans les jours précédents.",
        )
    draft.step(
        "Réduire la surface",
        f"{fr.capitalize(protected)} accepte des tentatives venues d'Internet : limitez son "
        "accès aux adresses de confiance (VPN, réseau interne).",
    )
    draft.step(
        "Bloquer automatiquement",
        "Activez un blocage automatique après quelques échecs (fail2ban, verrouillage de compte) "
        "pour arrêter la prochaine vague sans intervention.",
    )
    return draft.build(NAME)

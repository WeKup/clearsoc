"""Secret exposé (R-SECRET-EXPOSED) : une clé, un jeton, une clé privée trouvés en clair.

Requis : un finding de secret et l'endroit où il a été trouvé (ressource ou fichier).
Optionnels : identifiant du secret (toujours affiché masqué), fichier, commit, visibilité du
dépôt, validité vérifiée par la source, usage de la même credential observé dans l'incident.

Le type de secret (clé d'accès d'un cloud, jeton d'un registre de paquets…) et les gestes de
révocation viennent de `clearsoc_shared.credentials`, qui reconnaît le préfixe de
l'identifiant ou le titre du finding.
"""

from datetime import datetime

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
from clearsoc_agents.rules import R_SECRET_EXPOSED

NAME = "exposed_secret"
REQUIRED = {
    "finding de secret": lambda f: f.secret_event is not None,
    "emplacement (ressource ou fichier)": lambda f: f.resource is not None or f.file_path,
}
OPTIONAL = ("identifiant du secret", "fichier", "commit", "visibilité", "validité", "usage")


def applies(facts: Facts) -> bool:
    return facts.primary_rule == R_SECRET_EXPOSED


def _location(f: Facts) -> str:
    """« dans le fichier config/.env du dépôt acme-corp/api-gateway (commit a3f9c1e) »."""
    if f.file_path and f.resource:
        where = f"dans le fichier {f.file_path} {fr.of(f.resource.phrase)}"
    elif f.file_path:
        where = f"dans le fichier {f.file_path}"
    else:
        where = f"dans {f.resource.phrase}" if f.resource else "dans la source"
    return where + (f" (commit {f.commit})" if f.commit else "")


def _in_git(f: Facts) -> bool:
    return f.commit is not None or (f.resource is not None and f.resource.noun == "le dépôt")


def _used_at(f: Facts) -> datetime | None:
    """Heure du premier usage de la MÊME credential (identifiant masqué égal) depuis une adresse,
    relié à l'incident. Sans cette preuve, rien n'est dit de l'usage."""
    if f.exposed_credential is None or f.used_credential != f.exposed_credential or not f.ip:
        return None
    used_at = next((a.occurred_at for a in f.context.others if a.source_ip), None)
    if used_at is None or used_at < f.first_seen:
        return None
    return used_at


def _reads(f: Facts) -> str | None:
    """« 214 lectures en 3 minutes sur le bucket acme-prod-uploads », si l'usage est une lecture
    massive comptée par la source."""
    event = f.exfiltration_event
    target = f.resource_of(event)
    if event is None or target is None or f.activity_count is None:
        return None
    lasted = f" en {fr.duration(f.activity_duration)}" if f.activity_duration is not None else ""
    return f"{fr.plural(f.activity_count, 'lecture')}{lasted} sur {target.phrase}"


def _usage(f: Facts) -> str | None:
    """« Six minutes plus tard, elle a été utilisée depuis 198.51.100.23 (Pays-Bas). »

    Seulement si une alerte de l'incident montre la MÊME credential (identifiant masqué égal)
    utilisée depuis une adresse : sans cette preuve, rien n'est dit de l'usage.
    """
    used_at = _used_at(f)
    if used_at is None:
        return None
    kind = f.credential_kind
    pronoun = "elle" if kind.feminine else "il"
    used = fr.agree(kind.feminine, "utilisé", "utilisée")
    delay = fr.duration_words(used_at - f.first_seen)
    by = f" par le compte {f.actor}" if f.actor else ""
    reads = _reads(f)
    then = f", puis a servi à {reads}" if reads else ""
    return f"{delay} plus tard, {pronoun} a été {used}{by} depuis {f.ip_phrase}{then}."


def render(f: Facts) -> Rendered:
    kind = f.credential_kind
    fem = kind.feminine
    subject = fr.indefinite(kind.label, fem) + (
        f" ({f.exposed_credential})" if f.exposed_credential else ""
    )
    the = fr.definite(kind.label, fem)
    # Après la première mention : « la clé », « le jeton ».
    short = fr.definite(kind.label.split(" ")[0], fem)
    pronoun = "elle" if fem else "il"
    location = _location(f)
    when = fr.moment(f.first_seen, with_day=f.with_day)
    detected = fr.agree(fem, "détecté", "détectée")
    active = fr.agree(fem, "actif", "active")
    revoked = fr.agree(fem, "révoqué", "révoquée")

    opening = pick(
        f.incident_id,
        "secret.happened",
        [
            f"{fr.capitalize(subject)} a été {detected} en clair {location} {when}.",
            f"{fr.capitalize(when)}, {subject} a été {fr.agree(fem, 'repéré', 'repérée')} en "
            f"clair {location}.",
        ],
    )
    status = None
    if f.validity == "active":
        status = f"D'après la source, {pronoun} est toujours {active}."
    elif f.validity == "inactive":
        status = f"D'après la source, {pronoun} n'est plus {active}."
    happened = sentence(opening, _usage(f) or status)
    label = fr.capitalize(kind.label)
    exposed_word = fr.agree(fem, "exposé", "exposée")
    where = f" dans {title_value(f.resource.name)}" if f.resource else ""
    if _used_at(f) is not None:
        title = f"{label} {exposed_word}{where} puis {fr.agree(fem, 'utilisé', 'utilisée')}"
    else:
        title = f"{label} {exposed_word}{where}"

    reach = fr.to(f.resource.phrase) if f.resource else "à ce fichier"
    it = "la" if fem else "le"
    if _used_at(f) is not None:
        impact = (
            f"{fr.capitalize(short)} a déjà servi depuis une adresse externe : "
            f"considérez-{it} comme {fr.agree(fem, 'compromis', 'compromise')} et révoquez-{it} "
            "avant toute autre action."
        )
    elif f.validity == "active" and f.resource and f.resource.visibility == "public":
        impact = (
            f"{fr.capitalize(short)} est valide et lisible par tous : considérez-la comme "
            "compromise et révoquez-la avant toute autre action."
            if fem
            else f"{fr.capitalize(short)} est valide et lisible par tous : considérez-le comme "
            "compromis et révoquez-le avant toute autre action."
        )
    elif f.validity == "active":
        impact = (
            f"{fr.capitalize(short)} est valide : toute personne qui a accès {reach} peut s'en "
            f"servir tant qu'{pronoun} n'est pas {revoked}."
        )
    elif f.validity == "inactive":
        where = "l'historique Git" if _in_git(f) else "la source"
        impact = (
            f"{fr.capitalize(short)} n'est plus {active} : le risque immédiat est faible, mais le "
            f"secret reste lisible dans {where}."
        )
    elif f.resource and f.resource.visibility == "public":
        impact = (
            f"Le dépôt est public : {short} doit être {fr.agree(fem, 'considéré', 'considérée')} "
            f"comme {fr.agree(fem, 'compromis', 'compromise')}, même sans usage observé."
        )
    else:
        impact = (
            f"Toute personne ayant accès {reach} peut réutiliser {short} tant qu'{pronoun} n'est "
            f"pas {revoked}."
        )

    lines = [f"{kind.label} · {f.exposed_credential}" if f.exposed_credential else kind.label]
    if f.resource and f.file_path:
        lines.append(f"{f.resource.name} · {f.file_path}")
    elif f.resource or f.file_path:
        lines.append(f.resource.name if f.resource else str(f.file_path))
    detail = []
    if f.commit:
        detail.append(f"commit {f.commit}")
    if f.resource and f.resource.visibility in ("public", "private"):
        detail.append(f"dépôt {'public' if f.resource.visibility == 'public' else 'privé'}")
    if f.validity:
        # « validité » est féminin : « active », « inactive » quel que soit le secret.
        detail.append(f"validité : {f.validity}")
    if detail:
        lines.append(" · ".join(detail))
    if _used_at(f) is not None:
        used_by = f" · {f.actor}" if f.actor else ""
        lines.append(
            f"utilisée depuis {f.ip}{used_by}" if fem else f"utilisé depuis {f.ip}{used_by}"
        )
    draft = Draft(title, happened, impact, "Secret concerné", lines)

    recognized = fr.agree(fem, "reconnu", "reconnue")
    if _in_git(f):
        draft.reason(
            R_SECRET_EXPOSED,
            pick(
                f.incident_id,
                "secret.reason",
                [
                    f"{fr.capitalize(subject)} est {recognized} en clair {location} : un secret "
                    "poussé dans Git reste lisible dans l'historique, même après sa suppression "
                    "du fichier.",
                    f"Le secret est identifié ({kind.label}) et il est écrit en clair {location}. "
                    "Le retirer du fichier ne suffit pas : l'historique Git en garde une copie.",
                ],
            ),
        )
    else:
        draft.reason(
            R_SECRET_EXPOSED,
            f"{fr.capitalize(subject)} est {recognized} en clair {location} : un secret exposé "
            "doit être révoqué, pas seulement effacé.",
        )
    if f.resource and f.resource.visibility == "public":
        draft.reason(
            "fact:public",
            "Le dépôt est public : n'importe qui peut lire le commit, et des robots parcourent en "
            "continu les nouveaux commits publics à la recherche de clés.",
        )
    elif f.resource and f.resource.visibility == "private":
        draft.reason(
            "fact:private",
            "Le dépôt est privé : l'exposition se limite aux personnes qui y ont accès. Le "
            "niveau reste Critique, car rien ne permet de savoir qui a copié le secret.",
        )
    if f.validity == "active":
        draft.reason(
            "fact:active",
            f"La source a vérifié que {short} est toujours {active} : {pronoun} fonctionne pour "
            f"quiconque l'a {fr.agree(fem, 'copié', 'copiée')}.",
        )
    elif f.validity == "inactive":
        draft.reason(
            "fact:inactive",
            f"La source indique que {short} n'est plus {active} : c'est le cas le plus favorable, "
            "à confirmer auprès de l'émetteur.",
        )
    used_at = _used_at(f)
    if used_at is not None and f.used_credential:
        actor = f" par le compte {f.actor}" if f.actor else ""
        reads = _reads(f)
        then = f", pour {reads}" if reads else ""
        draft.reason(
            "fact:credential",
            f"Le secret a déjà servi : {f.used_credential} a été "
            f"{fr.agree(fem, 'utilisé', 'utilisée')}{actor} depuis {f.ip_phrase} "
            f"{fr.duration(used_at - f.first_seen)} après la détection{then}.",
        )
    secondary_reasons(draft, f, skip=(R_SECRET_EXPOSED,))
    if len(draft.reasons) < 2:
        draft.reason(
            "fact:severity",
            "Un secret exposé est classé Critique dès sa découverte : sa révocation n'attend pas "
            "la preuve d'un usage.",
        )

    cred = f.exposed_credential or the
    since = fr.since(f.first_seen, with_day=f.with_day)
    draft.step(kind.revoke_title, kind.revoke(cred))
    store_away = f.file_path or (f.resource.phrase if f.resource else "le code")
    store = (
        "Stocker le secret hors du dépôt",
        f"Placez la nouvelle valeur dans le gestionnaire de secrets de votre CI ou de votre "
        f"hébergeur, et remplacez-la dans {store_away} par une référence à ce secret.",
    )
    audit = (f"Vérifier l'usage {fr.of(the)}", kind.audit(cred, since))
    reads_event = f.exfiltration_event if used_at is not None else None
    target = f.resource_of(reads_event)
    if target is not None and reads_event is not None:
        draft.step(*audit)
        draft.step(
            "Lister les données lues",
            f"Exportez les journaux d'accès {fr.of(target.phrase)} "
            f"{fr.since(reads_event.time, with_day=f.with_day)} pour savoir exactement ce qui a "
            "été lu avec cette clé, puis repérez les données personnelles concernées.",
        )
        draft.step(*store)
    else:
        draft.step(*store)
        draft.step(*audit)
    if _in_git(f) and f.resource:
        from_commit = f" à partir du commit {f.commit}" if f.commit else ""
        draft.step(
            "Purger l'historique Git",
            f"Retirez le secret de l'historique {fr.of(f.resource.phrase)}{from_commit} avec git "
            "filter-repo, puis demandez à l'équipe de recloner le dépôt.",
        )
        if target is None:
            draft.step(
                "Bloquer la récidive",
                f"Ajoutez une détection de secrets avant chaque push sur {f.resource.name} (hook "
                "pre-commit et protection côté forge) pour refuser ce type de commit.",
            )
    else:
        draft.step(
            "Effacer le secret",
            f"Supprimez le secret {location}, puis vérifiez qu'aucune copie ne subsiste dans les "
            "sauvegardes ou les exports.",
        )
    return draft.build(NAME)

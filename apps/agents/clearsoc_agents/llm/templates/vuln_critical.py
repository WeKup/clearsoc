"""Vulnérabilité d'un composant (R-VULN-CRITICAL, CVSS ≥ 9 ; R-VULN-HIGH, 7 ≤ CVSS < 9).

Requis : une CVE et le composant touché (paquet, sinon ressource).
Optionnels : version installée, version corrigée, manifeste, ressource (dépôt, machine),
présence au catalogue CISA KEV (instantané local, `kev.py`).

« Activement exploitée » n'est écrit que si la CVE figure dans l'instantané KEV. Sinon, le
texte dit qu'elle n'y figure pas, avec la date de l'instantané, et rien de plus.

Deux familles de correctifs : une dépendance déclarée dans un manifeste (on la monte de version
et on régénère le fichier de verrouillage), ou un paquet du système d'une machine (on le met à
jour avec le gestionnaire de paquets et on redémarre le service).
"""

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
from clearsoc_agents.rules import R_VULN_CRITICAL, R_VULN_HIGH

NAME = "vuln_critical"
REQUIRED = {
    "CVE": lambda f: f.cve is not None,
    "composant (paquet ou ressource)": lambda f: f.package is not None or f.resource is not None,
}
OPTIONAL = ("version", "version corrigée", "manifeste", "ressource", "CVSS", "KEV")

_VULN_RULES = frozenset({R_VULN_CRITICAL, R_VULN_HIGH})


def _reachable_where(f: Facts) -> str:
    """Où la faille peut être atteinte : un dépôt ne l'est pas, ce qu'on en construit l'est."""
    if f.resource is None:
        return ""
    if f.resource.noun == "le dépôt":
        return f" dans les services construits depuis {f.resource.phrase}"
    return f" sur {f.resource.phrase}"


def applies(facts: Facts) -> bool:
    return facts.primary_rule in _VULN_RULES


def render(f: Facts) -> Rendered:
    cve = str(f.cve)
    package = f"le paquet {f.package}" if f.package else "le composant"
    component = f.package_phrase or (f.resource.name if f.resource else cve)
    cvss = f" (CVSS {fr.decimal(f.cvss)})" if f.cvss is not None else ""
    where = f.resource.phrase if f.resource and f.package else None
    manifest = f" ({f.file_path})" if f.file_path else ""
    in_repo = f.resource is not None and f.resource.noun == "le dépôt"
    when = fr.moment(f.first_seen, with_day=f.with_day)
    kev = f.kev_entry
    critical = f.primary_rule == R_VULN_CRITICAL

    if where:
        opening = pick(
            f.incident_id,
            "vuln.happened",
            [
                f"{fr.capitalize(where)} utilise {component}{manifest}, vulnérable à {cve}{cvss}.",
                f"La vulnérabilité {cve}{cvss} touche {component}, utilisé par {where}{manifest}.",
            ],
        )
    else:
        opening = f"La version installée de {component} est vulnérable à {cve}{cvss}{manifest}."
    happened = sentence(opening, f"L'alerte a été remontée par la source {f.source_name} {when}.")

    if kev is not None:
        impact = (
            "La faille est exploitée par des attaquants (catalogue CISA KEV) : la mise à jour "
            f"{fr.of(package)} ne doit pas attendre."
        )
    else:
        gravity = "critique" if critical else "élevée"
        if in_repo and f.resource:
            risk = f"de l'usage que fait {f.resource.phrase} {fr.of(package)}"
        elif f.resource:
            risk = f"de ce qui peut atteindre {package} sur {f.resource.phrase}"
        else:
            risk = f"de ce qui peut atteindre {package}"
        impact = (
            f"Faille de gravité {gravity} : le risque réel dépend {risk}. Aucune exploitation "
            "n'est recensée au catalogue CISA KEV."
        )

    in_where = f" dans {title_value(f.resource.name)}" if f.resource and f.package else ""
    if f.package:
        title = f"{cve} : {title_value(f.package)} vulnérable{in_where}"
    else:
        title = f"{cve} sur {title_value(component)}"

    lines = []
    if f.package_phrase:
        lines.append(
            f"{f.package_phrase} → corrigé en {f.fixed_version}"
            if f.fixed_version
            else f"{f.package_phrase} · aucune version corrigée indiquée"
        )
    lines.append(f"{cve} · CVSS {fr.decimal(f.cvss)}" if f.cvss is not None else cve)
    if f.resource and f.file_path:
        lines.append(f"{f.resource.name} · {f.file_path}")
    elif f.resource:
        lines.append(f.resource.name)
    if kev is not None:
        lines.append(f"CISA KEV · ajoutée le {fr.day_year(kev.date_added)}")
    draft = Draft(title, happened, impact, "Composant concerné", lines)

    if f.cvss is not None and critical:
        draft.reason(
            R_VULN_CRITICAL,
            f"Le score CVSS de {cve} atteint {fr.decimal(f.cvss)} sur 10, au sommet de "
            "l'échelle : la faille est grave par nature, avant même de savoir si elle est "
            "atteignable chez vous.",
        )
    elif f.cvss is not None:
        draft.reason(
            R_VULN_HIGH,
            f"Le score CVSS de {cve} est de {fr.decimal(f.cvss)} sur 10, dans la tranche haute "
            "(7 à 9) : une faille sérieuse, sans être du plus haut niveau.",
        )
    if kev is not None:
        ransomware = (
            " Elle est aussi associée à des campagnes de rançongiciel." if kev.ransomware else ""
        )
        draft.reason(
            "fact:kev",
            f"{cve} figure au catalogue CISA des vulnérabilités activement exploitées depuis le "
            f"{fr.day_year(kev.date_added)} : des attaques réelles l'utilisent.{ransomware}",
        )
    else:
        draft.reason(
            "fact:not-kev",
            f"{cve} ne figure pas au catalogue CISA des vulnérabilités exploitées (instantané du "
            f"{fr.day_year(f.kev.released)}) : aucune exploitation n'y est recensée.",
        )
    if f.fixed_version and f.package:
        draft.reason(
            "fact:fix-available",
            f"Une version corrigée existe ({f.package} {f.fixed_version}) : la correction ne "
            "dépend que d'une mise à jour de votre côté.",
        )
    elif f.package:
        draft.reason(
            "fact:no-fix",
            "La source n'indique aucune version corrigée : il faudra réduire l'exposition en "
            "attendant le correctif.",
        )
    secondary_reasons(draft, f, skip=tuple(_VULN_RULES))
    vuln_only = all(a.rule_ids and set(a.rule_ids) <= _VULN_RULES for a in f.alerts)
    if vuln_only:
        draft.reason(
            "fact:severity",
            level_reason(
                f,
                "une vulnérabilité est un risque à corriger, pas une attaque en cours, et "
                "ClearSOC n'a reçu aucun signal d'exploitation sur cette ressource",
            ),
        )

    target = where or "la ressource concernée"
    if f.fixed_version and f.package and f.file_path:
        version_from = f"de {f.package_version} " if f.package_version else ""
        draft.step(
            f"Mettre à jour {f.package}",
            f"Passez {f.package} {version_from}à {f.fixed_version} ou plus récent dans "
            f"{f.file_path}, puis régénérez le fichier de verrouillage des dépendances.",
        )
    elif f.fixed_version and f.package:
        draft.step(
            f"Mettre à jour {f.package}",
            f"Installez {f.package} {f.fixed_version} ou plus récent sur {target} avec le "
            "gestionnaire de paquets du système.",
        )
    else:
        draft.step(
            "Appliquer la mitigation",
            f"Suivez l'avis {cve} : en l'absence de version corrigée, désactivez la "
            f"fonctionnalité vulnérable {fr.of(package)} ou isolez le service.",
        )
    if in_repo and f.resource:
        draft.step(
            "Redéployer",
            f"Reconstruisez et redéployez ce qui est construit depuis {f.resource.name}, puis "
            "vérifiez la version réellement en production.",
        )
    else:
        draft.step(
            "Redémarrer le service",
            f"Après la mise à jour, redémarrez les services qui utilisent {package} sur "
            f"{target}, puis vérifiez la version chargée.",
        )
    if kev is not None:
        scope = (
            f"des services construits à partir {fr.of(f.resource.phrase)}"
            if in_repo and f.resource
            else fr.of(target)
        )
        draft.step(
            "Chercher des traces d'exploitation",
            f"La faille étant activement exploitée, examinez les journaux {scope} sur toute la "
            "période où la version vulnérable était en production.",
        )
    else:
        draft.step(
            "Évaluer l'exposition",
            f"Vérifiez si la partie vulnérable {fr.of(package)} est atteignable depuis Internet"
            f"{_reachable_where(f)}, et notez la conclusion dans l'incident.",
        )
    draft.step(
        "Chercher les autres copies",
        f"Recherchez {component} dans vos autres dépôts, images et machines : la même version "
        "peut être embarquée ailleurs.",
    )
    draft.step(
        "Automatiser les correctifs",
        "Activez les propositions automatiques de mise à jour de sécurité, pour que les "
        "prochaines versions corrigées arrivent sans attendre une alerte.",
    )
    return draft.build(NAME)

"""Types de secrets connus : libellé français et gestes de révocation propres à l'émetteur.

Les templates d'incident (agents) ne connaissent aucun fournisseur. Quand un finding porte sur
un secret, ils demandent ici de quoi il s'agit, à partir de deux données de l'OCSF :
l'identifiant du secret (`finding.credential_uid`, souvent masqué : seul le préfixe compte) et
le titre du finding. Ce module nomme des fournisseurs : il vit dans `clearsoc_shared`, comme
`regions.py` et `redact.py`.

Chaque texte reçoit l'identifiant **déjà masqué** (`AKIA••••MPLE`) : rien ici ne peut afficher
un secret en clair.
"""

import re
from collections.abc import Callable
from dataclasses import dataclass


@dataclass(frozen=True)
class CredentialKind:
    key: str
    # Groupe nominal sans article, et son genre (accords : « détectée », « détecté »).
    label: str
    feminine: bool
    revoke_title: str
    # (identifiant masqué ou « ce secret ») → phrase.
    revoke: Callable[[str], str]
    # (identifiant masqué ou « ce secret », depuis quand) → phrase.
    audit: Callable[[str, str], str]


def _generic_revoke(cred: str) -> str:
    return f"Révoquez {cred} auprès du service qui l'a émis, puis générez-en un nouveau."


def _generic_audit(cred: str, since: str) -> str:
    return (
        f"Cherchez dans les journaux du service émetteur toute utilisation de {cred} {since}, "
        "en particulier depuis des adresses inconnues."
    )


GENERIC = CredentialKind(
    key="secret",
    label="secret",
    feminine=False,
    revoke_title="Révoquer le secret",
    revoke=_generic_revoke,
    audit=_generic_audit,
)

_KINDS: tuple[tuple[re.Pattern[str], re.Pattern[str], CredentialKind], ...] = (
    (
        re.compile(r"^(?:AKIA|ASIA|ABIA|ACCA)"),
        re.compile(r"(?i)\b(aws|amazon)\b.*\b(access key|secret)"),
        CredentialKind(
            key="aws-access-key",
            label="clé d'accès AWS",
            feminine=True,
            revoke_title="Désactiver la clé d'accès",
            revoke=lambda cred: (
                f"Désactivez {cred} dans IAM, créez une nouvelle clé pour le même usage, puis "
                "supprimez l'ancienne une fois le remplacement vérifié."
            ),
            audit=lambda cred, since: (
                f"Listez dans CloudTrail les appels signés avec {cred} {since}, en priorité ceux "
                "qui ne viennent pas de vos adresses habituelles."
            ),
        ),
    ),
    (
        re.compile(r"^(?:gh[pousr]_|github_pat_)"),
        re.compile(r"(?i)\bgithub\b.*\b(token|jeton)"),
        CredentialKind(
            key="github-token",
            label="jeton GitHub",
            feminine=False,
            revoke_title="Révoquer le jeton GitHub",
            revoke=lambda cred: (
                f"Révoquez {cred} dans les paramètres développeur de son propriétaire (ou dans "
                "les jetons de l'organisation), puis remplacez-le par un jeton à portée réduite."
            ),
            audit=lambda cred, since: (
                f"Consultez le journal de sécurité du compte propriétaire de {cred} {since} : "
                "clones, pushs et appels d'API inhabituels."
            ),
        ),
    ),
    (
        re.compile(r"^npm_"),
        re.compile(r"(?i)\bnpm\b"),
        CredentialKind(
            key="npm-token",
            label="jeton npm",
            feminine=False,
            revoke_title="Révoquer le jeton npm",
            revoke=lambda cred: (
                f"Supprimez {cred} sur npmjs.com et créez un jeton limité à la publication des "
                "paquets qui en ont besoin."
            ),
            audit=lambda cred, since: (
                f"Contrôlez les versions publiées par vos paquets {since} : toute version que "
                f"vous n'avez pas publiée vous-même a pu l'être avec {cred}."
            ),
        ),
    ),
    (
        re.compile(r"^xox[abprs]-"),
        re.compile(r"(?i)\bslack\b"),
        CredentialKind(
            key="slack-token",
            label="jeton Slack",
            feminine=False,
            revoke_title="Révoquer le jeton Slack",
            revoke=lambda cred: (
                f"Régénérez {cred} dans la configuration de l'application Slack concernée, puis "
                "mettez à jour les services qui l'utilisent."
            ),
            audit=_generic_audit,
        ),
    ),
    (
        re.compile(r"^[rs]k_live_"),
        re.compile(r"(?i)\bstripe\b"),
        CredentialKind(
            key="stripe-key",
            label="clé secrète Stripe",
            feminine=True,
            revoke_title="Renouveler la clé Stripe",
            revoke=lambda cred: (
                f"Renouvelez {cred} depuis le tableau de bord Stripe (Développeurs, Clés "
                "d'API), puis déployez la nouvelle clé."
            ),
            audit=lambda cred, since: (
                f"Examinez les journaux de requêtes Stripe {since} : remboursements, "
                f"virements et clients créés avec {cred}."
            ),
        ),
    ),
    (
        re.compile(r"^AIza"),
        re.compile(r"(?i)\bgoogle\b.*\bapi key"),
        CredentialKind(
            key="google-api-key",
            label="clé d'API Google",
            feminine=True,
            revoke_title="Renouveler la clé d'API",
            revoke=lambda cred: (
                f"Supprimez {cred} dans la console Google Cloud (API et services, Identifiants) "
                "et créez une clé restreinte aux API et aux origines nécessaires."
            ),
            audit=_generic_audit,
        ),
    ),
    (
        re.compile(r"^-----BEGIN"),
        re.compile(r"(?i)\bprivate key\b|\bclé privée\b"),
        CredentialKind(
            key="private-key",
            label="clé privée",
            feminine=True,
            revoke_title="Remplacer la clé privée",
            revoke=lambda cred: (
                f"Générez une nouvelle paire de clés et retirez la clé publique associée à "
                f"{cred} de tous les serveurs et services qui l'acceptent."
            ),
            audit=_generic_audit,
        ),
    ),
)


def credential_kind(credential_uid: str | None, title: str | None) -> CredentialKind:
    """Le type du secret : d'abord par le préfixe de son identifiant, sinon par le titre."""
    for prefix, _, kind in _KINDS:
        if credential_uid and prefix.search(credential_uid):
            return kind
    for _, wording, kind in _KINDS:
        if title and wording.search(title):
            return kind
    return GENERIC

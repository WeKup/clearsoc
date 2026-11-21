"""Identité d'une credential : un masque pour l'affichage, une empreinte salée pour corréler.

Une clé exposée (GitHub) et la même clé utilisée (CloudTrail, 3.2) doivent former un seul
incident. Le masque `AKIA••••MPLE` ne le permet pas : `AKIA` est un préfixe commun, il ne
reste que 4 caractères discriminants, et deux clés différentes peuvent avoir le même masque.

Donc, AU MOMENT OÙ la valeur complète est lue (réponse de la source, scénario du simulateur),
et AVANT de la masquer :

    identity = protect_credential(valeur_complete, sel_de_l_organisation)

donne `masked` (4 premiers et 4 derniers caractères, pour l'affichage) et `fingerprint`
(`hmac-sha256:` + HMAC-SHA256(sel, valeur), pour la corrélation). Ensuite, seuls ces deux-là
existent : la valeur complète n'est ni stockée, ni journalisée, ni publiée.

Le sel (`organizations.entity_salt`, 0007) est propre à chaque organisation, lisible par le
seul rôle des agents (où tournent les connecteurs et le simulateur), et modifiable par aucun
rôle applicatif. La même clé dans deux organisations donne deux empreintes sans rapport. Le
calcul se fait en Python : aucune requête SQL ne porte la valeur.

Sans valeur complète (source qui ne donne qu'un masque) ou sans sel : le masque seul, et
AUCUNE corrélation pour cette credential.

L'empreinte est la même que celle de `incident_has_credential` (0010) : HMAC-SHA256 du texte
sans espaces autour (`btrim`).
"""

import hashlib
import hmac
import re
from dataclasses import dataclass

from clearsoc_shared.redact import MASK, mask_secret

FINGERPRINT_PREFIX = "hmac-sha256:"
FINGERPRINT_PATTERN = re.compile(r"hmac-sha256:[0-9a-f]{64}")
# En dessous, une valeur n'identifie rien de façon fiable : pas d'empreinte.
MIN_IDENTIFIER_LENGTH = 8
MAX_IDENTIFIER_LENGTH = 4_096
# Une valeur déjà masquée par la source ou par ClearSOC n'est pas la valeur complète.
_MASKED = re.compile(r"\*{3,}|•|\.{3,}|…")


def credential_fingerprint(salt: str, identifier: str) -> str:
    """Empreinte d'un identifiant COMPLET, salée par organisation. Jamais réversible."""
    digest = hmac.new(salt.encode(), identifier.strip().encode(), hashlib.sha256)
    return FINGERPRINT_PREFIX + digest.hexdigest()


def is_complete(value: str) -> bool:
    """La valeur semble-t-elle complète (ni masquée, ni tronquée, ni trop courte) ?"""
    text = value.strip()
    return (
        MIN_IDENTIFIER_LENGTH <= len(text) <= MAX_IDENTIFIER_LENGTH
        and MASK not in text
        and not _MASKED.search(text)
    )


@dataclass(frozen=True)
class CredentialIdentity:
    """Ce qui reste d'une credential après sa lecture. Jamais la valeur elle-même."""

    masked: str
    fingerprint: str | None


def protect_credential(value: str, salt: str | None) -> CredentialIdentity:
    """Masque 4 + 4, et empreinte si la valeur est complète et le sel connu."""
    fingerprint = credential_fingerprint(salt, value) if salt and is_complete(value) else None
    return CredentialIdentity(masked=mask_secret(value), fingerprint=fingerprint)

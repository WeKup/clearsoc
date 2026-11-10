"""Briques des schémas d'entrée : Pydantic strict, champs inconnus refusés, textes bornés.

`StrictModel` : aucune conversion implicite (`"true"` n'est pas un booléen, `1` non plus),
et une clé inconnue donne 422 (pas d'assignation de masse : `organizationId` ou `userId`
dans un corps sont refusés, jamais suivis).

`CleanText` : texte saisi par un humain. Espaces de bord retirés, longueur bornée, et
refus des caractères de contrôle et de mise en forme (NUL, échappements ANSI, retours à
la ligne, marques de direction bidi) : un NUL ferait échouer PostgreSQL, les autres
servent à tromper un affichage ou un log.
"""

import unicodedata
from datetime import UTC, datetime
from typing import Annotated

from pydantic import AfterValidator, BaseModel, ConfigDict, StringConstraints

# Catégories Unicode refusées : contrôle, format (bidi, zéro-largeur), réservés, séparateurs
# de ligne et de paragraphe.
_FORBIDDEN_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


def _printable(value: str) -> str:
    if any(unicodedata.category(c) in _FORBIDDEN_CATEGORIES for c in value):
        raise ValueError("caractère de contrôle ou de mise en forme")
    return value


Name = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=100),
    AfterValidator(_printable),
]
SearchQuery = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=100),
    AfterValidator(_printable),
]


def iso(value: datetime) -> str:
    """Format des dates de l'API : ISO 8601 UTC, à la seconde, avec `Z`."""
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

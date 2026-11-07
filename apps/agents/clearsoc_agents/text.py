"""Bornage des textes venus d'un log, avant stockage ou affichage.

Une valeur lue dans un événement est une donnée hostile. Elle est toujours traitée comme du
texte : jamais passée à `str.format`, à `%`, à un gabarit ni à `eval`. Avant d'être
stockée dans une alerte, elle est :

- débarrassée des caractères de contrôle et des caractères invisibles qui changent l'ordre
  d'affichage (surcharges bidirectionnelles, « Trojan Source ») ou cachent du texte ;
- ramenée à des espaces simples ;
- tronquée à une longueur fixe, avec « … ».
"""

import re

ELLIPSIS = "…"

# Plages de points de code retirées. Écrites en hexadécimal, jamais en caractères : un fichier
# source qui contient lui-même ces caractères est illisible à la relecture (test d'architecture).
_INVISIBLE_RANGES = (
    (0x00, 0x08),  # C0, sauf tabulation et saut de ligne
    (0x0B, 0x1F),
    (0x7F, 0x9F),  # DEL, C1
    (0x200B, 0x200F),  # espaces et jointures de largeur nulle, marques de direction
    (0x2028, 0x2029),  # séparateurs de ligne et de paragraphe
    (0x202A, 0x202E),  # surcharges bidirectionnelles (« Trojan Source »)
    (0x2060, 0x2064),  # gluon, opérateurs invisibles
    (0x2066, 0x2069),  # isolats bidirectionnels
    (0xFEFF, 0xFEFF),  # BOM, espace insécable de largeur nulle
)
_INVISIBLE = re.compile(
    "[" + "".join(f"{re.escape(chr(a))}-{re.escape(chr(b))}" for a, b in _INVISIBLE_RANGES) + "]"
)
_SPACES = re.compile(r"[^\S\n]+")
_NEWLINES = re.compile(r"\s*\n\s*")


def bounded(value: str, limit: int, *, multiline: bool = False) -> str:
    """`value` nettoyée et tronquée à `limit` caractères au plus (« … » compris)."""
    if limit < 1:
        raise ValueError("limite positive attendue")
    text = _INVISIBLE.sub(" ", value)
    if multiline:
        text = _NEWLINES.sub("\n", _SPACES.sub(" ", text.replace("\t", " "))).strip()
    else:
        text = " ".join(text.split())
    if len(text) <= limit:
        return text
    return text[: limit - 1].rstrip() + ELLIPSIS

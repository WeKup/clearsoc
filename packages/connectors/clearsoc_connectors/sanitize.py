"""Outils communs aux connecteurs pour les données reçues d'une source : toutes hostiles.

Extraits du connecteur GitHub (3.1) pour être partagés avec AWS (3.2). Rien ici ne nomme un
fournisseur.

- **Textes** : caractères de contrôle, de format (inversions de sens, « Trojan Source »),
  demi-surrogates, usage privé, non attribués et séparateurs de ligne retirés ; secrets
  reconnus masqués sur le texte ENTIER ; puis troncature (jamais l'inverse : un secret coupé en
  deux échapperait au masquage).
- **Payload conservé** (`trim`) : un élément de l'API réduit aux champs listés dans une
  `Spec`. Une feuille garde un scalaire (texte nettoyé, nombre fini, booléen) ; un objet suit
  sa sous-spec ; une liste `[sous-spec]` garde au plus `MAX_LIST_ITEMS` objets.
- **Valeurs typées** : entier borné (jamais un booléen), date ISO avec fuseau, IP canonique,
  motif exact.
- **JSON strict** : clé dupliquée, `NaN`, `Infinity`, imbrication extrême refusés.
"""

import ipaddress
import json
import math
import re
import unicodedata
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from clearsoc_shared.ocsf import MAX_MESSAGE_LENGTH, MAX_NAME_LENGTH, OcsfEvent, parse_ocsf
from clearsoc_shared.redact import scrub_secrets

MAX_PAYLOAD_STRING = 1_024
MAX_LIST_ITEMS = 16

_HIDDEN_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})
_WHITESPACE = "\t\n\r"


def clean(text: str) -> str:
    """Caractères invisibles ou de contrôle retirés ; tabulations et retours à la ligne → espace."""
    return "".join(
        " " if char in _WHITESPACE else char
        for char in text
        if char in _WHITESPACE or unicodedata.category(char) not in _HIDDEN_CATEGORIES
    )


def truncate(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def safe_text(value: str, limit: int) -> str:
    """Nettoyé, secrets masqués sur le texte entier, puis tronqué."""
    return truncate(scrub_secrets(clean(value)), limit)


def text(value: object, limit: int = MAX_NAME_LENGTH) -> str | None:
    """Un texte affichable sur une ligne, ou None (absent, vide, pas une chaîne)."""
    if not isinstance(value, str):
        return None
    found = " ".join(safe_text(value, MAX_PAYLOAD_STRING * 4).split())
    return truncate(found, limit) if found else None


# --- Payload conservé -----------------------------------------------------------------------

# Feuille (None), objet (Spec) ou liste d'objets ([Spec]).
Spec = Mapping[str, "Spec | Sequence[Spec] | None"]

_DROP = object()


def _scalar(value: object) -> object:
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value if abs(value) < 2**63 else _DROP
    if isinstance(value, float):
        return value if math.isfinite(value) else _DROP
    if isinstance(value, str):
        return safe_text(value, MAX_PAYLOAD_STRING)
    if isinstance(value, datetime):
        return value.astimezone(UTC).isoformat() if value.tzinfo is not None else _DROP
    return _DROP


def trim(value: object, spec: Spec) -> dict[str, Any]:
    """`value` réduit aux champs de `spec`. Une forme inattendue est simplement écartée."""
    if not isinstance(value, Mapping):
        return {}
    kept: dict[str, Any] = {}
    for key, sub in spec.items():
        if key not in value:
            continue
        child = value[key]
        if sub is None:
            scalar = _scalar(child)
            if scalar is not _DROP:
                kept[key] = scalar
        elif isinstance(sub, Mapping):
            if isinstance(child, Mapping):
                kept[key] = trim(child, sub)
        elif isinstance(child, list):
            kept[key] = [trim(item, sub[0]) for item in child[:MAX_LIST_ITEMS]]
    return kept


# --- Valeurs typées ---------------------------------------------------------------------------


def mapping(value: object) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def first(value: object) -> Mapping[str, Any]:
    """Le premier objet d'une liste, sinon un objet vide."""
    return mapping(value[0]) if isinstance(value, list) and value else {}


def as_int(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < 2**53:
        return None
    return value


def iso_time(value: object) -> datetime | None:
    """Une date ISO 8601 AVEC fuseau, en UTC. Sans fuseau : None (date ambiguë)."""
    if not isinstance(value, str) or len(value) > 40:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed.astimezone(UTC) if parsed.tzinfo is not None else None


def ip(value: object) -> str | None:
    if not isinstance(value, str) or len(value) > 45:
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def match(pattern: re.Pattern[str], value: object) -> str | None:
    return value if isinstance(value, str) and pattern.fullmatch(value) else None


def finish_event(data: dict[str, Any]) -> OcsfEvent:
    """Message et titre bornés, puis validation par le schéma OCSF (lève `ValueError`)."""
    data["message"] = truncate(data["message"], MAX_MESSAGE_LENGTH)
    finding = data.get("finding")
    if finding is not None and finding.get("title"):
        finding["title"] = truncate(finding["title"], MAX_NAME_LENGTH)
    return parse_ocsf(data)


# --- JSON strict ------------------------------------------------------------------------------


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("clé dupliquée")
        result[key] = value
    return result


def _reject_constant(name: str) -> object:
    raise ValueError("constante JSON interdite")


def strict_json(raw: str | bytes) -> object:
    """JSON strict. Lève `ValueError` (clé dupliquée, NaN, UTF-8 invalide, imbrication)."""
    try:
        decoded = raw.decode("utf-8") if isinstance(raw, bytes) else raw
        return json.loads(decoded, object_pairs_hook=_unique_keys, parse_constant=_reject_constant)
    except RecursionError:
        raise ValueError("imbrication excessive") from None

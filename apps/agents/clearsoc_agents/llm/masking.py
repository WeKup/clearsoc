"""Masquage avant envoi à un LLM, et réinjection dans sa réponse (spec, 3 bis, garde-fou 5).

Avant l'envoi, chaque adresse IP, adresse e-mail et secret du contexte est remplacé par un jeton
stable : `IP_1`, `EMAIL_1`, `KEY_1`. Le même élément garde le même jeton dans tout le contexte.
Dans la réponse, chaque jeton est remplacé par :

- l'IP ou l'e-mail d'origine ;
- pour un secret, sa forme **masquée** (`AKIA••••MPLE`), jamais sa valeur : la réponse peut
  ainsi nommer la clé sans que le secret revienne en clair.

Un jeton que le masquage n'a pas émis (`KEY_9` inventé par le modèle) rend la réponse invalide :
`unmask` lève `UnknownTokenError`, et le texte `template` prend le relais.

Prêt pour un fournisseur LLM (non implémenté en Phase 1, axe d'amélioration) ; testé dès maintenant.
"""

import ipaddress
import re
from typing import Any

from clearsoc_shared.redact import SECRET_PATTERNS, mask_secret

_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
_IPV6 = re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")
_EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})+")
_TOKEN = re.compile(r"\b(IP|EMAIL|KEY)_(\d{1,4})\b")


class UnknownTokenError(ValueError):
    """La réponse contient un jeton que le masquage n'a pas émis."""


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


class Masker:
    def __init__(self) -> None:
        self._by_value: dict[tuple[str, str], str] = {}
        self._restore: dict[str, str] = {}

    def _token(self, kind: str, value: str, restored: str) -> str:
        key = (kind, value)
        if key not in self._by_value:
            token = f"{kind}_{sum(1 for k, _ in self._by_value if k == kind) + 1}"
            self._by_value[key] = token
            self._restore[token] = restored
        return self._by_value[key]

    def mask(self, text: str) -> str:
        for pattern in SECRET_PATTERNS:
            text = pattern.regex.sub(
                lambda m: self._token("KEY", m.group(0), mask_secret(m.group(0))), text
            )
        text = _EMAIL.sub(lambda m: self._token("EMAIL", m.group(0), m.group(0)), text)
        for regex in (_IPV4, _IPV6):
            text = regex.sub(
                lambda m: (
                    self._token("IP", m.group(0), m.group(0)) if _is_ip(m.group(0)) else m.group(0)
                ),
                text,
            )
        return text

    def mask_data(self, data: Any) -> Any:
        """Masque toutes les chaînes d'une structure JSON (clés comprises)."""
        if isinstance(data, str):
            return self.mask(data)
        if isinstance(data, dict):
            return {self.mask(str(k)): self.mask_data(v) for k, v in data.items()}
        if isinstance(data, list | tuple):
            return [self.mask_data(v) for v in data]
        return data

    def unmask(self, text: str) -> str:
        def restore(match: re.Match[str]) -> str:
            token = match.group(0)
            if token not in self._restore:
                raise UnknownTokenError("jeton inconnu dans la réponse")
            return self._restore[token]

        return _TOKEN.sub(restore, text)

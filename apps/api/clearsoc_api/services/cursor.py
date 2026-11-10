"""Curseurs de pagination : opaques, signés, liés à leur contexte.

Un curseur porte la clé de la dernière ligne vue (par exemple `(created_at, id)`), sérialisée
en JSON puis signée par HMAC-SHA256 tronqué à 128 bits. La signature couvre aussi un
**contexte** qui n'est pas dans le curseur : la liste, l'organisation, le tri et les filtres.
Un curseur inventé, modifié, tronqué, venu d'une autre organisation ou réutilisé avec
d'autres filtres ne se vérifie pas : 400 `invalid_cursor`, sans jamais atteindre le SQL.

La clé n'est jamais concaténée dans une requête : elle sort du curseur sous forme de valeurs
typées (entier, UUID), passées en paramètres liés.
"""

import base64
import binascii
import hmac
import json
from collections.abc import Sequence
from hashlib import sha256

from ..errors import ApiError

MAC_BYTES = 16
MAX_CURSOR_LENGTH = 512
Key = list[int | str]


def invalid_cursor() -> ApiError:
    return ApiError(400, "invalid_cursor")


class CursorCodec:
    def __init__(self, key: bytes) -> None:
        self._key = key

    def _mac(self, context: str, payload: bytes) -> bytes:
        message = context.encode() + b"\x00" + payload
        return hmac.new(self._key, message, sha256).digest()[:MAC_BYTES]

    def encode(self, context: str, key: Sequence[int | str]) -> str:
        payload = json.dumps(list(key), separators=(",", ":")).encode()
        token = payload + self._mac(context, payload)
        return base64.urlsafe_b64encode(token).decode().rstrip("=")

    def decode(self, context: str, cursor: str) -> Key:
        if not 16 <= len(cursor) <= MAX_CURSOR_LENGTH or not cursor.isascii():
            raise invalid_cursor()
        try:
            raw = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4))
        except (binascii.Error, ValueError):
            raise invalid_cursor() from None
        # Un curseur re-encodé doit redonner exactement le même texte (pas de variantes).
        if base64.urlsafe_b64encode(raw).decode().rstrip("=") != cursor:
            raise invalid_cursor()
        payload, mac = raw[:-MAC_BYTES], raw[-MAC_BYTES:]
        if len(payload) < 2 or not hmac.compare_digest(mac, self._mac(context, payload)):
            raise invalid_cursor()
        try:
            key = json.loads(payload)
        except ValueError:
            raise invalid_cursor() from None
        if not isinstance(key, list) or not all(
            isinstance(part, int | str) and not isinstance(part, bool) for part in key
        ):
            raise invalid_cursor()
        return key

"""Chiffrement des credentials des sources (MultiFernet).

Les credentials sont stockées sous forme d'un objet versionné, chiffré d'un bloc :

    {"v": 1, "read": {...}}

`read` contient ce qui sert à lire chez le client (jeton GitHub, clé AWS, secret HMAC du
webhook). La version permet d'ajouter plus tard `"response": {...}` (actions de réponse,
phase 2) sans migration de données.

Rotation de la clé : `ENCRYPTION_KEY` accepte plusieurs clés séparées par des virgules,
la première chiffre, toutes déchiffrent. On ajoute la nouvelle clé en tête, on re-chiffre
(`CredentialCipher.rotate`), puis on retire l'ancienne.

Une erreur ne contient jamais le texte en clair ni le jeton chiffré.
"""

import json
from collections.abc import Sequence
from typing import Any

from cryptography.fernet import Fernet, InvalidToken, MultiFernet

CREDENTIALS_VERSION = 1


class CredentialsError(ValueError):
    """Credentials illisibles (mauvaise clé, jeton altéré) ou de forme inattendue."""


class CredentialCipher:
    def __init__(self, fernet: MultiFernet) -> None:
        self._fernet = fernet

    @classmethod
    def from_keys(cls, keys: Sequence[str]) -> "CredentialCipher":
        if not keys:
            raise CredentialsError("au moins une clé de chiffrement est nécessaire")
        try:
            return cls(MultiFernet([Fernet(key.strip().encode()) for key in keys]))
        except ValueError:
            # Le message de Fernet est générique, mais on ne prend aucun risque : pas de clé.
            raise CredentialsError("clé de chiffrement invalide (format Fernet attendu)") from None

    @classmethod
    def from_setting(cls, value: str) -> "CredentialCipher":
        """`ENCRYPTION_KEY` : une ou plusieurs clés Fernet, séparées par des virgules."""
        return cls.from_keys([key for key in value.split(",") if key.strip()])

    def encrypt_credentials(self, read: dict[str, Any]) -> bytes:
        document = {"v": CREDENTIALS_VERSION, "read": read}
        return self._fernet.encrypt(json.dumps(document, separators=(",", ":")).encode())

    def decrypt_credentials(self, token: bytes) -> dict[str, Any]:
        try:
            document = json.loads(self._fernet.decrypt(token))
        except (InvalidToken, ValueError):
            raise CredentialsError("credentials illisibles") from None
        if (
            not isinstance(document, dict)
            or document.get("v") != CREDENTIALS_VERSION
            or not isinstance(document.get("read"), dict)
        ):
            raise CredentialsError("credentials de forme inattendue")
        return document

    def read_credentials(self, token: bytes) -> dict[str, Any]:
        """La partie `read`, la seule dont les connecteurs ont besoin."""
        read: dict[str, Any] = self.decrypt_credentials(token)["read"]
        return read

    def rotate(self, token: bytes) -> bytes:
        """Re-chiffre avec la première clé (après l'ajout d'une nouvelle clé en tête)."""
        try:
            return self._fernet.rotate(token)
        except InvalidToken:
            raise CredentialsError("credentials illisibles") from None

"""Mots de passe : argon2id, paramètres OWASP au minimum, aucune troncature.

OWASP (Password Storage Cheat Sheet) : argon2id, m = 19 MiB, t = 2, p = 1 au minimum.
argon2 n'a pas de limite de longueur (contrairement à bcrypt et ses 72 octets) : le mot de
passe entier est toujours haché. La longueur est bornée en CARACTÈRES (12 à 128) à
l'inscription et au changement ; à la connexion, on vérifie sans jamais couper.
"""

import secrets
from functools import cache

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

MIN_LENGTH = 12
MAX_LENGTH = 128
# À la connexion : au-delà, refus sans calcul (un mot de passe de 1 Mo coûterait cher).
# Supérieur à MAX_LENGTH pour qu'un ancien mot de passe plus long reste vérifiable.
MAX_LOGIN_LENGTH = 1024

TIME_COST = 2
MEMORY_COST_KIB = 19 * 1024
PARALLELISM = 1


@cache
def _hasher() -> PasswordHasher:
    return PasswordHasher(
        time_cost=TIME_COST,
        memory_cost=MEMORY_COST_KIB,
        parallelism=PARALLELISM,
        hash_len=32,
        salt_len=16,
    )


@cache
def _dummy_hash() -> str:
    """Hachage d'un mot de passe aléatoire, avec les mêmes paramètres : un e-mail inconnu
    coûte exactement une vérification, comme un vrai compte (anti-énumération)."""
    return _hasher().hash(secrets.token_urlsafe(32))


def hash_password(password: str) -> str:
    return _hasher().hash(password)


def verify_password(hashed: str | None, password: str) -> bool:
    """Vrai si `password` correspond. `hashed=None` (compte inconnu) : vérification factice."""
    target = hashed if hashed is not None else _dummy_hash()
    try:
        ok = bool(_hasher().verify(target, password))
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        ok = False
    return ok and hashed is not None


def needs_rehash(hashed: str) -> bool:
    try:
        return _hasher().check_needs_rehash(hashed)
    except InvalidHashError:
        return True


def warm_up() -> None:
    """Calcule le hachage factice au démarrage, pas pendant la première connexion."""
    _dummy_hash()

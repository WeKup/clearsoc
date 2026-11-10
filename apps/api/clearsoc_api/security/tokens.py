"""Jetons : access token JWT (15 min) et refresh token opaque.

- Access : JWT HS256, algorithme FIXÉ à la vérification (jamais lu dans l'en-tête du jeton,
  donc ni `none` ni confusion d'algorithme). Revendications exigées : `sub` (utilisateur),
  `org` (organisation), `sid` (session = famille de refresh), `iat`, `exp`, `iss`, `aud`.
  L'expiration est vérifiée sur l'horloge de l'application (injectée par les tests).
- Refresh : 256 bits aléatoires, encodés en base64url. Seul son SHA-256 est stocké : un jeton
  de cette entropie ne se retrouve pas par force brute, un sel n'apporterait rien.
"""

import base64
import hashlib
import hmac
import secrets
import uuid
from dataclasses import dataclass

import jwt

ALGORITHM = "HS256"
ISSUER = "clearsoc"
AUDIENCE = "clearsoc-api"
_REQUIRED = ("sub", "org", "sid", "iat", "exp", "iss", "aud", "jti")


class InvalidTokenError(Exception):
    pass


@dataclass(frozen=True)
class AccessClaims:
    user_id: uuid.UUID
    organization_id: uuid.UUID
    session_id: uuid.UUID
    expires_at: float


def issue_access_token(
    secret: str,
    *,
    user_id: uuid.UUID,
    organization_id: uuid.UUID,
    session_id: uuid.UUID,
    now: float,
    ttl_seconds: int,
) -> str:
    issued = int(now)
    claims = {
        "sub": str(user_id),
        "org": str(organization_id),
        "sid": str(session_id),
        "iat": issued,
        "exp": issued + ttl_seconds,
        "iss": ISSUER,
        "aud": AUDIENCE,
        "jti": uuid.uuid4().hex,
    }
    return jwt.encode(claims, secret, algorithm=ALGORITHM)


def read_access_token(secret: str, token: str, *, now: float) -> AccessClaims:
    try:
        claims = jwt.decode(
            token,
            secret,
            algorithms=[ALGORITHM],
            audience=AUDIENCE,
            issuer=ISSUER,
            # Dates vérifiées ci-dessous sur l'horloge de l'application.
            options={"require": list(_REQUIRED), "verify_exp": False, "verify_iat": False},
        )
        expires_at = float(claims["exp"])
        issued_at = float(claims["iat"])
        parsed = AccessClaims(
            user_id=uuid.UUID(str(claims["sub"])),
            organization_id=uuid.UUID(str(claims["org"])),
            session_id=uuid.UUID(str(claims["sid"])),
            expires_at=expires_at,
        )
    except (jwt.PyJWTError, ValueError, TypeError, KeyError) as exc:
        raise InvalidTokenError from exc
    # Petite tolérance sur `iat` (horloges de plusieurs instances), aucune sur `exp`.
    if expires_at <= now or issued_at > now + 30:
        raise InvalidTokenError
    return parsed


def new_refresh_token() -> str:
    return secrets.token_urlsafe(32)


def hash_refresh_token(token: str) -> bytes:
    return hashlib.sha256(token.encode()).digest()


def derive_key(secret: str, purpose: str) -> bytes:
    """Clé dérivée du secret principal, propre à un usage (CSRF, empreintes…)."""
    return hmac.new(secret.encode(), f"clearsoc/{purpose}".encode(), hashlib.sha256).digest()


def keyed_digest(key: bytes, value: str) -> str:
    digest = hmac.new(key, value.encode(), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()

"""Réglages de l'authentification, lus et validés au démarrage (`AuthSettings.from_env`).

Le défaut est la configuration de production : cookies `__Host-` / `__Secure-` avec
`Secure`. Le mode `insecure-dev` (HTTP en clair, sans préfixe) n'est accepté que si le front
est servi depuis `localhost` ou `127.0.0.1` : impossible de l'activer par erreur en ligne.
"""

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Literal
from urllib.parse import urlsplit

from .ratelimit import RateLimitRule


class AuthSettingsError(RuntimeError):
    pass


class CookieMode(StrEnum):
    SECURE = "secure"
    INSECURE_DEV = "insecure-dev"


@dataclass(frozen=True)
class LockoutPolicy:
    """Verrouillage progressif après des échecs de connexion.

    Compté sur l'e-mail SAISI (qu'il existe ou non) et sur l'IP. Au seuil, verrou de
    `base_lock_seconds`, puis le double à chaque nouvel échec, jusqu'à `max_lock_seconds`.
    Les échecs sont oubliés après `window_seconds` sans nouvel échec.
    """

    email_threshold: int = 5
    ip_threshold: int = 20
    window_seconds: int = 15 * 60
    base_lock_seconds: int = 60
    max_lock_seconds: int = 15 * 60


@dataclass(frozen=True)
class ApiLimits:
    """Bornes des routes authentifiées (partie B).

    Débit compté PAR UTILISATEUR (pas par IP : derrière un proxy ou un NAT, plusieurs
    personnes partagent une IP). Les écritures ont leur propre limite, plus serrée. La
    taille d'un corps de requête est bornée avant toute lecture (le webhook a la sienne).
    """

    user_reads: RateLimitRule = field(default_factory=lambda: RateLimitRule(600, 60))
    user_writes: RateLimitRule = field(default_factory=lambda: RateLimitRule(120, 60))
    max_body_bytes: int = 64 * 1024


@dataclass(frozen=True)
class StreamSettings:
    """Flux temps réel `GET /stream` (partie C).

    - `heartbeat_seconds` : un commentaire `: ping` quand rien ne se passe (les proxys
      coupent une connexion muette) ; c'est aussi le délai maximal pour constater
      l'expiration du jeton, sa révocation ou le retrait du membre ;
    - `max_connections_per_user` : onglets ouverts en même temps par utilisateur ;
    - `max_replay` : événements rejoués au plus après une reconnexion (`Last-Event-ID`),
      au-delà un `reset` ; `retention` : taille du journal Redis de chaque organisation ;
    - `retry_ms` : délai de reconnexion conseillé au navigateur.
    """

    heartbeat_seconds: float = 15.0
    max_connections_per_user: int = 5
    max_replay: int = 100
    retention: int = 1000
    retry_ms: int = 5000

    def __post_init__(self) -> None:
        if not 0 < self.heartbeat_seconds <= 60:
            raise ValueError("heartbeat_seconds : entre 0 et 60 s")
        if self.max_connections_per_user < 1 or self.max_replay < 0 or self.retention < 1:
            raise ValueError("bornes du flux invalides")

    @property
    def lease_seconds(self) -> float:
        # Place d'une connexion : renouvelée à chaque tour, perdue si l'instance disparaît.
        return 3 * self.heartbeat_seconds + 5


# Nombre maximal de proxys de confiance devant l'API (Next en 3.5, un répartiteur ensuite).
MAX_PROXY_HOPS = 5

_LOCAL_HOSTS = {"localhost", "127.0.0.1", "[::1]", "::1"}


def _check_origin(origin: str) -> str:
    parts = urlsplit(origin)
    if (
        parts.scheme not in ("http", "https")
        or not parts.hostname
        or parts.path not in ("", "/")
        or parts.query
        or parts.fragment
        or parts.username
        or parts.password
        or "*" in origin
    ):
        raise AuthSettingsError("APP_ORIGIN doit être une origine exacte : https://hôte[:port]")
    return f"{parts.scheme}://{parts.netloc}".lower()


@dataclass(frozen=True)
class AuthSettings:
    jwt_secret: str = field(repr=False)
    # Origine exacte du front : CORS et contrôle d'Origin (CSRF).
    app_origin: str
    cookie_mode: CookieMode = CookieMode.SECURE
    access_ttl_seconds: int = 15 * 60
    refresh_ttl_seconds: int = 7 * 24 * 3600
    # Durée de vie maximale d'une session (famille de refresh tokens), rotations comprises.
    session_max_seconds: int = 30 * 24 * 3600
    lockout: LockoutPolicy = field(default_factory=LockoutPolicy)
    # Débit des routes d'authentification, par IP (en plus du verrouillage).
    auth_ip_limit: RateLimitRule = field(default_factory=lambda: RateLimitRule(30, 60))
    # Proxys de confiance devant l'API. 0 (défaut) : X-Forwarded-For est ignoré, l'IP est
    # celle du pair TCP. N : la N-ième adresse en partant de la droite (voir clientip.py).
    trusted_proxy_hops: int = 0

    def __post_init__(self) -> None:
        if len(self.jwt_secret.encode()) < 32 or self.jwt_secret == "change-me":  # noqa: S105
            raise AuthSettingsError("JWT_SECRET doit faire au moins 32 octets aléatoires")
        object.__setattr__(self, "app_origin", _check_origin(self.app_origin))
        if not 0 <= self.trusted_proxy_hops <= MAX_PROXY_HOPS:
            raise AuthSettingsError(f"TRUSTED_PROXY_HOPS : entier de 0 à {MAX_PROXY_HOPS}")
        if self.cookie_mode is CookieMode.INSECURE_DEV:
            host = urlsplit(self.app_origin).hostname
            if host not in _LOCAL_HOSTS:
                raise AuthSettingsError(
                    "AUTH_COOKIE_MODE=insecure-dev est réservé au développement local"
                    " (APP_ORIGIN sur localhost ou 127.0.0.1)"
                )

    @property
    def secure(self) -> bool:
        return self.cookie_mode is CookieMode.SECURE

    @property
    def access_cookie(self) -> str:
        return "__Host-clearsoc_access" if self.secure else "clearsoc_access"

    @property
    def refresh_cookie(self) -> str:
        # Limité au chemin du refresh : `__Host-` exige Path=/, d'où `__Secure-` (D-10).
        return "__Secure-clearsoc_refresh" if self.secure else "clearsoc_refresh"

    @property
    def csrf_cookie(self) -> str:
        return "__Host-clearsoc_csrf" if self.secure else "clearsoc_csrf"

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "AuthSettings":
        env = os.environ if env is None else env
        mode = env.get("AUTH_COOKIE_MODE", "").strip().lower() or CookieMode.SECURE.value
        if mode not in {m.value for m in CookieMode}:
            raise AuthSettingsError("AUTH_COOKIE_MODE : secure (défaut) ou insecure-dev")
        return cls(
            jwt_secret=env.get("JWT_SECRET", ""),
            app_origin=env.get("APP_ORIGIN", ""),
            cookie_mode=CookieMode(mode),
            trusted_proxy_hops=_proxy_hops(env.get("TRUSTED_PROXY_HOPS", "")),
        )


def _proxy_hops(raw: str) -> int:
    if raw == "":
        return 0
    # Chiffres ASCII seulement : ni signe, ni espace, ni « ٣ ».
    if not (raw.isascii() and raw.isdigit()) or int(raw) > MAX_PROXY_HOPS:
        raise AuthSettingsError(f"TRUSTED_PROXY_HOPS : entier de 0 à {MAX_PROXY_HOPS}")
    return int(raw)


SameSite = Literal["lax", "strict"]

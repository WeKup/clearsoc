"""Dépendances communes des routes : utilisateur courant, CSRF, limite de débit.

`current_principal` est la SEULE source de l'organisation d'une requête : elle vient du jeton
d'accès vérifié, jamais d'un paramètre, d'un en-tête ou du corps. Elle vérifie à chaque
requête que la session n'a pas été révoquée et que l'utilisateur est toujours membre de
l'organisation du jeton (un membre retiré perd l'accès sans attendre l'expiration).
"""

import uuid
from collections.abc import Callable, Coroutine
from dataclasses import dataclass
from typing import TYPE_CHECKING, Annotated, Any

from fastapi import Depends, Request
from sqlalchemy import select

from clearsoc_db.models import Membership
from clearsoc_db.tenancy import tenant_session

from .errors import ApiError, invalid_request, unauthorized
from .security import clientip
from .security.csrf import CsrfTokens
from .security.lockout import LoginLockout
from .security.ratelimit import RateLimitRule, SlidingWindowLimiter
from .security.tokens import InvalidTokenError, derive_key, read_access_token
from .services.sessions import is_revoked

if TYPE_CHECKING:
    from .app import ApiDeps


@dataclass(frozen=True)
class AuthServices:
    csrf: CsrfTokens
    lockout: LoginLockout
    limiter: SlidingWindowLimiter
    # Clé des empreintes d'e-mail (verrouillage, journal) : jamais l'e-mail en clair.
    email_key: bytes

    @classmethod
    def build(cls, deps: "ApiDeps") -> "AuthServices":
        return cls(
            csrf=CsrfTokens(deps.auth.jwt_secret),
            lockout=LoginLockout(deps.redis, deps.auth.lockout),
            limiter=SlidingWindowLimiter(deps.redis),
            email_key=derive_key(deps.auth.jwt_secret, "email-fingerprint"),
        )


@dataclass(frozen=True)
class Principal:
    user_id: uuid.UUID
    organization_id: uuid.UUID
    session_id: uuid.UUID
    # Expiration du jeton d'accès (epoch, horloge de l'application) : le flux SSE s'y arrête.
    expires_at: float


def api_deps(request: Request) -> "ApiDeps":
    return request.app.state.deps  # type: ignore[no-any-return]


def auth_services(request: Request) -> AuthServices:
    return request.app.state.auth  # type: ignore[no-any-return]


def client_ip(request: Request) -> str:
    # Pair TCP, ou X-Forwarded-For lu depuis la droite derrière N proxys de confiance
    # (TRUSTED_PROXY_HOPS, défaut 0 : l'en-tête est ignoré).
    return clientip.client_ip(request, api_deps(request).auth.trusted_proxy_hops)


async def current_principal(request: Request) -> Principal:
    deps = api_deps(request)
    token = request.cookies.get(deps.auth.access_cookie)
    if not token:
        raise unauthorized()
    try:
        claims = read_access_token(deps.auth.jwt_secret, token, now=deps.clock())
    except InvalidTokenError:
        raise unauthorized() from None
    if await is_revoked(deps.redis, claims.session_id):
        raise unauthorized()
    if not await is_member(deps, claims.user_id, claims.organization_id):
        raise unauthorized()
    return Principal(claims.user_id, claims.organization_id, claims.session_id, claims.expires_at)


async def is_member(deps: "ApiDeps", user_id: uuid.UUID, organization_id: uuid.UUID) -> bool:
    async with tenant_session(deps.sessions, organization_id, user_id=user_id) as session:
        # Les deux conditions : la RLS laisse aussi voir ses propres appartenances dans
        # d'AUTRES organisations (politique memberships_self, 0009).
        member = (
            await session.execute(
                select(Membership.user_id).where(
                    Membership.user_id == user_id,
                    Membership.organization_id == organization_id,
                )
            )
        ).first()
    return member is not None


async def csrf_protected(
    request: Request, principal: Annotated[Principal, Depends(current_principal)]
) -> Principal:
    """Pour toute route qui modifie quelque chose (en plus du contrôle d'Origin)."""
    deps = api_deps(request)
    if not auth_services(request).csrf.check(request, deps.auth.csrf_cookie, principal.session_id):
        raise ApiError(403, "csrf")
    return principal


async def limit(request: Request, bucket: str, rule: RateLimitRule, key: str) -> None:
    decision = await auth_services(request).limiter.hit(
        [(f"ratelimit:{bucket}:{key}", rule)], now=api_deps(request).clock()
    )
    if not decision.allowed:
        raise ApiError(429, headers={"Retry-After": str(decision.retry_after_seconds)})


async def auth_rate_limit(request: Request) -> None:
    await limit(request, "auth:ip", api_deps(request).auth.auth_ip_limit, client_ip(request))


async def user_rate_limit(
    request: Request, principal: Annotated[Principal, Depends(current_principal)]
) -> None:
    """Débit par utilisateur, après l'authentification (une requête anonyme reçoit 401).

    Lectures et écritures ont chacune leur seau : une rafale de lectures ne bloque pas un
    acquittement, et les écritures sont bornées plus serré.
    """
    limits = api_deps(request).limits
    if request.method in ("GET", "HEAD"):
        await limit(request, "user:read", limits.user_reads, str(principal.user_id))
    else:
        await limit(request, "user:write", limits.user_writes, str(principal.user_id))


def query_whitelist(
    *allowed: str, repeatable: tuple[str, ...] = ()
) -> Callable[[Request], Coroutine[Any, Any, None]]:
    """Refuse tout paramètre de requête hors de la liste, et les doublons d'un paramètre simple.

    Sans cela, `?organization_id=…` serait silencieusement ignoré : le client croirait avoir
    filtré. Un paramètre inconnu est désigné `<inconnu>` (son nom vient du client).
    """
    names = frozenset(allowed) | frozenset(repeatable)

    async def check(request: Request) -> None:
        keys = [key for key, _ in request.query_params.multi_items()]
        if any(key not in names for key in keys):
            raise invalid_request("query.<inconnu>")
        duplicated = {key for key in keys if key not in repeatable and keys.count(key) > 1}
        if duplicated:
            raise invalid_request(*(f"query.{key}" for key in duplicated))

    return check


CurrentPrincipal = Annotated[Principal, Depends(current_principal)]
CsrfPrincipal = Annotated[Principal, Depends(csrf_protected)]

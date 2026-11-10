"""Sessions : familles de refresh tokens, rotation, détection de réutilisation, révocation.

Une famille (`family_id`) = une session ouverte sur un appareil ; c'est aussi le `sid` de
l'access token et la clé du jeton CSRF. Chaque refresh consomme le jeton présenté et en émet
un neuf dans la même famille. Un jeton déjà consommé qui revient signifie qu'une copie
circule : la famille entière est révoquée (le voleur ET l'utilisateur sont déconnectés).

Révoquer une famille coupe aussi ses access tokens en cours : leur `sid` est noté dans Redis
pendant leur durée de vie restante, et la dépendance d'authentification le refuse.
"""

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

import redis.asyncio as aioredis
from sqlalchemy import column, func, insert, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from clearsoc_db.models import Membership, RefreshToken
from clearsoc_db.tenancy import user_session

from ..security.settings import AuthSettings
from ..security.tokens import hash_refresh_token, new_refresh_token

Sessions = async_sessionmaker[AsyncSession]
REVOKED_PREFIX = "auth:revoked-session:"


def _at(ts: float) -> datetime:
    return datetime.fromtimestamp(ts, tz=UTC)


@dataclass(frozen=True)
class IssuedRefresh:
    family_id: uuid.UUID
    token: str


@dataclass(frozen=True)
class RefreshState:
    token_id: uuid.UUID
    family_id: uuid.UUID
    user_id: uuid.UUID
    expires_at: datetime
    family_expires_at: datetime
    used_at: datetime | None
    revoked_at: datetime | None


async def lookup_refresh(sessions: Sessions, token: str) -> RefreshState | None:
    """État d'un refresh token présenté SANS contexte (fonction SECURITY DEFINER, 0009)."""
    found = func.auth_refresh_lookup(hash_refresh_token(token)).table_valued(
        column("token_id"),
        column("family_id"),
        column("user_id"),
        column("expires_at"),
        column("family_expires_at"),
        column("used_at"),
        column("revoked_at"),
    )
    async with sessions() as session, session.begin():
        row = (await session.execute(select(found))).first()
    if row is None:
        return None
    return RefreshState(**row._mapping)


async def default_organization(session: AsyncSession, user_id: uuid.UUID) -> uuid.UUID | None:
    """Organisation de la session : la plus ancienne appartenance (une seule en Phase 1)."""
    return (
        await session.execute(
            select(Membership.organization_id)
            .where(Membership.user_id == user_id)
            .order_by(Membership.created_at, Membership.organization_id)
            .limit(1)
        )
    ).scalar_one_or_none()


async def insert_refresh(
    session: AsyncSession,
    settings: AuthSettings,
    *,
    user_id: uuid.UUID,
    now: float,
    family_id: uuid.UUID | None = None,
    family_expires_at: datetime | None = None,
) -> IssuedRefresh:
    """Émet un refresh token (nouvelle famille si `family_id` est None)."""
    family = family_id or uuid.uuid4()
    family_end = family_expires_at or _at(now + settings.session_max_seconds)
    token = new_refresh_token()
    await session.execute(
        insert(RefreshToken).values(
            id=uuid.uuid4(),
            family_id=family,
            user_id=user_id,
            token_hash=hash_refresh_token(token),
            created_at=_at(now),
            expires_at=min(_at(now + settings.refresh_ttl_seconds), family_end),
            family_expires_at=family_end,
        )
    )
    return IssuedRefresh(family_id=family, token=token)


async def consume_refresh(session: AsyncSession, token_id: uuid.UUID, *, now: float) -> bool:
    """Marque le jeton utilisé. Faux s'il l'était déjà (y compris par une requête concurrente)."""
    consumed = (
        await session.execute(
            update(RefreshToken)
            .where(
                RefreshToken.id == token_id,
                RefreshToken.used_at.is_(None),
                RefreshToken.revoked_at.is_(None),
            )
            .values(used_at=_at(now))
            .returning(RefreshToken.id)
        )
    ).first()
    return consumed is not None


async def revoke_families(
    session: AsyncSession,
    redis: aioredis.Redis,
    settings: AuthSettings,
    *,
    now: float,
    family_ids: list[uuid.UUID] | None = None,
) -> list[uuid.UUID]:
    """Révoque ces familles (toutes celles de l'utilisateur courant si None).

    `session` est une `user_session` : la RLS limite l'opération aux jetons de cet utilisateur.
    Renvoie les familles révoquées ; leurs access tokens sont refusés dès maintenant.
    """
    statement = update(RefreshToken).where(RefreshToken.revoked_at.is_(None))
    if family_ids is not None:
        statement = statement.where(RefreshToken.family_id.in_(family_ids))
    rows = await session.execute(
        statement.values(revoked_at=_at(now)).returning(RefreshToken.family_id)
    )
    revoked = sorted({row.family_id for row in rows} | set(family_ids or []))
    await mark_revoked(redis, settings, revoked)
    return revoked


async def mark_revoked(
    redis: aioredis.Redis, settings: AuthSettings, family_ids: list[uuid.UUID]
) -> None:
    # Un access token vit au plus `access_ttl_seconds` : au-delà, la note est inutile.
    for family in family_ids:
        await redis.set(f"{REVOKED_PREFIX}{family}", "1", ex=settings.access_ttl_seconds + 60)


async def is_revoked(redis: aioredis.Redis, family_id: uuid.UUID) -> bool:
    return bool(await redis.exists(f"{REVOKED_PREFIX}{family_id}"))


async def revoke_after_reuse(
    sessions: Sessions,
    redis: aioredis.Redis,
    settings: AuthSettings,
    state: RefreshState,
    *,
    now: float,
) -> None:
    async with user_session(sessions, state.user_id) as session:
        await revoke_families(session, redis, settings, now=now, family_ids=[state.family_id])


def expired(state: RefreshState, now: float) -> bool:
    current = _at(now)
    return state.expires_at <= current or state.family_expires_at <= current


__all__ = [
    "IssuedRefresh",
    "RefreshState",
    "consume_refresh",
    "default_organization",
    "expired",
    "insert_refresh",
    "is_revoked",
    "lookup_refresh",
    "mark_revoked",
    "revoke_after_reuse",
    "revoke_families",
]

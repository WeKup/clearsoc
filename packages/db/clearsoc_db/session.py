"""Création du moteur SQLAlchemy (asyncpg) et des sessions.

Une session obtenue ici n'est liée à AUCUNE organisation : sur les tables métier, la
RLS ne lui montre rien. Pour lire ou écrire des données d'organisation, passer par
`clearsoc_db.tenancy.tenant_session`.
"""

from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

_SCHEMES = ("postgresql://", "postgres://")


def to_async_url(url: str) -> str:
    """`postgresql://…` → `postgresql+asyncpg://…` (les URL de config restent standard)."""
    for scheme in _SCHEMES:
        if url.startswith(scheme):
            return "postgresql+asyncpg://" + url[len(scheme) :]
    return url


def create_engine(url: str, *, pool_size: int = 5, max_overflow: int = 5) -> AsyncEngine:
    return create_async_engine(
        to_async_url(url),
        pool_size=pool_size,
        max_overflow=max_overflow,
        pool_pre_ping=True,
        # Jamais de SQL ni de paramètres dans les logs : ils contiennent des données clients.
        echo=False,
        hide_parameters=True,
    )


def create_sessionmaker(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(engine, expire_on_commit=False)

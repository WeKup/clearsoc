"""La couche d'accès unique aux données d'une organisation.

Toute lecture ou écriture de données métier passe par `tenant_session(org)` : il ouvre
une transaction et y fixe l'organisation (`app.org_id`, équivalent de SET LOCAL).
Les politiques RLS de PostgreSQL filtrent ensuite chaque requête sur cette valeur :
une requête qui oublie son `WHERE organization_id = …` ne voit quand même que son
organisation, et une session sans organisation ne voit rien.

La valeur est locale à la transaction : rendue au pool, la connexion ne garde aucune
trace de l'organisation précédente.
"""

import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from sqlalchemy import ColumnElement, func, select
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

ORG_SETTING = "app.org_id"
USER_SETTING = "app.user_id"


def current_org_id() -> ColumnElement[uuid.UUID]:
    """L'organisation de la transaction, côté SQL ; NULL si aucune n'est fixée."""
    return func.nullif(func.current_setting(ORG_SETTING, True), "").cast(UUID(as_uuid=True))


@asynccontextmanager
async def tenant_session(
    sessions: async_sessionmaker[AsyncSession],
    organization_id: uuid.UUID,
    *,
    user_id: uuid.UUID | None = None,
) -> AsyncIterator[AsyncSession]:
    """Transaction liée à une organisation : validée à la sortie, annulée sur exception."""
    if not isinstance(organization_id, uuid.UUID):
        raise TypeError("organization_id doit être un UUID")
    async with sessions() as session, session.begin():
        # set_config(…, true) = SET LOCAL, mais avec une valeur passée en paramètre lié.
        await session.execute(select(func.set_config(ORG_SETTING, str(organization_id), True)))
        if user_id is not None:
            await session.execute(select(func.set_config(USER_SETTING, str(user_id), True)))
        yield session


@asynccontextmanager
async def user_session(
    sessions: async_sessionmaker[AsyncSession], user_id: uuid.UUID
) -> AsyncIterator[AsyncSession]:
    """Transaction liée à un utilisateur, sans organisation (inscription, profil).

    Sur `users`, elle ne voit et ne modifie que cet utilisateur ; sur les tables
    d'organisation, elle ne voit rien.
    """
    if not isinstance(user_id, uuid.UUID):
        raise TypeError("user_id doit être un UUID")
    async with sessions() as session, session.begin():
        await session.execute(select(func.set_config(USER_SETTING, str(user_id), True)))
        yield session

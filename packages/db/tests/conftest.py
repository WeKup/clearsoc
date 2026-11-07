"""Base de test migrée, et accès par les vrais rôles de l'application.

Le rôle « clearsoc » du conteneur est superuser : il ne sert qu'aux migrations et aux
vérifications d'administration. Les tests d'isolation passent TOUJOURS par
`clearsoc_app`, exactement comme l'API et les agents.
"""

from collections.abc import AsyncIterator

import asyncpg
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from clearsoc_db.session import create_engine, create_sessionmaker
from infra_types import DatabaseUrls

pytestmark = pytest.mark.docker


@pytest.fixture
async def maintenance_sessions(
    db_urls: DatabaseUrls,
) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    engine = create_engine(db_urls.maintenance, pool_size=2, max_overflow=0)
    yield create_sessionmaker(engine)
    await engine.dispose()


@pytest.fixture
async def admin(db_urls: DatabaseUrls) -> AsyncIterator[asyncpg.Connection]:
    """Connexion superuser, pour les vérifications d'administration uniquement."""
    conn = await asyncpg.connect(db_urls.admin)
    yield conn
    await conn.close()

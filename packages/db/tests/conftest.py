"""Base de test migrée, et accès par les vrais rôles de l'application.

Le rôle « clearsoc » du conteneur est superuser : il ne sert qu'aux migrations, aux
vérifications d'administration et à la préparation des données (`seed_sessions`). Les tests
d'isolation passent TOUJOURS par un rôle réel : `app_sessions` est joué deux fois, avec le
rôle de l'API puis avec celui des agents.
"""

from collections.abc import AsyncIterator

import asyncpg
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from clearsoc_db.roles import AGENTS_ROLE, API_ROLE
from clearsoc_db.session import create_engine, create_sessionmaker
from infra_types import DatabaseUrls

pytestmark = pytest.mark.docker


@pytest.fixture(params=[API_ROLE, AGENTS_ROLE])
def app_role(request: pytest.FixtureRequest) -> str:
    """Le rôle sous test : chaque test qui l'utilise est joué pour l'API et pour les agents."""
    return str(request.param)


@pytest.fixture
async def app_sessions(
    app_role: str, db_urls: DatabaseUrls
) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    engine = create_engine(db_urls.api if app_role == API_ROLE else db_urls.agents)
    yield create_sessionmaker(engine)
    await engine.dispose()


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

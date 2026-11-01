"""Base de test migrée, et accès par les vrais rôles de l'application.

Le rôle « clearsoc » du conteneur est superuser : il ne sert qu'aux migrations et aux
vérifications d'administration. Les tests d'isolation passent TOUJOURS par
`clearsoc_app`, exactement comme l'API et les agents.
"""

import asyncio
from collections.abc import AsyncIterator
from dataclasses import dataclass

import asyncpg
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from clearsoc_db import migrate
from clearsoc_db.roles import APP_ROLE, MAINTENANCE_ROLE, enable_login, role_url
from clearsoc_db.session import create_engine, create_sessionmaker

# Mots de passe de test, propres au conteneur jetable.
APP_PASSWORD = "test-only-app-password-0123456789"  # noqa: S105
MAINTENANCE_PASSWORD = "test-only-maintenance-password-0123"  # noqa: S105

pytestmark = pytest.mark.docker


@dataclass(frozen=True)
class DatabaseUrls:
    admin: str
    app: str
    maintenance: str


@pytest.fixture(scope="session")
def db_urls(postgres_url: str) -> DatabaseUrls:
    migrate.upgrade(postgres_url)

    async def _enable() -> None:
        await enable_login(postgres_url, APP_ROLE, APP_PASSWORD)
        await enable_login(postgres_url, MAINTENANCE_ROLE, MAINTENANCE_PASSWORD)

    asyncio.run(_enable())
    return DatabaseUrls(
        admin=postgres_url,
        app=role_url(postgres_url, APP_ROLE, APP_PASSWORD),
        maintenance=role_url(postgres_url, MAINTENANCE_ROLE, MAINTENANCE_PASSWORD),
    )


@pytest.fixture
async def app_sessions(db_urls: DatabaseUrls) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    """Sessions du rôle applicatif (celui de l'API et des agents)."""
    engine = create_engine(db_urls.app, pool_size=10, max_overflow=10)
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

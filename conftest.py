"""Fixtures partagées par toutes les suites de tests du workspace.

Les tests marqués `docker` utilisent de vrais conteneurs (testcontainers) : la RLS,
les triggers et les Redis Streams ne se testent pas avec des mocks. Si Docker ne
tourne pas, ces tests ÉCHOUENT avec un message clair au lieu d'être ignorés en
silence : un test d'isolation sauté ne doit jamais passer pour un test réussi.
Pour lancer le reste sans Docker, il faut REPETER l'exclusion par défaut de `timing`, `live_*` et
`stack` (un `-m` en ligne de commande remplace celui de `pyproject.toml`) :

    uv run pytest -m "not docker and not timing and not live_github and not live_aws and not stack"
"""

import asyncio
from collections.abc import AsyncIterator, Iterator

import pytest
import redis.asyncio as aioredis
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from clearsoc_db import migrate
from clearsoc_db.roles import AGENTS_ROLE, API_ROLE, MAINTENANCE_ROLE, enable_login, role_url
from clearsoc_db.session import create_engine, create_sessionmaker
from infra_types import DatabaseUrls, RedisTarget

POSTGRES_IMAGE = "pgvector/pgvector:pg16"
REDIS_IMAGE = "redis:7-alpine"
# Identifiants jetables, propres à un conteneur de test qui n'écoute que sur la machine.
TEST_PASSWORD = "test-only-password"  # noqa: S105


def _require_docker() -> None:
    import docker  # dépendance de testcontainers

    try:
        docker.from_env().ping()
    except Exception as exc:  # noqa: BLE001 - n'importe quelle erreur veut dire « pas de Docker »
        pytest.fail(
            "Docker ne répond pas : démarrez Docker Desktop, ou excluez ces tests "
            f'avec -m "not docker". Détail : {exc}',
            pytrace=False,
        )


@pytest.fixture(scope="session")
def postgres_url() -> Iterator[str]:
    """URL d'un Postgres 16 + pgvector jetable, partagé par la session de tests."""
    _require_docker()
    from testcontainers.community.postgres import PostgresContainer

    with PostgresContainer(
        POSTGRES_IMAGE,
        username="clearsoc",
        password=TEST_PASSWORD,
        dbname="clearsoc_test",
        driver=None,
    ) as pg:
        yield pg.get_connection_url()


@pytest.fixture(scope="session")
def redis_target() -> Iterator[RedisTarget]:
    """Redis 7 jetable, avec mot de passe obligatoire (comme en production)."""
    _require_docker()
    from testcontainers.community.redis import RedisContainer

    with RedisContainer(REDIS_IMAGE, password=TEST_PASSWORD) as redis:
        yield RedisTarget(
            host=redis.get_container_host_ip(),
            port=int(redis.get_exposed_port(6379)),
            password=TEST_PASSWORD,
        )


# --- Base migrée et accès par les vrais rôles (partagés par les suites db et queue) ---

# Mots de passe de test, propres au conteneur jetable.
API_PASSWORD = "test-only-api-password-0123456789"  # noqa: S105
AGENTS_PASSWORD = "test-only-agents-password-012345678"  # noqa: S105
MAINTENANCE_PASSWORD = "test-only-maintenance-password-0123"  # noqa: S105


@pytest.fixture(scope="session")
def db_urls(postgres_url: str) -> DatabaseUrls:
    migrate.upgrade(postgres_url)

    async def _enable() -> None:
        await enable_login(postgres_url, API_ROLE, API_PASSWORD)
        await enable_login(postgres_url, AGENTS_ROLE, AGENTS_PASSWORD)
        await enable_login(postgres_url, MAINTENANCE_ROLE, MAINTENANCE_PASSWORD)

    asyncio.run(_enable())
    return DatabaseUrls(
        admin=postgres_url,
        api=role_url(postgres_url, API_ROLE, API_PASSWORD),
        agents=role_url(postgres_url, AGENTS_ROLE, AGENTS_PASSWORD),
        maintenance=role_url(postgres_url, MAINTENANCE_ROLE, MAINTENANCE_PASSWORD),
    )


@pytest.fixture
async def api_sessions(db_urls: DatabaseUrls) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    """Sessions du rôle de l'API (`clearsoc_api`)."""
    engine = create_engine(db_urls.api, pool_size=10, max_overflow=10)
    yield create_sessionmaker(engine)
    await engine.dispose()


@pytest.fixture
async def agent_sessions(
    db_urls: DatabaseUrls,
) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    """Sessions du rôle des agents (`clearsoc_agents`)."""
    engine = create_engine(db_urls.agents, pool_size=10, max_overflow=10)
    yield create_sessionmaker(engine)
    await engine.dispose()


@pytest.fixture
async def seed_sessions(
    db_urls: DatabaseUrls,
) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    """Sessions SUPERUSER, pour PRÉPARER les données d'un test (organisations, sources…).

    Chaque rôle n'a que les droits de son processus : aucun ne peut plus créer seul tout ce
    qu'un test met en place (l'API crée les organisations, les agents les incidents). La
    préparation passe donc par le superuser ; ce qui est vérifié passe TOUJOURS par le rôle
    réel (`api_sessions`, `agent_sessions`).
    """
    engine = create_engine(db_urls.admin, pool_size=5, max_overflow=5)
    yield create_sessionmaker(engine)
    await engine.dispose()


@pytest.fixture
async def redis(redis_target: RedisTarget) -> AsyncIterator[aioredis.Redis]:
    """Client du Redis jetable, vidé avant et après chaque test."""
    client = aioredis.Redis(
        host=redis_target.host,
        port=redis_target.port,
        password=redis_target.password,
        decode_responses=True,
    )
    await client.flushall()
    yield client
    await client.flushall()
    await client.aclose()

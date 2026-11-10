"""Fixtures des agents : vrai Postgres (rôle applicatif, RLS) et vrai Redis."""

from collections.abc import AsyncIterator

import pytest
import redis.asyncio as aioredis
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from agents_support import AnalystRunner, TriageRunner, drain
from clearsoc_agents.analyst import AnalystAgent
from clearsoc_agents.triage import TriageAgent
from clearsoc_db.session import create_engine, create_sessionmaker
from clearsoc_queue.streams import Consumer
from infra_types import DatabaseUrls


@pytest.fixture
def triage(agent_sessions: async_sessionmaker[AsyncSession], redis: aioredis.Redis) -> TriageAgent:
    return TriageAgent(agent_sessions, redis)


@pytest.fixture
async def triage_consumer(triage: TriageAgent, redis: aioredis.Redis) -> Consumer:
    consumer = triage.consumer(redis, "triage-test", min_idle_ms=0)
    await consumer.setup()
    return consumer


@pytest.fixture
def run_triage(triage_consumer: Consumer) -> TriageRunner:
    """Traite tout ce qui est en attente sur `raw_events`. Renvoie le nombre de messages vus."""

    async def run() -> int:
        return await drain(triage_consumer)

    return run


@pytest.fixture
def analyst(
    agent_sessions: async_sessionmaker[AsyncSession], redis: aioredis.Redis
) -> AnalystAgent:
    return AnalystAgent(agent_sessions, redis)


@pytest.fixture
async def analyst_consumer(analyst: AnalystAgent, redis: aioredis.Redis) -> Consumer:
    consumer = analyst.consumer(redis, "analyst-test", min_idle_ms=0)
    await consumer.setup()
    return consumer


@pytest.fixture
def run_analyst(analyst_consumer: Consumer) -> AnalystRunner:
    """Traite tout ce qui est en attente sur `alerts_classified`."""

    async def run() -> int:
        return await drain(analyst_consumer)

    return run


@pytest.fixture
async def admin_sessions(
    db_urls: DatabaseUrls,
) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    """Sessions SUPERUSER : la RLS ne s'applique pas. Sert à prouver que le code filtre aussi
    l'organisation lui-même, sans compter sur la seule base (défense en profondeur)."""
    engine = create_engine(db_urls.admin, pool_size=5, max_overflow=5)
    yield create_sessionmaker(engine)
    await engine.dispose()

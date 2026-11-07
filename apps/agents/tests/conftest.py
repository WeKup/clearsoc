"""Fixtures des agents : vrai Postgres (rôle applicatif, RLS) et vrai Redis."""

import pytest
import redis.asyncio as aioredis
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from agents_support import TriageRunner
from clearsoc_agents.triage import TriageAgent
from clearsoc_queue.streams import Consumer


@pytest.fixture
def triage(app_sessions: async_sessionmaker[AsyncSession], redis: aioredis.Redis) -> TriageAgent:
    return TriageAgent(app_sessions, redis)


@pytest.fixture
async def triage_consumer(triage: TriageAgent, redis: aioredis.Redis) -> Consumer:
    consumer = triage.consumer(redis, "triage-test", min_idle_ms=0)
    await consumer.setup()
    return consumer


@pytest.fixture
def run_triage(triage_consumer: Consumer) -> TriageRunner:
    """Traite tout ce qui est en attente sur `raw_events`. Renvoie le nombre de messages vus."""

    async def drain() -> int:
        total = 0
        while seen := await triage_consumer.poll_once():
            total += seen
        return total

    return drain

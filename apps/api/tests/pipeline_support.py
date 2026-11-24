"""Fait tourner les vrais agents (Triage puis Analyst) sur les flux Redis d'un test (importable)."""

import redis.asyncio as aioredis
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from agents_support import drain
from clearsoc_agents.analyst import AnalystAgent
from clearsoc_agents.triage import TriageAgent


async def run_agents(
    agent_sessions: async_sessionmaker[AsyncSession], redis: aioredis.Redis
) -> None:
    triage = TriageAgent(agent_sessions, redis).consumer(redis, "triage-sim", min_idle_ms=0)
    await triage.setup()
    await drain(triage)
    analyst = AnalystAgent(agent_sessions, redis).consumer(redis, "analyst-sim", min_idle_ms=0)
    await analyst.setup()
    await drain(analyst)

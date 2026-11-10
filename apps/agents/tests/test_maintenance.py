"""Purge périodique : uniquement avec le rôle de maintenance (DATABASE_MAINTENANCE_URL)."""

import asyncio
from collections.abc import AsyncIterator
from datetime import timedelta

import asyncpg
import pytest
import redis.asyncio as aioredis
from cryptography.fernet import Fernet
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from agents_support import create_org_with_source, detection, ingest_event
from clearsoc_agents.maintenance import MaintenanceTask, maintenance_engine
from clearsoc_agents.settings import AgentSettings
from clearsoc_db.models import RawEvent
from clearsoc_db.tenancy import tenant_session
from infra_types import DatabaseUrls

pytestmark = pytest.mark.docker


@pytest.fixture
async def maintenance(db_urls: DatabaseUrls) -> AsyncIterator[MaintenanceTask]:
    settings = AgentSettings(
        database_url=db_urls.agents,
        redis_url="redis://unused",
        encryption_key=Fernet.generate_key().decode(),
        database_maintenance_url=db_urls.maintenance,
    )
    engine = maintenance_engine(settings)
    assert engine is not None
    assert engine.url.username == "clearsoc_maintenance"  # jamais le rôle applicatif
    yield MaintenanceTask.from_engine(engine)
    await engine.dispose()


async def test_purge_removes_only_old_raw_events(
    seed_sessions: async_sessionmaker[AsyncSession],
    agent_sessions: async_sessionmaker[AsyncSession],
    db_urls: DatabaseUrls,
    redis: aioredis.Redis,
    maintenance: MaintenanceTask,
) -> None:
    source = await create_org_with_source(seed_sessions)
    old = await ingest_event(agent_sessions, redis, source, detection())
    await ingest_event(agent_sessions, redis, source, detection())
    # Vieillir un événement de 8 jours : le rôle applicatif ne peut pas modifier raw_events,
    # on passe par l'administrateur du conteneur de test.
    conn = await asyncpg.connect(db_urls.admin)
    try:
        await conn.execute(
            "UPDATE raw_events SET received_at = now() - interval '8 days' WHERE id = $1", old
        )
    finally:
        await conn.close()

    assert await maintenance.run_once() >= 1
    async with tenant_session(agent_sessions, source.organization_id) as session:
        remaining = (await session.execute(select(func.count()).select_from(RawEvent))).scalar()
    assert remaining == 1


async def test_purge_refuses_the_app_role(agent_sessions: async_sessionmaker[AsyncSession]) -> None:
    with pytest.raises(PermissionError):
        await MaintenanceTask(agent_sessions).run_once()


async def test_periodic_task_survives_a_failed_purge_and_stops_on_request(
    agent_sessions: async_sessionmaker[AsyncSession],
) -> None:
    task = MaintenanceTask(agent_sessions, interval=timedelta(milliseconds=20))
    stop = asyncio.Event()
    runner = asyncio.create_task(task.run(stop))
    await asyncio.sleep(0.1)  # plusieurs purges refusées, la tâche tourne toujours
    assert not runner.done()
    stop.set()
    await asyncio.wait_for(runner, timeout=1)

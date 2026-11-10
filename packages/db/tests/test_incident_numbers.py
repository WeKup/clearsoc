"""Numéros d'incident par organisation : inc-1000, inc-1001… sans trou ni doublon (D-5)."""

import asyncio
import uuid

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from clearsoc_db.models import FIRST_INCIDENT_NUMBER, Incident
from clearsoc_db.repositories.incidents import allocate_incident_number
from clearsoc_db.tenancy import tenant_session
from db_factories import NOW, OrgGraph, create_org, seed_org

pytestmark = pytest.mark.docker

Sessions = async_sessionmaker[AsyncSession]


async def _allocate(sessions: Sessions, org_id: uuid.UUID) -> int:
    async with tenant_session(sessions, org_id) as session:
        return await allocate_incident_number(session)


async def test_each_organization_starts_at_1000(
    seed_sessions: Sessions, agent_sessions: Sessions
) -> None:
    a = await create_org(seed_sessions, "num-a")
    b = await create_org(seed_sessions, "num-b")
    assert await _allocate(agent_sessions, a) == FIRST_INCIDENT_NUMBER
    assert await _allocate(agent_sessions, b) == FIRST_INCIDENT_NUMBER
    assert await _allocate(agent_sessions, a) == FIRST_INCIDENT_NUMBER + 1


async def test_concurrent_allocations_are_unique_and_contiguous(
    seed_sessions: Sessions, agent_sessions: Sessions
) -> None:
    org = await create_org(seed_sessions, "num-concurrent")
    count = 30
    numbers = await asyncio.gather(*(_allocate(agent_sessions, org) for _ in range(count)))
    assert sorted(numbers) == list(range(FIRST_INCIDENT_NUMBER, FIRST_INCIDENT_NUMBER + count))


async def test_without_organization_no_number_is_allocated(agent_sessions: Sessions) -> None:
    async with agent_sessions() as session, session.begin():
        with pytest.raises(LookupError):
            await allocate_incident_number(session)


async def test_public_id_is_derived_from_the_number(
    seed_sessions: Sessions, agent_sessions: Sessions
) -> None:
    org: OrgGraph = await seed_org(seed_sessions, "num-public")
    async with tenant_session(agent_sessions, org.org_id) as session:
        number = await allocate_incident_number(session)
        incident = Incident(
            organization_id=org.org_id,
            number=number,
            title="Bucket S3 accessible en lecture publique",
            severity="warning",
            summary_json={},
            reasoning=[],
            playbook_json=[],
            first_seen=NOW,
            last_seen=NOW,
        )
        session.add(incident)
        await session.flush()
        await session.refresh(incident)
    assert incident.public_id == f"inc-{number}"

"""Journal des actions hors incident (`organization_activity`, migration 0010).

Ce que fait un membre sur l'organisation et pas sur un incident : créer une source,
relancer sa synchro, faire tourner le secret d'un webhook, changer ses préférences. Mêmes
garanties que les autres journaux : l'API ne peut qu'y ajouter des lignes de SON
organisation, ne peut ni les relire ni les modifier, et l'horodatage vient de la base.
"""

import uuid

import asyncpg
import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from clearsoc_db.tenancy import tenant_session
from db_factories import create_org

pytestmark = pytest.mark.docker

Sessions = async_sessionmaker[AsyncSession]

INSERT = text(
    "INSERT INTO organization_activity"
    " (id, organization_id, actor_type, actor_id, action, subject_id, metadata)"
    " VALUES (:id, :org, 'user', 'u-1', :action, NULL, '{}'::jsonb)"
)


async def test_api_appends_to_its_own_organization(
    api_sessions: Sessions, seed_sessions: Sessions
) -> None:
    org = await create_org(seed_sessions, "journal-org")
    row_id = uuid.uuid4()
    async with tenant_session(api_sessions, org) as session:
        await session.execute(INSERT, {"id": row_id, "org": org, "action": "source_created"})
    async with seed_sessions() as session:
        stored = (
            await session.execute(
                text("SELECT organization_id, created_at FROM organization_activity WHERE id = :i"),
                {"i": row_id},
            )
        ).one()
    assert stored.organization_id == org
    assert stored.created_at is not None


async def test_api_cannot_write_for_another_organization(
    api_sessions: Sessions, seed_sessions: Sessions
) -> None:
    mine = await create_org(seed_sessions, "journal-mine")
    other = await create_org(seed_sessions, "journal-other")
    async with tenant_session(api_sessions, mine) as session:
        with pytest.raises(DBAPIError, match="row-level security"):
            await session.execute(
                INSERT, {"id": uuid.uuid4(), "org": other, "action": "source_created"}
            )


async def test_api_cannot_read_rewrite_or_date_the_journal(
    api_sessions: Sessions, seed_sessions: Sessions
) -> None:
    org = await create_org(seed_sessions, "journal-ro")
    for sql in (
        "SELECT count(*) FROM organization_activity",
        "UPDATE organization_activity SET action = 'source_created'",
        "DELETE FROM organization_activity",
        "INSERT INTO organization_activity (id, organization_id, actor_type, action, created_at)"
        f" VALUES (gen_random_uuid(), '{org}', 'user', 'source_created', now())",
    ):
        async with tenant_session(api_sessions, org) as session:
            with pytest.raises(DBAPIError, match="permission denied"):
                await session.execute(text(sql))


async def test_agents_have_no_access(agent_sessions: Sessions, seed_sessions: Sessions) -> None:
    org = await create_org(seed_sessions, "journal-agents")
    async with tenant_session(agent_sessions, org) as session:
        with pytest.raises(DBAPIError, match="permission denied"):
            await session.execute(INSERT, {"id": uuid.uuid4(), "org": org, "action": "x"})


async def test_unknown_action_is_refused(api_sessions: Sessions, seed_sessions: Sessions) -> None:
    org = await create_org(seed_sessions, "journal-enum")
    async with tenant_session(api_sessions, org) as session:
        with pytest.raises(DBAPIError, match="check constraint"):
            await session.execute(INSERT, {"id": uuid.uuid4(), "org": org, "action": "dropped"})


async def test_even_a_superuser_cannot_rewrite_it(
    admin: asyncpg.Connection, seed_sessions: Sessions, api_sessions: Sessions
) -> None:
    org = await create_org(seed_sessions, "journal-admin")
    async with tenant_session(api_sessions, org) as session:
        await session.execute(INSERT, {"id": uuid.uuid4(), "org": org, "action": "source_created"})
    for sql in (
        "UPDATE organization_activity SET actor_id = 'someone-else'",
        "DELETE FROM organization_activity",
        "TRUNCATE organization_activity",
    ):
        with pytest.raises(asyncpg.RaiseError, match="append-only"):
            await admin.execute(sql)

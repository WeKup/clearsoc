"""`poller_list_sources` : la seule liste multi-organisations, réduite à des identifiants."""

import uuid

import asyncpg
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from clearsoc_db.models import Organization, Source
from clearsoc_db.repositories.sources import list_pollable_sources
from clearsoc_db.roles import AGENTS_ROLE, API_ROLE, POLLER_ROLE
from clearsoc_db.tenancy import tenant_session

pytestmark = pytest.mark.docker
Sessions = async_sessionmaker[AsyncSession]


async def _source(sessions: Sessions, **values: object) -> Source:
    org_id = uuid.uuid4()
    source = Source(
        id=uuid.uuid4(), organization_id=org_id, service="github", name="n", account="a", **values
    )
    async with tenant_session(sessions, org_id) as session:
        session.add(Organization(id=org_id, name="o"))
        await session.flush()
        session.add(source)
    return source


async def test_lists_only_identifiers_of_active_real_sources(
    seed_sessions: Sessions, agent_sessions: Sessions
) -> None:
    active = await _source(seed_sessions)
    disabled = await _source(seed_sessions, enabled=False)
    demo = await _source(seed_sessions, is_demo=True)
    async with agent_sessions() as session, session.begin():
        listed = await list_pollable_sources(session)
        # Les sources restent invisibles en lecture directe dans la même session.
        assert (await session.execute(select(Source))).first() is None
    ids = {(s.organization_id, s.source_id) for s in listed}
    assert (active.organization_id, active.id) in ids
    assert (disabled.organization_id, disabled.id) not in ids
    assert (demo.organization_id, demo.id) not in ids


async def test_list_function_is_hardened(admin: asyncpg.Connection) -> None:
    fn = await admin.fetchrow(
        """
        SELECT p.prosecdef, p.proconfig, pg_get_userbyid(p.proowner) AS owner,
               has_function_privilege('public', p.oid, 'EXECUTE') AS public_exec,
               has_function_privilege($1, p.oid, 'EXECUTE') AS app_exec,
               has_function_privilege($2, p.oid, 'EXECUTE') AS api_exec
        FROM pg_proc p WHERE p.proname = 'poller_list_sources'
        """,
        AGENTS_ROLE,
        API_ROLE,
    )
    assert fn["prosecdef"] is True
    assert fn["proconfig"] == ["search_path=pg_catalog, pg_temp"]
    assert fn["owner"] == POLLER_ROLE
    assert fn["public_exec"] is False
    assert fn["app_exec"] is True
    # L'API ne peut pas lister les sources de toutes les organisations (limite fermée en 2.8).
    assert fn["api_exec"] is False

    columns = await admin.fetch(
        """
        SELECT a.attname FROM pg_proc p, unnest(p.proargnames, p.proargmodes) AS a(attname, mode)
        WHERE p.proname = 'poller_list_sources' AND a.mode = 't'
        """
    )
    assert [c["attname"] for c in columns] == ["organization_id", "source_id"]

    owner = await admin.fetchrow(
        "SELECT rolcanlogin, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = $1", POLLER_ROLE
    )
    assert dict(owner) == {"rolcanlogin": False, "rolsuper": False, "rolbypassrls": False}
    readable = await admin.fetch(
        """
        SELECT table_name, column_name FROM information_schema.column_privileges
        WHERE grantee = $1 AND privilege_type = 'SELECT' ORDER BY column_name
        """,
        POLLER_ROLE,
    )
    # Ni credentials, ni nom, ni service : rien d'autre que ce qui sert à filtrer et identifier.
    assert [(r["table_name"], r["column_name"]) for r in readable] == [
        ("sources", "enabled"),
        ("sources", "id"),
        ("sources", "is_demo"),
        ("sources", "organization_id"),
    ]
    other_tables = await admin.fetchval(
        "SELECT count(*) FROM information_schema.table_privileges WHERE grantee = $1", POLLER_ROLE
    )
    assert other_tables == 0

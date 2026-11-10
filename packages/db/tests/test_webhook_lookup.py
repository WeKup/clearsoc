"""`webhook_find_source` : seule lecture d'une source sans organisation, réduite au minimum."""

import uuid

import asyncpg
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from clearsoc_db.models import Organization, Source
from clearsoc_db.repositories.sources import find_webhook_source
from clearsoc_db.roles import API_ROLE, INGEST_ROLE
from clearsoc_db.tenancy import tenant_session

pytestmark = pytest.mark.docker
Sessions = async_sessionmaker[AsyncSession]


async def _source(sessions: Sessions, *, service: str = "webhook", **values: object) -> Source:
    org_id = uuid.uuid4()
    source = Source(
        id=uuid.uuid4(),
        organization_id=org_id,
        service=service,
        name="n",
        account="a",
        **{"credentials_encrypted": b"chiffre", **values},
    )
    async with tenant_session(sessions, org_id) as session:
        session.add(Organization(id=org_id, name="o"))
        await session.flush()
        session.add(source)
    return source


async def _lookup(sessions: Sessions, source_id: uuid.UUID) -> object:
    async with sessions() as session, session.begin():
        return await find_webhook_source(session, source_id)


async def test_finds_an_active_webhook_source_without_any_context(
    seed_sessions: Sessions, api_sessions: Sessions
) -> None:
    source = await _source(seed_sessions)
    async with api_sessions() as session, session.begin():
        found = await find_webhook_source(session, source.id)
        # La table reste invisible en lecture directe dans la même session.
        assert (await session.execute(select(Source.id))).first() is None
    assert found is not None
    assert found.organization_id == source.organization_id
    assert found.credentials_encrypted == b"chiffre"
    assert "chiffre" not in repr(found)


@pytest.mark.parametrize(
    "values",
    [
        {"service": "github"},
        {"service": "aws"},
        {"enabled": False},
        {"credentials_encrypted": None},
    ],
)
async def test_other_sources_are_invisible(
    seed_sessions: Sessions, api_sessions: Sessions, values: dict[str, object]
) -> None:
    source = await _source(seed_sessions, **values)  # type: ignore[arg-type]
    assert await _lookup(api_sessions, source.id) is None


async def test_unknown_id_gives_nothing(api_sessions: Sessions) -> None:
    assert await _lookup(api_sessions, uuid.uuid4()) is None


async def test_lookup_function_is_hardened(admin: asyncpg.Connection) -> None:
    fn = await admin.fetchrow(
        """
        SELECT p.prosecdef, p.proconfig, pg_get_userbyid(p.proowner) AS owner,
               has_function_privilege('public', p.oid, 'EXECUTE') AS public_exec,
               has_function_privilege($1, p.oid, 'EXECUTE') AS app_exec
        FROM pg_proc p WHERE p.proname = 'webhook_find_source'
        """,
        API_ROLE,
    )
    assert fn["prosecdef"] is True
    assert fn["proconfig"] == ["search_path=pg_catalog, pg_temp"]
    assert fn["owner"] == INGEST_ROLE
    assert fn["public_exec"] is False
    assert fn["app_exec"] is True

    columns = await admin.fetch(
        """
        SELECT a.attname FROM pg_proc p, unnest(p.proargnames, p.proargmodes) AS a(attname, mode)
        WHERE p.proname = 'webhook_find_source' AND a.mode = 't'
        """
    )
    assert [c["attname"] for c in columns] == ["organization_id", "credentials_encrypted"]

    owner = await admin.fetchrow(
        "SELECT rolcanlogin, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = $1", INGEST_ROLE
    )
    assert dict(owner) == {"rolcanlogin": False, "rolsuper": False, "rolbypassrls": False}
    readable = await admin.fetch(
        """
        SELECT table_name, column_name FROM information_schema.column_privileges
        WHERE grantee = $1 AND privilege_type = 'SELECT' ORDER BY column_name
        """,
        INGEST_ROLE,
    )
    assert [(r["table_name"], r["column_name"]) for r in readable] == [
        ("sources", "credentials_encrypted"),
        ("sources", "enabled"),
        ("sources", "id"),
        ("sources", "organization_id"),
        ("sources", "service"),
    ]
    other_tables = await admin.fetchval(
        "SELECT count(*) FROM information_schema.table_privileges WHERE grantee = $1", INGEST_ROLE
    )
    assert other_tables == 0

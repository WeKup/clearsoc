"""Journal `incident_activity` : append-only, chaîné, horodaté par la base (D-22, D-23)."""

import asyncio

import asyncpg
import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from clearsoc_db.audit import ChainBreak, verify_activity_journal
from clearsoc_db.tenancy import tenant_session
from db_factories import OrgGraph, add_activity, seed_org

pytestmark = pytest.mark.docker

Sessions = async_sessionmaker[AsyncSession]


@pytest.fixture
async def org(seed_sessions: Sessions) -> OrgGraph:
    return await seed_org(seed_sessions, "journal")


async def test_database_fills_sequence_time_and_hashes(
    app_sessions: Sessions, org: OrgGraph
) -> None:
    first = await add_activity(app_sessions, org, action="created")
    second = await add_activity(app_sessions, org, action="acknowledged")

    assert second.seq > first.seq
    assert first.prev_hash is None
    assert second.prev_hash == first.row_hash
    assert len(first.row_hash) == 32  # SHA-256
    assert first.created_at <= second.created_at
    assert first.is_demo is False


async def test_demo_incidents_have_their_own_chain(app_sessions: Sessions, org: OrgGraph) -> None:
    live = await add_activity(app_sessions, org, action="created")
    demo = await add_activity(app_sessions, org, action="created", demo=True)
    assert demo.is_demo is True
    # Premier maillon de la chaîne démo : il ne dépend pas de la chaîne réelle.
    assert demo.prev_hash is None
    assert live.prev_hash is None


async def test_application_cannot_update_or_delete(app_sessions: Sessions, org: OrgGraph) -> None:
    await add_activity(app_sessions, org)
    async with tenant_session(app_sessions, org.org_id) as session:
        for sql in (
            "UPDATE incident_activity SET action = 'resolved'",
            "DELETE FROM incident_activity",
        ):
            with pytest.raises(DBAPIError, match="permission denied"):
                async with session.begin_nested():
                    await session.execute(text(sql))


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE incident_activity SET action = 'resolved' WHERE organization_id = $1",
        "DELETE FROM incident_activity WHERE organization_id = $1",
    ],
)
async def test_trigger_refuses_rewrites_even_from_a_superuser_while_active(
    admin: asyncpg.Connection, app_sessions: Sessions, org: OrgGraph, sql: str
) -> None:
    await add_activity(app_sessions, org)
    with pytest.raises(asyncpg.RaiseError, match="append-only"):
        await admin.execute(sql, org.org_id)


async def test_truncate_is_refused(admin: asyncpg.Connection) -> None:
    with pytest.raises(asyncpg.RaiseError, match="append-only"):
        await admin.execute("TRUNCATE incident_activity CASCADE")


async def test_maintenance_can_purge_a_demo_chain(
    app_sessions: Sessions, maintenance_sessions: Sessions, org: OrgGraph
) -> None:
    await add_activity(app_sessions, org, demo=True)
    async with maintenance_sessions() as session, session.begin():
        result = await session.execute(
            text("DELETE FROM incident_activity WHERE organization_id = :o AND is_demo"),
            {"o": org.org_id},
        )
    assert result.rowcount == 1  # type: ignore[attr-defined]


async def test_maintenance_cannot_delete_the_live_chain(
    app_sessions: Sessions, maintenance_sessions: Sessions, org: OrgGraph
) -> None:
    await add_activity(app_sessions, org)
    async with maintenance_sessions() as session, session.begin():
        result = await session.execute(
            text("DELETE FROM incident_activity WHERE organization_id = :o"), {"o": org.org_id}
        )
    # La RLS ne lui montre que la chaîne démo : la ligne réelle est hors d'atteinte.
    assert result.rowcount == 0  # type: ignore[attr-defined]
    async with tenant_session(app_sessions, org.org_id) as session:
        assert await verify_activity_journal(session) == []
        count = await session.execute(text("SELECT count(*) FROM incident_activity"))
        assert count.scalar_one() == 1


async def _as_superuser_without_triggers(admin: asyncpg.Connection, sql: str, seq: int) -> None:
    """Ce que seul un superuser peut faire : désactiver les triggers et réécrire l'historique."""
    async with admin.transaction():
        await admin.execute("ALTER TABLE incident_activity DISABLE TRIGGER USER")
        await admin.execute(sql, seq)
        await admin.execute("ALTER TABLE incident_activity ENABLE TRIGGER USER")


async def test_verification_localizes_a_modified_row(
    admin: asyncpg.Connection, app_sessions: Sessions, org: OrgGraph
) -> None:
    rows = [await add_activity(app_sessions, org, metadata={"step": i}) for i in range(5)]
    await add_activity(app_sessions, org, demo=True)
    async with tenant_session(app_sessions, org.org_id) as session:
        assert await verify_activity_journal(session) == []

    tampered = rows[2]
    await _as_superuser_without_triggers(
        admin,
        "UPDATE incident_activity SET metadata = '{\"step\": 99}' WHERE seq = $1",
        tampered.seq,
    )

    async with tenant_session(app_sessions, org.org_id) as session:
        breaks = await verify_activity_journal(session)
    # Une seule rupture, exactement sur la ligne modifiée ; la chaîne démo reste intacte.
    assert breaks == [
        ChainBreak(seq=tampered.seq, is_demo=False, incident_id=org.incident_id, problem="content")
    ]


async def test_verification_localizes_a_deleted_row(
    admin: asyncpg.Connection, app_sessions: Sessions, org: OrgGraph
) -> None:
    rows = [await add_activity(app_sessions, org, metadata={"step": i}) for i in range(5)]
    await _as_superuser_without_triggers(
        admin, "DELETE FROM incident_activity WHERE seq = $1", rows[1].seq
    )
    async with tenant_session(app_sessions, org.org_id) as session:
        breaks = await verify_activity_journal(session)
    # La ligne suivante pointe vers un maillon qui n'existe plus.
    assert breaks == [
        ChainBreak(seq=rows[2].seq, is_demo=False, incident_id=org.incident_id, problem="link")
    ]


async def test_concurrent_writes_do_not_fork_the_chain(
    app_sessions: Sessions, org: OrgGraph
) -> None:
    """Sans verrou par organisation, deux insertions simultanées reprendraient le même maillon."""
    writes = 40
    await asyncio.gather(
        *(add_activity(app_sessions, org, metadata={"n": i}) for i in range(writes))
    )
    async with tenant_session(app_sessions, org.org_id) as session:
        assert await verify_activity_journal(session) == []
        rows = (
            await session.execute(
                text(
                    "SELECT prev_hash FROM incident_activity"
                    " WHERE organization_id = :o AND NOT is_demo ORDER BY seq"
                ),
                {"o": org.org_id},
            )
        ).all()
    prev_hashes = [r[0] for r in rows]
    assert len(prev_hashes) == writes
    # Une bifurcation = deux lignes qui partent du même maillon.
    assert len(set(prev_hashes)) == writes

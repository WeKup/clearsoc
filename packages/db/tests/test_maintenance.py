"""Purge des événements bruts (7 jours) et limites du rôle de maintenance (D-22)."""

from datetime import UTC, datetime, timedelta

import asyncpg
import pytest
from sqlalchemy import delete, select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from clearsoc_db.maintenance import RAW_EVENTS_RETENTION, purge_raw_events
from clearsoc_db.models import Alert, Incident, RawEvent, Source
from clearsoc_db.roles import MAINTENANCE_ROLE
from clearsoc_db.tenancy import tenant_session
from db_factories import OrgGraph, insert_row, row_values, seed_org

pytestmark = pytest.mark.docker

Sessions = async_sessionmaker[AsyncSession]


async def _age_raw_event(sessions: Sessions, org: OrgGraph, days: int) -> None:
    """Vieillit l'événement brut de l'organisation (le rôle applicatif n'en a pas le droit)."""
    async with sessions() as session, session.begin():
        await session.execute(
            update(RawEvent)
            .where(RawEvent.id == org.raw_event_id)
            .values(received_at=datetime.now(UTC) - timedelta(days=days))
        )


async def test_retention_is_seven_days() -> None:
    assert timedelta(days=7) == RAW_EVENTS_RETENTION


async def test_purge_removes_old_events_in_every_organization(
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    maintenance_sessions: Sessions,
    db_urls: object,
) -> None:
    a = await seed_org(seed_sessions, "purge-a")
    b = await seed_org(seed_sessions, "purge-b")
    # Un événement récent dans A, qui doit survivre.
    async with tenant_session(agent_sessions, a.org_id) as session:
        await insert_row(session, "raw_events", row_values("raw_events", a))

    # Le rôle applicatif n'a pas UPDATE sur raw_events : on vieillit via un rôle d'admin.
    from clearsoc_db.session import create_engine, create_sessionmaker

    admin_engine = create_engine(db_urls.admin)  # type: ignore[attr-defined]
    try:
        admin_sessions = create_sessionmaker(admin_engine)
        await _age_raw_event(admin_sessions, a, days=8)
        await _age_raw_event(admin_sessions, b, days=30)
    finally:
        await admin_engine.dispose()

    purged = await purge_raw_events(maintenance_sessions)
    assert purged >= 2

    for org, expected_left in ((a, 1), (b, 0)):
        async with tenant_session(agent_sessions, org.org_id) as session:
            left = (await session.execute(select(RawEvent.id))).scalars().all()
            assert len(left) == expected_left
            # L'alerte survit à la purge de son événement brut : seul le lien disparaît.
            alert = (
                await session.execute(select(Alert).where(Alert.id == org.alert_id))
            ).scalar_one()
            assert alert.raw_event_id is None


# --- Le rôle de maintenance est bridé par la base, pas seulement par le code ---------------


async def test_maintenance_role_privileges_are_minimal(admin: asyncpg.Connection) -> None:
    role = await admin.fetchrow(
        "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = $1", MAINTENANCE_ROLE
    )
    assert dict(role) == {"rolsuper": False, "rolbypassrls": False}
    granted = await admin.fetch(
        """
        SELECT table_name, privilege_type FROM information_schema.role_table_grants
        WHERE grantee = $1 ORDER BY table_name, privilege_type
        """,
        MAINTENANCE_ROLE,
    )
    # Aucun INSERT, aucun UPDATE, et rien en dehors de ces quatre tables.
    assert {(g["table_name"], g["privilege_type"]) for g in granted} == {
        (table, privilege)
        for table in ("incident_activity", "incidents", "raw_events", "sources")
        for privilege in ("DELETE", "SELECT")
    }


async def test_maintenance_cannot_delete_a_recent_raw_event(
    seed_sessions: Sessions, agent_sessions: Sessions, maintenance_sessions: Sessions
) -> None:
    org = await seed_org(seed_sessions, "maint-recent")
    async with maintenance_sessions() as session, session.begin():
        result = await session.execute(delete(RawEvent).where(RawEvent.id == org.raw_event_id))
    assert result.rowcount == 0  # type: ignore[attr-defined]
    # Même en demandant une rétention nulle, la base garde les 7 jours.
    await purge_raw_events(maintenance_sessions, retention=timedelta(0))
    async with tenant_session(agent_sessions, org.org_id) as session:
        left = await session.execute(select(RawEvent.id).where(RawEvent.id == org.raw_event_id))
        assert left.scalar_one() == org.raw_event_id


async def test_maintenance_cannot_delete_a_real_incident_or_source(
    seed_sessions: Sessions, agent_sessions: Sessions, maintenance_sessions: Sessions
) -> None:
    org = await seed_org(seed_sessions, "maint-real")
    async with maintenance_sessions() as session, session.begin():
        incidents = await session.execute(delete(Incident).where(Incident.id == org.incident_id))
        sources = await session.execute(delete(Source).where(Source.id == org.source_id))
    assert incidents.rowcount == 0  # type: ignore[attr-defined]
    assert sources.rowcount == 0  # type: ignore[attr-defined]
    async with tenant_session(agent_sessions, org.org_id) as session:
        assert (
            await session.execute(select(Incident.id).where(Incident.id == org.incident_id))
        ).scalar_one()
        assert (
            await session.execute(select(Source.id).where(Source.id == org.source_id))
        ).scalar_one()


async def test_maintenance_can_delete_a_demo_incident(
    seed_sessions: Sessions, agent_sessions: Sessions, maintenance_sessions: Sessions
) -> None:
    org = await seed_org(seed_sessions, "maint-demo")
    async with maintenance_sessions() as session, session.begin():
        result = await session.execute(delete(Incident).where(Incident.id == org.demo_incident_id))
    assert result.rowcount == 1  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    "sql",
    [
        "DELETE FROM alerts",
        "DELETE FROM users",
        "UPDATE incidents SET title = 'x' WHERE is_demo",
        "INSERT INTO organizations (id, name) VALUES (gen_random_uuid(), 'x')",
    ],
)
async def test_maintenance_has_no_other_right(maintenance_sessions: Sessions, sql: str) -> None:
    async with maintenance_sessions() as session, session.begin():
        with pytest.raises(DBAPIError, match="permission denied"):
            async with session.begin_nested():
                await session.execute(text(sql))


async def test_application_cannot_delete_raw_events(
    seed_sessions: Sessions,
    app_sessions: Sessions,
) -> None:
    org = await seed_org(seed_sessions, "purge-app")
    async with tenant_session(app_sessions, org.org_id) as session:
        with pytest.raises(DBAPIError, match="permission denied"):
            async with session.begin_nested():
                await session.execute(text("DELETE FROM raw_events"))

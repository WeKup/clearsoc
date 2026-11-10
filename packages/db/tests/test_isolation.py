"""Isolation entre organisations (spec, section 11).

Un utilisateur de l'organisation A ne peut lire, modifier, supprimer ni créer aucune
donnée de l'organisation B, même avec une requête qui oublie de filtrer, et une session
sans organisation ne voit rien. Toutes les requêtes passent par un rôle réel : chaque test
est joué avec le rôle de l'API puis avec celui des agents (`app_role`).
"""

import asyncio
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import asyncpg
import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from clearsoc_db.roles import AGENTS_ROLE, API_ROLE
from clearsoc_db.session import create_engine, create_sessionmaker
from clearsoc_db.tenancy import tenant_session
from db_factories import OrgGraph, add_activity, insert_row, row_values, seed_org
from infra_types import DatabaseUrls

pytestmark = pytest.mark.docker

# Tables qui portent organization_id. Toute nouvelle table qui en a une doit être ajoutée
# ici, et donc protégée : test_every_table_is_classified échoue sinon.
TENANT_TABLES = [
    "memberships",
    "invitations",
    "notification_preferences",
    "sources",
    "raw_events",
    "alerts",
    "incidents",
    "incident_alerts",
    "incident_timeline",
    "incident_entities",
    "incident_playbook_progress",
    "attacks",
    "incident_activity",
]
ISOLATED_TABLES = ["organizations", *TENANT_TABLES]

# Sans organisation mais avec leur propre RLS : users (voir test_users.py), sessions et
# journal d'authentification (0009, voir apps/api/tests/security/test_auth.py).
IDENTITY_TABLES = ["users", "refresh_tokens", "auth_events"]
# Journal des actions hors incident (0010) : organization_id, mais l'API ne fait qu'y ajouter
# des lignes de SON organisation (politique d'INSERT), sans jamais les relire. Ses propres
# tests : test_organization_activity.py.
JOURNAL_TABLES = ["organization_activity"]
# Seule table sans RLS, avec sa justification. Le rôle applicatif n'y a aucun droit.
NON_ISOLATED_TABLES = {"alembic_version": "version du schéma, lue par Alembic seulement"}

# Colonne qui désigne l'organisation propriétaire de la ligne.
OWNER = {"organizations": "id"}

# Une colonne que chaque rôle a le droit de modifier, par table. Les tables absentes n'ont
# aucun droit UPDATE pour ce rôle (la liste complète des droits : test_roles.py).
UPDATABLE = {
    API_ROLE: {
        "notification_preferences": "email_enabled",
        "sources": "status",
        "incidents": "status",
    },
    AGENTS_ROLE: {
        "organizations": "next_incident_number",
        "sources": "status",
        "alerts": "event_count",
        "incidents": "title",
    },
}

# Tables où chaque rôle peut supprimer des lignes.
DELETABLE = {API_ROLE: {"incident_playbook_progress"}, AGENTS_ROLE: set()}

# Tables que le rôle ne peut pas lire du tout : la lecture est refusée, pas seulement vide.
UNREADABLE = {
    API_ROLE: {"raw_events"},
    AGENTS_ROLE: {
        "memberships",
        "invitations",
        "notification_preferences",
        "incident_playbook_progress",
    },
}

Sessions = async_sessionmaker[AsyncSession]


def _url(db_urls: DatabaseUrls, role: str) -> str:
    return db_urls.api if role == API_ROLE else db_urls.agents


def owner_column(table: str) -> str:
    return OWNER.get(table, "organization_id")


async def visible_owners(session: AsyncSession, table: str) -> set[uuid.UUID]:
    """Les organisations dont la session voit au moins une ligne de `table`."""
    result = await session.execute(text(f"SELECT DISTINCT {owner_column(table)} FROM {table}"))
    return {row[0] for row in result}


async def expect_rejected(session: AsyncSession, sql: str, params: dict[str, object]) -> None:
    """La requête doit échouer ; un point de sauvegarde garde la transaction utilisable."""
    with pytest.raises(DBAPIError):
        async with session.begin_nested():
            await session.execute(text(sql), params)


@pytest.fixture
async def orgs(seed_sessions: Sessions) -> tuple[OrgGraph, OrgGraph]:
    a = await seed_org(seed_sessions, "a")
    b = await seed_org(seed_sessions, "b")
    # Le journal a ses propres règles d'écriture (trigger) : il est rempli à part.
    await add_activity(seed_sessions, a)
    await add_activity(seed_sessions, b)
    return a, b


# --- Le rôle applicatif ----------------------------------------------------------------


async def test_tests_connect_with_the_application_role(
    app_sessions: Sessions, app_role: str
) -> None:
    async with app_sessions() as session:
        current = (await session.execute(text("SELECT current_user"))).scalar_one()
    assert current == app_role


async def test_application_role_is_not_privileged(admin: asyncpg.Connection, app_role: str) -> None:
    role = await admin.fetchrow(
        "SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb"
        " FROM pg_roles WHERE rolname = $1",
        app_role,
    )
    assert role is not None
    assert role["rolsuper"] is False
    assert role["rolbypassrls"] is False
    assert role["rolcreaterole"] is False
    assert role["rolcreatedb"] is False
    # Pas de privilège hérité par appartenance à un autre rôle.
    privileged_parents = await admin.fetchval(
        """
        SELECT count(*) FROM pg_roles r
        WHERE r.rolname <> $1 AND pg_has_role($1, r.oid, 'MEMBER')
          AND (r.rolsuper OR r.rolbypassrls)
        """,
        app_role,
    )
    assert privileged_parents == 0
    # Propriétaire d'une table, il échapperait à la RLS non forcée et pourrait la désactiver.
    owned = await admin.fetchval(
        "SELECT count(*) FROM pg_tables WHERE schemaname = 'public' AND tableowner = $1", app_role
    )
    assert owned == 0


# --- La structure ------------------------------------------------------------------------


async def test_every_table_is_classified(admin: asyncpg.Connection) -> None:
    tables = {
        r["tablename"]
        for r in await admin.fetch("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")
    }
    with_org = {
        r["table_name"]
        for r in await admin.fetch(
            """
            SELECT table_name FROM information_schema.columns
            WHERE table_schema = 'public' AND column_name = 'organization_id'
            """
        )
    }
    assert with_org == set(TENANT_TABLES) | set(JOURNAL_TABLES)
    assert tables == (
        set(ISOLATED_TABLES) | set(IDENTITY_TABLES) | set(JOURNAL_TABLES) | set(NON_ISOLATED_TABLES)
    )


async def test_application_role_has_no_right_on_unprotected_tables(
    admin: asyncpg.Connection, app_role: str
) -> None:
    for table in NON_ISOLATED_TABLES:
        for privilege in ("SELECT", "INSERT", "UPDATE", "DELETE"):
            assert not await admin.fetchval(
                "SELECT has_table_privilege($1, $2, $3)", app_role, table, privilege
            ), f"{app_role} a {privilege} sur {table}"


async def test_row_level_security_is_enabled_and_forced(admin: asyncpg.Connection) -> None:
    rows = await admin.fetch(
        """
        SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity,
               (SELECT count(*) FROM pg_policies p
                 WHERE p.schemaname = 'public' AND p.tablename = c.relname) AS policies
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relkind = 'r' AND c.relname = ANY($1::text[])
        """,
        [*ISOLATED_TABLES, *IDENTITY_TABLES, *JOURNAL_TABLES],
    )
    state = {
        r["relname"]: (r["relrowsecurity"], r["relforcerowsecurity"], r["policies"] > 0)
        for r in rows
    }
    assert state == dict.fromkeys(
        [*ISOLATED_TABLES, *IDENTITY_TABLES, *JOURNAL_TABLES], (True, True, True)
    )


# --- Lire, modifier, supprimer, créer chez une autre organisation --------------------------


@pytest.mark.parametrize("table", ISOLATED_TABLES)
async def test_reads_only_its_own_organization(
    table: str, app_sessions: Sessions, app_role: str, orgs: tuple[OrgGraph, OrgGraph]
) -> None:
    a, _ = orgs
    async with tenant_session(app_sessions, a.org_id) as session:
        if table in UNREADABLE[app_role]:
            await expect_rejected(session, f"SELECT 1 FROM {table}", {})
            return
        # Requête volontairement sans WHERE : c'est la base qui doit filtrer.
        assert await visible_owners(session, table) == {a.org_id}


@pytest.mark.parametrize("table", ISOLATED_TABLES)
async def test_cannot_update_another_organization(
    table: str, app_sessions: Sessions, app_role: str, orgs: tuple[OrgGraph, OrgGraph]
) -> None:
    a, b = orgs
    owner = owner_column(table)
    column = UPDATABLE[app_role].get(table)
    async with tenant_session(app_sessions, a.org_id) as session:
        if column is None:
            await expect_rejected(session, f"UPDATE {table} SET {owner} = {owner}", {})
            return
        result = await session.execute(
            text(f"UPDATE {table} SET {column} = {column} WHERE {owner} = :b"), {"b": b.org_id}
        )
        assert result.rowcount == 0  # type: ignore[attr-defined]


@pytest.mark.parametrize("table", ISOLATED_TABLES)
async def test_cannot_delete_another_organization(
    table: str,
    app_sessions: Sessions,
    seed_sessions: Sessions,
    app_role: str,
    orgs: tuple[OrgGraph, OrgGraph],
) -> None:
    a, b = orgs
    owner = owner_column(table)
    async with tenant_session(app_sessions, a.org_id) as session:
        if table not in DELETABLE[app_role]:
            await expect_rejected(
                session, f"DELETE FROM {table} WHERE {owner} = :b", {"b": b.org_id}
            )
            return
        result = await session.execute(
            text(f"DELETE FROM {table} WHERE {owner} = :b"), {"b": b.org_id}
        )
        assert result.rowcount == 0  # type: ignore[attr-defined]
    async with tenant_session(seed_sessions, b.org_id) as session:
        assert b.org_id in await visible_owners(session, table)


@pytest.mark.parametrize("table", ISOLATED_TABLES)
async def test_cannot_insert_into_another_organization(
    table: str, app_sessions: Sessions, app_role: str, orgs: tuple[OrgGraph, OrgGraph]
) -> None:
    a, b = orgs
    values = (
        {"id": uuid.uuid4(), "name": "Organisation pirate"}
        if table == "organizations"
        else row_values(table, b)
    )
    async with tenant_session(app_sessions, a.org_id) as session:
        with pytest.raises(DBAPIError):
            async with session.begin_nested():
                await insert_row(session, table, values)


@pytest.mark.parametrize("table", ISOLATED_TABLES)
async def test_cannot_move_a_row_to_another_organization(
    table: str, app_sessions: Sessions, app_role: str, orgs: tuple[OrgGraph, OrgGraph]
) -> None:
    a, b = orgs
    owner = owner_column(table)
    async with tenant_session(app_sessions, a.org_id) as session:
        await expect_rejected(
            session,
            f"UPDATE {table} SET {owner} = :b WHERE {owner} = :a",
            {"a": a.org_id, "b": b.org_id},
        )


async def test_rows_cannot_reference_another_organization(
    app_sessions: Sessions, app_role: str, orgs: tuple[OrgGraph, OrgGraph]
) -> None:
    """Une ligne de A ne peut pas pointer vers une ligne de B (clés étrangères composites).

    Agents : une alerte de A vers la source de B. API : une case du playbook de A vers
    l'incident de B.
    """
    a, b = orgs
    if app_role == AGENTS_ROLE:
        table = "alerts"
        values = row_values("alerts", a) | {"source_id": b.source_id, "raw_event_id": None}
    else:
        table = "incident_playbook_progress"
        values = row_values(table, a) | {"incident_id": b.incident_id}
    async with tenant_session(app_sessions, a.org_id) as session:
        with pytest.raises(DBAPIError, match="foreign key"):
            async with session.begin_nested():
                await insert_row(session, table, values)


# --- Sans organisation fixée ----------------------------------------------------------------


@pytest.mark.parametrize("table", ISOLATED_TABLES)
async def test_without_organization_nothing_is_visible(
    table: str, app_sessions: Sessions, app_role: str, orgs: tuple[OrgGraph, OrgGraph]
) -> None:
    """Sans SET LOCAL : zéro ligne ou une erreur, jamais tout."""
    async with app_sessions() as session, session.begin():
        try:
            owners = await visible_owners(session, table)
        except DBAPIError:
            return
        assert owners == set()


@pytest.mark.parametrize("table", ISOLATED_TABLES)
async def test_without_organization_nothing_can_be_written(
    table: str, app_sessions: Sessions, app_role: str, orgs: tuple[OrgGraph, OrgGraph]
) -> None:
    _, b = orgs
    values = (
        {"id": uuid.uuid4(), "name": "Sans organisation"}
        if table == "organizations"
        else row_values(table, b)
    )
    async with app_sessions() as session, session.begin():
        with pytest.raises(DBAPIError):
            async with session.begin_nested():
                await insert_row(session, table, values)


async def test_organization_does_not_leak_through_the_connection_pool(
    db_urls: DatabaseUrls, app_role: str, orgs: tuple[OrgGraph, OrgGraph]
) -> None:
    """Une seule connexion physique, réutilisée par A, puis sans organisation, puis par B."""
    a, b = orgs
    engine = create_engine(_url(db_urls, app_role), pool_size=1, max_overflow=0)
    sessions = create_sessionmaker(engine)
    pids = set()
    try:
        async with tenant_session(sessions, a.org_id) as session:
            pids.add((await session.execute(text("SELECT pg_backend_pid()"))).scalar_one())
            assert await visible_owners(session, "incidents") == {a.org_id}

        async with sessions() as session, session.begin():
            pids.add((await session.execute(text("SELECT pg_backend_pid()"))).scalar_one())
            assert await visible_owners(session, "incidents") == set()

        async with tenant_session(sessions, b.org_id) as session:
            pids.add((await session.execute(text("SELECT pg_backend_pid()"))).scalar_one())
            assert await visible_owners(session, "incidents") == {b.org_id}
    finally:
        await engine.dispose()
    assert len(pids) == 1, "le test doit réutiliser la même connexion"


class _AbortError(Exception):
    """Erreur volontaire au milieu d'une transaction (chemin du rollback)."""


async def test_concurrent_organizations_on_a_single_connection_never_leak(
    db_urls: DatabaseUrls, app_role: str, orgs: tuple[OrgGraph, OrgGraph]
) -> None:
    """Risque R-6 : deux organisations en concurrence sur un pool d'UNE connexion.

    60 transactions lancées en même temps se partagent la connexion à tour de rôle :
    A, B, ou sans organisation, dont une sur cinq échoue en cours de route. Chacune
    doit ne voir que son organisation : aucune valeur de SET LOCAL ne survit à la
    transaction qui l'a posée, ni après un commit, ni après un rollback.
    """
    a, b = orgs
    engine = create_engine(_url(db_urls, app_role), pool_size=1, max_overflow=0)
    sessions = create_sessionmaker(engine)
    pids: set[int] = set()
    seen: list[tuple[uuid.UUID | None, set[uuid.UUID]]] = []

    async def worker(i: int) -> None:
        org = (a.org_id, b.org_id, None)[i % 3]
        context = tenant_session(sessions, org) if org else _no_org(sessions)
        try:
            async with context as session:
                pids.add((await session.execute(text("SELECT pg_backend_pid()"))).scalar_one())
                await asyncio.sleep(0)  # rend la main aux autres tâches pendant la transaction
                owners = await visible_owners(session, "incidents")
                owners |= await visible_owners(session, "sources")
                seen.append((org, owners))
                if i % 5 == 0:
                    raise _AbortError
        except _AbortError:
            pass

    try:
        await asyncio.gather(*(worker(i) for i in range(60)))
    finally:
        await engine.dispose()

    assert len(pids) == 1, "toutes les transactions doivent partager la même connexion"
    assert len(seen) == 60
    for org, owners in seen:
        assert owners == ({org} if org else set())


@asynccontextmanager
async def _no_org(sessions: Sessions) -> AsyncIterator[AsyncSession]:
    async with sessions() as session, session.begin():
        yield session

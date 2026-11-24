"""Deux rôles de connexion : un pour l'API, un pour les agents (étape 2.8, A1).

Avant 2.8, l'API et les agents partageaient `clearsoc_app`. Une faille de l'API donnait
alors tout ce que les agents peuvent faire, dont `poller_list_sources()` : les identifiants
des sources de TOUTES les organisations. Désormais chaque rôle n'a que ce que son processus
utilise, et ces tests en gardent la liste exacte : ajouter un droit fait échouer la suite et
impose une revue.
"""

import uuid

import asyncpg
import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from clearsoc_db.roles import WrongRoleError, require_role
from clearsoc_db.tenancy import tenant_session
from db_factories import OrgGraph, add_activity, seed_org
from infra_types import DatabaseUrls

pytestmark = pytest.mark.docker

Sessions = async_sessionmaker[AsyncSession]

API = "clearsoc_api"
AGENTS = "clearsoc_agents"
LEGACY = "clearsoc_app"

# Droits attendus, table par table. « SELECT » = toute la table, « SELECT(a, b) » = ces
# colonnes seulement. Une table absente = aucun droit.
EXPECTED_TABLE_PRIVILEGES: dict[str, dict[str, set[str]]] = {
    API: {
        # Inscription : crée l'organisation. Ni compteur d'incidents ni sel des empreintes.
        "organizations": {"SELECT(created_at, id, name)", "INSERT(id, name)"},
        "users": {"SELECT", "INSERT", "UPDATE(avatar_url, hashed_password, name, timezone)"},
        "memberships": {"SELECT", "INSERT"},
        "invitations": {"SELECT", "INSERT"},
        "notification_preferences": {
            "SELECT",
            "INSERT",
            "UPDATE(critical_only, email_enabled, slack_enabled)",
        },
        # Jamais les credentials en lecture : l'API les chiffre et les écrit, ne les relit pas.
        "sources": {
            "SELECT(account, created_at, created_by, enabled, error, field_mapping, id, is_demo,"
            " last_sync_at, name, organization_id, region, service, status, sync_state)",
            # `is_demo` (0013) : fixé à la création, jamais modifiable ensuite.
            "INSERT(account, created_by, credentials_encrypted, field_mapping, id, is_demo, name,"
            " organization_id, region, service, status)",
            # `account` (0012) : l'identifiant de clé AWS masqué change avec la clé.
            "UPDATE(account, credentials_encrypted, error, status)",
        },
        # Webhook : écrit l'événement brut, ne le relit jamais.
        "raw_events": {"INSERT"},
        "alerts": {"SELECT"},
        # Seul changement possible sur un incident : son statut (acknowledge, resolve, escalate).
        "incidents": {"SELECT", "UPDATE(status)"},
        "incident_alerts": {"SELECT"},
        "incident_timeline": {"SELECT"},
        "incident_entities": {"SELECT"},
        "incident_playbook_progress": {"SELECT", "INSERT", "DELETE"},
        "attacks": {"SELECT"},
        "incident_activity": {"SELECT", "INSERT"},
        # Sessions (0009) : rotation (used_at) et révocation, sur les seuls jetons de
        # l'utilisateur courant (RLS).
        "refresh_tokens": {"SELECT", "INSERT", "UPDATE(revoked_at, used_at)"},
        # Journal d'authentification : ajout seulement.
        "auth_events": {"INSERT"},
        # Journal des actions hors incident (0010) : ajout seulement, horodaté par la base.
        "organization_activity": {
            "INSERT(action, actor_id, actor_type, id, metadata, organization_id, subject_id)"
        },
    },
    AGENTS: {
        # Numéro d'incident (compteur verrouillé) et sel des empreintes de credentials.
        "organizations": {
            "SELECT(entity_salt, id, next_incident_number)",
            "UPDATE(next_incident_number)",
        },
        # Poller : lit la source (credentials comprises) et note son état de synchronisation.
        "sources": {"SELECT", "UPDATE(error, last_sync_at, status, sync_state)"},
        "raw_events": {"SELECT", "INSERT"},
        # Brute force agrégé : seuls le compte et la dernière occurrence évoluent.
        "alerts": {"SELECT", "INSERT", "UPDATE(event_count, last_occurred_at)"},
        # Tout sauf le statut : un agent ne prend jamais une décision humaine.
        "incidents": {
            "SELECT",
            "INSERT",
            # `cve` (0011) : recopiée au rattachement d'une alerte qui en apporte une.
            "UPDATE(alert_count, cve, first_seen, last_seen, playbook_json, reasoning, severity,"
            " summary_json, text_source, title)",
        },
        "incident_alerts": {"SELECT", "INSERT"},
        "incident_timeline": {"SELECT", "INSERT"},
        "incident_entities": {"SELECT", "INSERT"},
        "attacks": {"SELECT", "INSERT"},
        "incident_activity": {"SELECT", "INSERT"},
    },
    # L'ancien rôle commun ne garde rien.
    LEGACY: {},
}

# Fonctions SECURITY DEFINER (elles contournent la RLS) que chaque rôle peut appeler.
EXPECTED_DEFINER_FUNCTIONS: dict[str, set[str]] = {
    # incident_has_credential (0010) : « cette clé fait-elle partie de l'incident ? », sans
    # jamais donner le sel des empreintes à l'API.
    API: {
        "auth_find_user",
        "auth_refresh_lookup",
        "incident_has_credential",
        "webhook_find_source",
        "webhook_protect_credential",
    },
    AGENTS: {"poller_list_sources"},
    LEGACY: set(),
}

PRIVILEGES = ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER")
COLUMN_PRIVILEGES = ("SELECT", "INSERT", "UPDATE", "REFERENCES")


async def _table_privileges(admin: asyncpg.Connection, role: str) -> dict[str, set[str]]:
    """Droits effectifs du rôle (y compris hérités de PUBLIC ou d'un autre rôle)."""
    tables = [
        r["tablename"]
        for r in await admin.fetch("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")
    ]
    found: dict[str, set[str]] = {}
    for table in tables:
        granted: set[str] = set()
        for privilege in PRIVILEGES:
            if await admin.fetchval(
                "SELECT has_table_privilege($1, $2, $3)", role, table, privilege
            ):
                granted.add(privilege)
            elif privilege in COLUMN_PRIVILEGES:
                columns = await admin.fetch(
                    """
                    SELECT attname FROM pg_attribute
                    WHERE attrelid = $2::regclass AND attnum > 0 AND NOT attisdropped
                      AND has_column_privilege($1, $2, attname, $3)
                    ORDER BY attname
                    """,
                    role,
                    table,
                    privilege,
                )
                if columns:
                    granted.add(f"{privilege}({', '.join(c['attname'] for c in columns)})")
        if granted:
            found[table] = granted
    return found


@pytest.mark.parametrize("role", [API, AGENTS, LEGACY])
async def test_each_role_has_exactly_the_privileges_of_its_process(
    role: str, admin: asyncpg.Connection
) -> None:
    assert await _table_privileges(admin, role) == EXPECTED_TABLE_PRIVILEGES[role]


@pytest.mark.parametrize("role", [API, AGENTS, LEGACY])
async def test_each_role_calls_only_its_own_definer_functions(
    role: str, admin: asyncpg.Connection
) -> None:
    rows = await admin.fetch(
        """
        SELECT p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'public' AND p.prosecdef
          AND has_function_privilege($1, p.oid, 'EXECUTE')
        """,
        role,
    )
    assert {r["proname"] for r in rows} == EXPECTED_DEFINER_FUNCTIONS[role]


@pytest.mark.parametrize("role", [API, AGENTS])
async def test_login_roles_are_not_privileged(role: str, admin: asyncpg.Connection) -> None:
    row = await admin.fetchrow(
        "SELECT rolcanlogin, rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, rolreplication"
        " FROM pg_roles WHERE rolname = $1",
        role,
    )
    assert row is not None, f"le rôle {role} n'existe pas"
    assert dict(row) == {
        "rolcanlogin": True,  # donné au déploiement (clearsoc_db.roles), pas par la migration
        "rolsuper": False,
        "rolbypassrls": False,
        "rolcreaterole": False,
        "rolcreatedb": False,
        "rolreplication": False,
    }
    # Aucun privilège hérité, aucune table possédée (le propriétaire pourrait couper la RLS).
    assert not await admin.fetchval(
        """
        SELECT count(*) FROM pg_roles r
        WHERE r.rolname <> $1 AND pg_has_role($1, r.oid, 'MEMBER')
        """,
        role,
    )
    assert not await admin.fetchval(
        "SELECT count(*) FROM pg_tables WHERE schemaname = 'public' AND tableowner = $1", role
    )


async def test_legacy_shared_role_can_no_longer_log_in(admin: asyncpg.Connection) -> None:
    assert (
        await admin.fetchval("SELECT rolcanlogin FROM pg_roles WHERE rolname = $1", LEGACY) is False
    )


async def test_policies_target_the_new_roles_only(admin: asyncpg.Connection) -> None:
    """Aucune politique ne vise encore l'ancien rôle ; les tables d'organisation visent les deux."""
    rows = await admin.fetch(
        "SELECT tablename, policyname, roles::text[] AS roles FROM pg_policies"
        " WHERE schemaname = 'public'"
    )
    assert not [r for r in rows if LEGACY in r["roles"]]
    isolation = {
        r["tablename"]: set(r["roles"]) for r in rows if r["policyname"] == "tenant_isolation"
    }
    assert len(isolation) == 14
    assert all(roles == {API, AGENTS} for roles in isolation.values())


# --- Avec une vraie connexion ------------------------------------------------------------------


@pytest.fixture
async def orgs(seed_sessions: Sessions) -> tuple[OrgGraph, OrgGraph]:
    a = await seed_org(seed_sessions, "roles-a")
    b = await seed_org(seed_sessions, "roles-b")
    await add_activity(seed_sessions, a)
    await add_activity(seed_sessions, b)
    return a, b


async def _current_user(sessions: Sessions) -> str:
    async with sessions() as session:
        return str((await session.execute(text("SELECT current_user"))).scalar_one())


async def test_fixtures_connect_with_the_real_roles(
    api_sessions: Sessions, agent_sessions: Sessions
) -> None:
    assert await _current_user(api_sessions) == API
    assert await _current_user(agent_sessions) == AGENTS


async def test_api_cannot_list_the_sources_of_every_organization(
    api_sessions: Sessions, orgs: tuple[OrgGraph, OrgGraph]
) -> None:
    async with api_sessions() as session, session.begin():
        with pytest.raises(DBAPIError, match="permission denied"):
            await session.execute(text("SELECT * FROM poller_list_sources()"))


async def test_agents_still_list_the_sources_to_poll(
    agent_sessions: Sessions, orgs: tuple[OrgGraph, OrgGraph]
) -> None:
    a, b = orgs
    async with agent_sessions() as session, session.begin():
        rows = (await session.execute(text("SELECT * FROM poller_list_sources()"))).all()
    assert {(a.org_id, a.source_id), (b.org_id, b.source_id)} <= {tuple(r) for r in rows}


async def test_api_cannot_read_the_credential_salt(
    api_sessions: Sessions, orgs: tuple[OrgGraph, OrgGraph]
) -> None:
    """Le sel des empreintes de credentials (0007) n'est lisible que par les agents, où
    tournent les connecteurs : l'API ne peut ni le lire, ni le recalculer, ni le modifier
    (vérifié en 3.2, sous sa propre organisation)."""
    a, _ = orgs
    for sql in (
        "SELECT entity_salt FROM organizations",
        "SELECT * FROM organizations",
        "UPDATE organizations SET entity_salt = 'x'",
    ):
        async with tenant_session(api_sessions, a.org_id) as session:
            with pytest.raises(DBAPIError, match="permission denied"):
                await session.execute(text(sql))


async def test_agents_read_the_salt_of_their_organization_only(
    agent_sessions: Sessions, orgs: tuple[OrgGraph, OrgGraph]
) -> None:
    a, _ = orgs
    async with tenant_session(agent_sessions, a.org_id) as session:
        rows = (await session.execute(text("SELECT id, entity_salt FROM organizations"))).all()
    assert [r.id for r in rows] == [a.org_id]
    assert len(rows[0].entity_salt) == 64


async def test_agents_cannot_use_login_or_webhook_lookups(agent_sessions: Sessions) -> None:
    for sql in (
        "SELECT * FROM auth_find_user('someone@example.com')",
        f"SELECT * FROM webhook_find_source('{uuid.uuid4()}')",
    ):
        async with agent_sessions() as session, session.begin():
            with pytest.raises(DBAPIError, match="permission denied"):
                await session.execute(text(sql))


TABLES = [
    "organizations",
    "users",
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
    "refresh_tokens",
    "auth_events",
    "organization_activity",
]
# Tables que l'API écrit sans jamais les relire.
WRITE_ONLY = {"raw_events", "auth_events", "organization_activity"}


@pytest.mark.parametrize("table", TABLES)
async def test_api_reads_nothing_without_tenant_session(
    table: str, api_sessions: Sessions, orgs: tuple[OrgGraph, OrgGraph]
) -> None:
    """Hors `tenant_session` : zéro ligne (ou un refus pour les tables que l'API écrit sans
    jamais les relire). Jamais une ligne."""
    sql = text(f"SELECT count(*) FROM {table}")
    async with api_sessions() as session, session.begin():
        if table in WRITE_ONLY:
            with pytest.raises(DBAPIError, match="permission denied"):
                await session.execute(sql)
            return
        assert (await session.execute(sql)).scalar_one() == 0


async def test_api_sees_its_organization_inside_tenant_session(
    api_sessions: Sessions, orgs: tuple[OrgGraph, OrgGraph]
) -> None:
    a, _ = orgs
    async with tenant_session(api_sessions, a.org_id) as session:
        owners = (
            await session.execute(text("SELECT DISTINCT organization_id FROM incidents"))
        ).all()
    assert owners == [(a.org_id,)]


async def test_processes_refuse_to_start_with_the_other_role(db_urls: DatabaseUrls) -> None:
    await require_role(db_urls.api, API)
    await require_role(db_urls.agents, AGENTS)
    with pytest.raises(WrongRoleError, match="rôle attendu : clearsoc_api") as error:
        await require_role(db_urls.agents, API)
    assert "password" not in str(error.value)
    with pytest.raises(WrongRoleError):
        await require_role(db_urls.api, AGENTS)

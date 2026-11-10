"""Table users : aucune route ne peut lister les utilisateurs des autres organisations.

Le rôle applicatif ne voit que l'utilisateur courant et les membres de l'organisation
courante. Sans contexte, la seule lecture possible est `auth_find_user` (e-mail → id + hash).
"""

import uuid

import asyncpg
import pytest
from sqlalchemy import select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from clearsoc_db.models import User
from clearsoc_db.repositories.users import find_user_for_login
from clearsoc_db.roles import API_ROLE, AUTH_ROLE
from clearsoc_db.tenancy import tenant_session, user_session
from db_factories import OrgGraph, create_user, seed_org

pytestmark = pytest.mark.docker

Sessions = async_sessionmaker[AsyncSession]


@pytest.fixture
async def orgs(seed_sessions: Sessions, api_sessions: Sessions) -> tuple[OrgGraph, OrgGraph]:
    return await seed_org(seed_sessions, "users-a"), await seed_org(seed_sessions, "users-b")


async def _visible_users(session: AsyncSession) -> set[uuid.UUID]:
    return set((await session.execute(select(User.id))).scalars())


async def test_organization_sees_only_its_members(
    api_sessions: Sessions, orgs: tuple[OrgGraph, OrgGraph]
) -> None:
    a, _ = orgs
    async with tenant_session(api_sessions, a.org_id) as session:
        visible = await _visible_users(session)
        emails = (await session.execute(text("SELECT email FROM users"))).scalars().all()
    # Ni les membres de B, ni l'utilisateur qui n'est membre de rien.
    assert visible == {a.user_id}
    assert len(emails) == 1


async def test_without_context_no_user_is_visible(
    api_sessions: Sessions, orgs: tuple[OrgGraph, OrgGraph]
) -> None:
    async with api_sessions() as session, session.begin():
        assert await _visible_users(session) == set()


async def test_a_user_sees_only_himself_without_organization(
    api_sessions: Sessions, orgs: tuple[OrgGraph, OrgGraph]
) -> None:
    a, _ = orgs
    lone = a.extra["second_user_id"]
    async with user_session(api_sessions, lone) as session:
        assert await _visible_users(session) == {lone}


async def test_cannot_modify_another_user(
    api_sessions: Sessions, orgs: tuple[OrgGraph, OrgGraph]
) -> None:
    a, b = orgs
    # Ni un autre utilisateur depuis son propre contexte…
    async with user_session(api_sessions, a.user_id) as session:
        result = await session.execute(
            update(User).where(User.id == b.user_id).values(name="Piraté")
        )
        assert result.rowcount == 0  # type: ignore[attr-defined]
    # … ni un collègue visible depuis l'organisation : on ne modifie que soi.
    async with tenant_session(api_sessions, a.org_id) as session:
        result = await session.execute(
            update(User).where(User.id == a.user_id).values(name="Piraté")
        )
        assert result.rowcount == 0  # type: ignore[attr-defined]
    async with user_session(api_sessions, a.user_id) as session:
        result = await session.execute(
            update(User).where(User.id == a.user_id).values(name="Nouveau nom")
        )
        assert result.rowcount == 1  # type: ignore[attr-defined]


@pytest.mark.parametrize("context", ["other_user", "organization", "none"])
async def test_cannot_create_a_user_for_someone_else(
    api_sessions: Sessions, orgs: tuple[OrgGraph, OrgGraph], context: str
) -> None:
    a, _ = orgs
    sessions = {
        "other_user": lambda: user_session(api_sessions, a.user_id),
        "organization": lambda: tenant_session(api_sessions, a.org_id),
    }
    intruder = User(
        id=uuid.uuid4(),
        name="Intrus",
        email=f"intrus-{uuid.uuid4().hex[:8]}@example.com",
        hashed_password="x",
    )
    if context == "none":
        async with api_sessions() as session, session.begin():
            with pytest.raises(DBAPIError, match="row-level security"):
                async with session.begin_nested():
                    session.add(intruder)
        return
    async with sessions[context]() as session:
        with pytest.raises(DBAPIError, match="row-level security"):
            async with session.begin_nested():
                session.add(intruder)


async def test_login_lookup_works_without_any_context(
    seed_sessions: Sessions, api_sessions: Sessions
) -> None:
    email = f"Maxime.Login-{uuid.uuid4().hex[:6]}@Example.com"
    user_id = await create_user(seed_sessions, "login", email=email)
    async with api_sessions() as session, session.begin():
        found = await find_user_for_login(session, email.lower())
        missing = await find_user_for_login(session, "personne@example.com")
        # La table reste invisible en lecture directe dans la même session.
        assert await _visible_users(session) == set()
    assert found is not None
    assert found.user_id == user_id
    assert found.hashed_password == f"$argon2id$test${user_id.hex}"
    assert missing is None


async def test_login_lookup_returns_only_id_and_hash(admin: asyncpg.Connection) -> None:
    columns = await admin.fetch(
        """
        SELECT a.attname FROM pg_proc p, unnest(p.proargnames, p.proargmodes) AS a(attname, mode)
        WHERE p.proname = 'auth_find_user' AND a.mode = 't'
        """
    )
    assert [c["attname"] for c in columns] == ["user_id", "hashed_password"]


async def test_login_lookup_function_is_hardened(admin: asyncpg.Connection) -> None:
    fn = await admin.fetchrow(
        """
        SELECT p.prosecdef, p.proconfig, pg_get_userbyid(p.proowner) AS owner,
               has_function_privilege('public', p.oid, 'EXECUTE') AS public_exec,
               has_function_privilege($1, p.oid, 'EXECUTE') AS app_exec
        FROM pg_proc p WHERE p.proname = 'auth_find_user'
        """,
        API_ROLE,
    )
    assert fn["prosecdef"] is True
    assert fn["proconfig"] == ["search_path=pg_catalog, pg_temp"]
    assert fn["owner"] == AUTH_ROLE
    assert fn["public_exec"] is False
    assert fn["app_exec"] is True

    owner = await admin.fetchrow(
        "SELECT rolcanlogin, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = $1", AUTH_ROLE
    )
    assert dict(owner) == {"rolcanlogin": False, "rolsuper": False, "rolbypassrls": False}
    # Le propriétaire ne lit que trois colonnes de users, et aucune autre table.
    readable = await admin.fetch(
        """
        SELECT table_name, column_name FROM information_schema.column_privileges
        WHERE grantee = $1 AND privilege_type = 'SELECT'
        ORDER BY table_name, column_name
        """,
        AUTH_ROLE,
    )
    assert [(r["table_name"], r["column_name"]) for r in readable] == [
        # Refresh (0009) : l'état d'un jeton, jamais l'utilisateur ni l'organisation au-delà.
        ("refresh_tokens", "expires_at"),
        ("refresh_tokens", "family_expires_at"),
        ("refresh_tokens", "family_id"),
        ("refresh_tokens", "id"),
        ("refresh_tokens", "revoked_at"),
        ("refresh_tokens", "token_hash"),
        ("refresh_tokens", "used_at"),
        ("refresh_tokens", "user_id"),
        ("users", "email"),
        ("users", "hashed_password"),
        ("users", "id"),
    ]

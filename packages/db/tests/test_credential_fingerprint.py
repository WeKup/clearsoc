"""Étape 3.4 (correction) : l'empreinte d'une credential est calculée par la BASE, côté serveur.

Le webhook (rôle `clearsoc_api`) reçoit la valeur complète d'une clé et doit en tirer une
empreinte salée par l'organisation, SANS jamais lire le sel. `webhook_protect_credential(valeur)`
(SECURITY DEFINER, propriétaire `clearsoc_actions` qui ne se connecte jamais) calcule le même
HMAC que `clearsoc_shared.fingerprint.credential_fingerprint`, avec le sel de l'organisation
COURANTE, et ne renvoie que l'empreinte.

Et la valeur voyage en paramètre lié, jamais dans le texte SQL : le serveur ne doit pas non plus
la recopier dans ses journaux (`log_parameter_max_length` à 0 pour le rôle de l'API).
"""

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from clearsoc_db.models import Organization
from clearsoc_db.tenancy import tenant_session
from clearsoc_shared.fingerprint import FINGERPRINT_PATTERN, credential_fingerprint
from db_factories import create_org

pytestmark = pytest.mark.docker

Sessions = async_sessionmaker[AsyncSession]
KEY = "AKIAIOSFODNN7EXAMPLE"
SQL = text("SELECT webhook_protect_credential(:value)")


async def _salt(seed: Sessions, org_id: object) -> str:
    async with seed() as session:
        return (
            await session.execute(select(Organization.entity_salt).where(Organization.id == org_id))
        ).scalar_one()


async def test_the_database_computes_the_same_fingerprint_as_python(
    seed_sessions: Sessions, api_sessions: Sessions
) -> None:
    org = await create_org(seed_sessions, "fp-same")
    async with tenant_session(api_sessions, org) as session:
        computed = (await session.execute(SQL, {"value": KEY})).scalar_one()
    assert FINGERPRINT_PATTERN.fullmatch(computed)
    assert computed == credential_fingerprint(await _salt(seed_sessions, org), KEY)


async def test_surrounding_spaces_do_not_change_the_fingerprint(
    seed_sessions: Sessions, api_sessions: Sessions
) -> None:
    org = await create_org(seed_sessions, "fp-trim")
    async with tenant_session(api_sessions, org) as session:
        plain = (await session.execute(SQL, {"value": KEY})).scalar_one()
        padded = (await session.execute(SQL, {"value": f"  {KEY} "})).scalar_one()
    assert plain == padded


async def test_each_organization_has_its_own_fingerprint(
    seed_sessions: Sessions, api_sessions: Sessions
) -> None:
    first = await create_org(seed_sessions, "fp-a")
    second = await create_org(seed_sessions, "fp-b")
    async with tenant_session(api_sessions, first) as session:
        a = (await session.execute(SQL, {"value": KEY})).scalar_one()
    async with tenant_session(api_sessions, second) as session:
        b = (await session.execute(SQL, {"value": KEY})).scalar_one()
    assert a != b


async def test_two_keys_with_the_same_mask_have_different_fingerprints(
    seed_sessions: Sessions, api_sessions: Sessions
) -> None:
    org = await create_org(seed_sessions, "fp-mask")
    one, other = "AKIAAAAAAAAAAAAAMPLE", "AKIABBBBBBBBBBBBMPLE"  # même masque AKIA••••MPLE
    async with tenant_session(api_sessions, org) as session:
        a = (await session.execute(SQL, {"value": one})).scalar_one()
        b = (await session.execute(SQL, {"value": other})).scalar_one()
    assert a != b


async def test_without_an_organization_there_is_no_fingerprint(api_sessions: Sessions) -> None:
    async with api_sessions() as session, session.begin():
        assert (await session.execute(SQL, {"value": KEY})).scalar_one() is None


async def test_the_api_role_never_reads_the_salt_itself(
    seed_sessions: Sessions, api_sessions: Sessions
) -> None:
    org = await create_org(seed_sessions, "fp-salt")
    with pytest.raises(DBAPIError):
        async with tenant_session(api_sessions, org) as session:
            await session.execute(text("SELECT entity_salt FROM organizations"))


async def test_only_the_api_role_can_call_it(
    seed_sessions: Sessions, agent_sessions: Sessions, maintenance_sessions: Sessions
) -> None:
    org = await create_org(seed_sessions, "fp-roles")
    for sessions in (agent_sessions, maintenance_sessions):
        with pytest.raises(DBAPIError):
            async with tenant_session(sessions, org) as session:
                await session.execute(SQL, {"value": KEY})


async def test_the_server_does_not_log_the_parameters_of_the_api_role(
    api_sessions: Sessions,
) -> None:
    async with api_sessions() as session, session.begin():
        for name in ("log_parameter_max_length", "log_parameter_max_length_on_error"):
            value = (await session.execute(text(f"SHOW {name}"))).scalar_one()
            assert value == "0", name

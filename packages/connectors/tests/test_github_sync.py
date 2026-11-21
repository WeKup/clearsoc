"""Connecteur GitHub de bout en bout : base sous RLS, Redis, `ingest()` et le vrai poller.

Seul GitHub est simulé (`FakeGithub`, MockTransport). La source est créée comme le fera l'API
(`insert_github_source`, credentials chiffrées) et lue par le rôle des agents
(`clearsoc_agents`), exactement comme en production : `load_connector` déchiffre, le poller
prend le verrou Redis de la source, fait le backfill d'abord, puis les polls.
"""

import json
import logging
import uuid
from typing import Any

import pytest
import redis.asyncio as aioredis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from clearsoc_agents.poller import Outcome, Poller, PollerSettings
from clearsoc_connectors.base import BaseConnector, feature_notice
from clearsoc_connectors.github import (
    SECRET_SCANNING_UNAVAILABLE,
    TOKEN_REJECTED,
    GithubConnector,
    GithubCredentials,
    insert_github_source,
)
from clearsoc_connectors.registry import load_connector
from clearsoc_db.models import Organization, RawEvent, Source
from clearsoc_db.repositories.sources import PollableSource
from clearsoc_db.tenancy import tenant_session
from clearsoc_shared.crypto import CredentialCipher
from clearsoc_shared.fingerprint import credential_fingerprint
from connectors_support import create_organization
from github_support import (
    FINE_GRAINED_TOKEN,
    NOW,
    ORG,
    ORG_PATH,
    SECRET_SCANNING_PATH,
    FakeGithub,
    error_body,
    fixture,
    reply,
    standard_github,
)

pytestmark = pytest.mark.docker
Sessions = async_sessionmaker[AsyncSession]

SECRETS = [i["secret"] for i in fixture("secret_scanning_open.json")]


@pytest.fixture
def cipher() -> CredentialCipher:
    from cryptography.fernet import Fernet

    return CredentialCipher.from_keys([Fernet.generate_key().decode()])


@pytest.fixture
async def github_source(seed_sessions: Sessions, cipher: CredentialCipher) -> PollableSource:
    org_id = await create_organization(seed_sessions)
    async with tenant_session(seed_sessions, org_id) as session:
        source_id = await insert_github_source(
            session,
            cipher,
            org_id,
            name="GitHub Acme",
            credentials=GithubCredentials.parse({"organization": ORG, "token": FINE_GRAINED_TOKEN}),
        )
    return PollableSource(organization_id=org_id, source_id=source_id)


def _poller(
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    cipher: CredentialCipher,
    fake: FakeGithub,
) -> tuple[Poller, list[BaseConnector]]:
    loaded: list[BaseConnector] = []

    async def load(organization_id: uuid.UUID, source_id: uuid.UUID) -> BaseConnector:
        connector = await load_connector(agent_sessions, redis, cipher, organization_id, source_id)
        assert isinstance(connector, GithubConnector)
        connector.use_transport(fake.transport())
        connector.context.clock = lambda: NOW
        loaded.append(connector)
        return connector

    poller = Poller(agent_sessions, redis, load, settings=PollerSettings(), utcnow=lambda: NOW)
    return poller, loaded


async def _source(sessions: Sessions, ref: PollableSource) -> Source:
    async with tenant_session(sessions, ref.organization_id) as session:
        row = await session.get(Source, ref.source_id)
    assert row is not None
    return row


async def _raw_events(sessions: Sessions, ref: PollableSource) -> list[Any]:
    async with tenant_session(sessions, ref.organization_id) as session:
        rows = await session.execute(
            select(RawEvent.event_type, RawEvent.payload, RawEvent.normalized, RawEvent.origin)
        )
        return list(rows)


async def test_credentials_are_stored_encrypted(
    github_source: PollableSource, seed_sessions: Sessions, cipher: CredentialCipher
) -> None:
    row = await _source(seed_sessions, github_source)
    assert row.service == "github"
    assert row.account == ORG
    assert row.status == "syncing"
    assert row.credentials_encrypted is not None
    assert FINE_GRAINED_TOKEN.encode() not in row.credentials_encrypted
    assert FINE_GRAINED_TOKEN not in json.dumps(
        {k: str(v) for k, v in row.__dict__.items() if k != "credentials_encrypted"}
    )
    assert cipher.read_credentials(row.credentials_encrypted) == {
        "organization": ORG,
        "token": FINE_GRAINED_TOKEN,
    }


async def test_poller_backfills_then_polls_through_ingest(
    github_source: PollableSource,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    cipher: CredentialCipher,
) -> None:
    fake = standard_github()
    poller, loaded = _poller(agent_sessions, redis, cipher, fake)

    assert await poller.poll_source(github_source) is Outcome.SYNCED
    row = await _source(agent_sessions, github_source)
    assert (row.status, row.error) == ("online", None)
    assert row.sync_state["backfill"]["done"] is True
    events = await _raw_events(agent_sessions, github_source)
    assert len(events) == 8
    assert {e.origin for e in events} == {"backfill"}
    assert await redis.xlen("raw_events") == 8
    assert feature_notice(row.sync_state) is None

    # Poll suivant : seulement ce qui a changé depuis le début du précédent.
    poller._schedules.clear()
    assert await poller.poll_source(github_source) is Outcome.SYNCED
    assert len(loaded) == 2
    assert fake.hosts() == {"api.github.com"}


async def test_no_plaintext_secret_or_token_is_stored(
    github_source: PollableSource,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    cipher: CredentialCipher,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    poller, _ = _poller(agent_sessions, redis, cipher, standard_github())
    assert await poller.poll_source(github_source) is Outcome.SYNCED

    stored = json.dumps(
        [[e.payload, e.normalized] for e in await _raw_events(agent_sessions, github_source)],
        ensure_ascii=False,
    )
    row = await _source(agent_sessions, github_source)
    stored += json.dumps(row.sync_state) + str(row.error)
    stream = json.dumps(list(await redis.xrange("raw_events")), default=str)
    for secret in SECRETS:
        assert secret not in stored
        assert secret not in stream
        assert secret not in caplog.text
    assert "AKIA••••MPLE" in stored
    assert FINE_GRAINED_TOKEN not in stored + stream + caplog.text


async def test_revoked_token_puts_the_source_in_error_with_an_actionable_message(
    github_source: PollableSource,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    cipher: CredentialCipher,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    fake = standard_github().on(ORG_PATH, reply(401, error_body("bad_credentials")))
    poller, _ = _poller(agent_sessions, redis, cipher, fake)

    assert await poller.poll_source(github_source) is Outcome.FAILED
    row = await _source(agent_sessions, github_source)
    assert (row.status, row.error) == ("error", TOKEN_REJECTED)
    # Pas de nouvel essai immédiat : une erreur permanente ne se répète pas en boucle.
    assert fake.paths() == [ORG_PATH]
    assert poller.next_due(github_source.source_id) > 0
    assert FINE_GRAINED_TOKEN not in caplog.text
    assert "Bad credentials" not in caplog.text + str(row.error)


async def test_missing_secret_scanning_keeps_the_source_online_with_a_notice(
    github_source: PollableSource,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    cipher: CredentialCipher,
) -> None:
    fake = standard_github().on(SECRET_SCANNING_PATH, reply(403, error_body("plan")))
    poller, _ = _poller(agent_sessions, redis, cipher, fake)

    assert await poller.poll_source(github_source) is Outcome.SYNCED
    row = await _source(agent_sessions, github_source)
    assert (row.status, row.error) == ("online", None)
    assert feature_notice(row.sync_state) == SECRET_SCANNING_UNAVAILABLE
    types = {e.event_type for e in await _raw_events(agent_sessions, github_source)}
    assert "github.dependabot_alert.open" in types
    assert "github.audit_log.repo_made_public" in types


async def test_a_malformed_alert_is_skipped_and_the_rest_is_ingested(
    github_source: PollableSource,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    cipher: CredentialCipher,
) -> None:
    alerts: list[Any] = fixture("dependabot_open.json")
    alerts.insert(1, {"state": "open", "repository": "pas un objet"})
    fake = standard_github().on("/orgs/acme-corp/dependabot/alerts", reply(200, alerts))
    poller, _ = _poller(agent_sessions, redis, cipher, fake)
    assert await poller.poll_source(github_source) is Outcome.SYNCED
    assert len(await _raw_events(agent_sessions, github_source)) == 8


async def test_the_poller_fingerprints_secrets_with_the_organization_salt(
    github_source: PollableSource,
    agent_sessions: Sessions,
    seed_sessions: Sessions,
    redis: aioredis.Redis,
    cipher: CredentialCipher,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    poller, _ = _poller(agent_sessions, redis, cipher, standard_github())
    assert await poller.poll_source(github_source) is Outcome.SYNCED

    async with tenant_session(seed_sessions, github_source.organization_id) as session:
        salt = (
            await session.execute(
                select(Organization.entity_salt).where(
                    Organization.id == github_source.organization_id
                )
            )
        ).scalar_one()
    findings = [
        e.normalized["finding"]
        for e in await _raw_events(agent_sessions, github_source)
        if e.event_type == "github.secret_scanning_alert.open"
    ]
    assert sorted(f.get("credential_fingerprint", "") for f in findings) == sorted(
        credential_fingerprint(salt, s) for s in SECRETS
    )
    # Ni le sel ni la valeur complète ne sortent : pas de requête journalisée qui les porte.
    assert salt not in caplog.text
    for secret in SECRETS:
        assert secret not in caplog.text

"""Connecteur AWS de bout en bout : base sous RLS, Redis, `ingest()` et le vrai poller.

Seul AWS est simulé (`FakeAws`). La source est créée comme le fait l'API (`insert_aws_source`,
credentials chiffrées), lue par le rôle des agents (`clearsoc_agents`) : `load_connector`
déchiffre et transmet le sel de l'organisation, le poller prend le verrou Redis de la source,
fait le backfill puis les polls.
"""

import json
import logging
import uuid
from typing import Any

import pytest
import redis.asyncio as aioredis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from aws_support import (
    ACCESS_KEY_ID,
    NOW,
    REGION,
    SECRET_ACCESS_KEY,
    FakeAws,
    client_error,
    standard_aws,
    sts,
)
from clearsoc_agents.poller import Outcome, Poller, PollerSettings
from clearsoc_connectors.aws import (
    GUARDDUTY_DISABLED,
    ROOT_KEY_REFUSED,
    AwsConnector,
    AwsCredentials,
    insert_aws_source,
)
from clearsoc_connectors.base import BaseConnector, feature_notice
from clearsoc_connectors.registry import load_connector
from clearsoc_db.models import Organization, RawEvent, Source
from clearsoc_db.repositories.sources import PollableSource
from clearsoc_db.tenancy import tenant_session
from clearsoc_shared.crypto import CredentialCipher
from clearsoc_shared.fingerprint import credential_fingerprint
from connectors_support import create_organization

pytestmark = pytest.mark.docker
Sessions = async_sessionmaker[AsyncSession]
EXPOSED_KEY = "AKIAIOSFODNN7EXAMPLE"


@pytest.fixture
def cipher() -> CredentialCipher:
    from cryptography.fernet import Fernet

    return CredentialCipher.from_keys([Fernet.generate_key().decode()])


@pytest.fixture
async def aws_source(seed_sessions: Sessions, cipher: CredentialCipher) -> PollableSource:
    org_id = await create_organization(seed_sessions)
    async with tenant_session(seed_sessions, org_id) as session:
        source_id = await insert_aws_source(
            session,
            cipher,
            org_id,
            name="Prod",
            credentials=AwsCredentials.parse(
                {
                    "access_key_id": ACCESS_KEY_ID,
                    "secret_access_key": SECRET_ACCESS_KEY,
                    "region": REGION,
                }
            ),
        )
    return PollableSource(organization_id=org_id, source_id=source_id)


def _poller(
    sessions: Sessions, redis: aioredis.Redis, cipher: CredentialCipher, fake: FakeAws
) -> Poller:
    async def load(organization_id: uuid.UUID, source_id: uuid.UUID) -> BaseConnector:
        connector = await load_connector(sessions, redis, cipher, organization_id, source_id)
        assert isinstance(connector, AwsConnector)
        connector.use_clients(fake.client)
        connector.context.clock = lambda: NOW
        return connector

    return Poller(sessions, redis, load, settings=PollerSettings(), utcnow=lambda: NOW)


async def _source(sessions: Sessions, ref: PollableSource) -> Source:
    async with tenant_session(sessions, ref.organization_id) as session:
        row = await session.get(Source, ref.source_id)
    assert row is not None
    return row


async def _raw(sessions: Sessions, ref: PollableSource) -> list[Any]:
    async with tenant_session(sessions, ref.organization_id) as session:
        return list(
            await session.execute(
                select(RawEvent.event_type, RawEvent.payload, RawEvent.normalized)
            )
        )


async def test_the_source_is_stored_encrypted_with_a_masked_account(
    aws_source: PollableSource, seed_sessions: Sessions, cipher: CredentialCipher
) -> None:
    row = await _source(seed_sessions, aws_source)
    assert (row.service, row.region, row.status) == ("aws", REGION, "syncing")
    assert row.account == f"{ACCESS_KEY_ID[:4]}••••{ACCESS_KEY_ID[-4:]} · {REGION}"
    assert row.credentials_encrypted is not None
    assert SECRET_ACCESS_KEY.encode() not in row.credentials_encrypted
    assert cipher.read_credentials(row.credentials_encrypted) == {
        "access_key_id": ACCESS_KEY_ID,
        "secret_access_key": SECRET_ACCESS_KEY,
        "region": REGION,
    }


async def test_poller_backfills_through_ingest_with_salted_fingerprints(
    aws_source: PollableSource,
    agent_sessions: Sessions,
    seed_sessions: Sessions,
    redis: aioredis.Redis,
    cipher: CredentialCipher,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    poller = _poller(agent_sessions, redis, cipher, standard_aws())
    assert await poller.poll_source(aws_source) is Outcome.SYNCED

    row = await _source(agent_sessions, aws_source)
    assert (row.status, row.error) == ("online", None)
    assert feature_notice(row.sync_state) is None
    events = await _raw(agent_sessions, aws_source)
    assert len(events) == 10  # 4 findings, 4 événements régionaux, 2 globaux (us-east-1)
    async with tenant_session(seed_sessions, aws_source.organization_id) as session:
        salt = (
            await session.execute(
                select(Organization.entity_salt).where(
                    Organization.id == aws_source.organization_id
                )
            )
        ).scalar_one()
    expected = credential_fingerprint(salt, EXPOSED_KEY)
    fingerprints = {e.normalized.get("actor", {}).get("credential_fingerprint") for e in events}
    assert expected in fingerprints

    stored = json.dumps([[e.payload, e.normalized] for e in events], ensure_ascii=False)
    stream = json.dumps(await redis.xrange("raw_events"), default=str)
    for secret in (EXPOSED_KEY, ACCESS_KEY_ID, SECRET_ACCESS_KEY, salt):
        assert secret not in stored
        assert secret not in stream
        assert secret not in caplog.text


async def test_guardduty_disabled_keeps_the_source_online_with_a_notice(
    aws_source: PollableSource,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    cipher: CredentialCipher,
) -> None:
    fake = standard_aws().on("guardduty", "list_detectors", {"DetectorIds": []})
    poller = _poller(agent_sessions, redis, cipher, fake)
    assert await poller.poll_source(aws_source) is Outcome.SYNCED
    row = await _source(agent_sessions, aws_source)
    assert (row.status, row.error) == ("online", None)
    assert feature_notice(row.sync_state) == GUARDDUTY_DISABLED
    assert {e.event_type.split(".")[1] for e in await _raw(agent_sessions, aws_source)} == {
        "cloudtrail_event"
    }


@pytest.mark.parametrize(
    ("fake", "message"),
    [
        (standard_aws().on("sts", "get_caller_identity", sts("root")), ROOT_KEY_REFUSED),
        (
            standard_aws().on(
                "sts", "get_caller_identity", client_error("InvalidClientTokenId", 403)
            ),
            None,
        ),
    ],
)
async def test_a_refused_key_puts_the_source_in_error(
    fake: FakeAws,
    message: str | None,
    aws_source: PollableSource,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    cipher: CredentialCipher,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    poller = _poller(agent_sessions, redis, cipher, fake)
    assert await poller.poll_source(aws_source) is Outcome.FAILED
    row = await _source(agent_sessions, aws_source)
    assert row.status == "error"
    assert row.error
    if message:
        assert row.error == message
    assert fake.operations() == ["sts.get_caller_identity"]
    assert SECRET_ACCESS_KEY not in caplog.text + row.error
    assert "détail renvoyé par AWS" not in caplog.text + row.error


async def test_a_regional_source_sees_global_iam_events_through_us_east_1(
    aws_source: PollableSource,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    cipher: CredentialCipher,
) -> None:
    fake = standard_aws()  # la source est en eu-west-3
    poller = _poller(agent_sessions, redis, cipher, fake)
    assert await poller.poll_source(aws_source) is Outcome.SYNCED
    created = [
        e
        for e in await _raw(agent_sessions, aws_source)
        if e.payload.get("EventName") == "CreateUser"
    ]
    assert len(created) == 1
    assert created[0].payload["detail"]["awsRegion"] == "us-east-1"
    assert created[0].normalized["actor"]["credential_fingerprint"].startswith("hmac-sha256:")
    assert fake.kwargs("lookup_events", "cloudtrail@us-east-1")


async def test_an_event_returned_by_both_reads_gives_a_single_alert(
    aws_source: PollableSource,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
) -> None:
    """Même `EventId` renvoyé par la lecture régionale et par la lecture us-east-1 (AWS ne le
    fait pas, mais rien ne l'interdit) : deux événements bruts, une seule alerte."""
    from aws_support import global_events
    from clearsoc_agents.triage import TriageAgent
    from clearsoc_connectors import aws
    from clearsoc_connectors.ingest import SourceRef, ingest
    from clearsoc_db.models import Alert
    from clearsoc_queue.streams import Delivery, StreamMessage

    source = SourceRef(aws_source.organization_id, aws_source.source_id)
    triage = TriageAgent(agent_sessions, redis)
    item = global_events()[0]
    for n, feed in enumerate((aws.Feed.CLOUDTRAIL, aws.Feed.CLOUDTRAIL_GLOBAL), start=1):
        record = aws.raw_record(feed, item, "s" * 64)
        raw_id = await ingest(
            agent_sessions,
            redis,
            source,
            payload=record.payload,
            event=aws.normalize_record(record),
            event_type=record.event_type,
        )
        message = StreamMessage(organization_id=source.organization_id, raw_event_id=raw_id)
        await triage.process(Delivery(message, f"0-{n}", 1))
    async with tenant_session(agent_sessions, source.organization_id) as session:
        alerts = (await session.execute(select(Alert.id))).all()
    assert len(alerts) == 1

"""BaseConnector : backfill reprenable, retry, limite de débit, statut de la source.

Un faux connecteur sert des pages en mémoire ; tout le reste est réel (Postgres sous RLS,
Redis, `ingest()`). L'horloge et l'attente sont simulées : aucun test ne dort vraiment.
"""

import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any, ClassVar

import pytest
import redis.asyncio as aioredis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from clearsoc_connectors.base import (
    UNEXPECTED_ERROR_MESSAGE,
    BaseConnector,
    ConnectorContext,
    Page,
    PermanentError,
    Permission,
    PermissionReport,
    RateLimit,
    RawRecord,
    RetryPolicy,
    TransientError,
)
from clearsoc_connectors.ingest import SourceRef
from clearsoc_db.models import RawEvent, Source
from clearsoc_db.tenancy import tenant_session
from clearsoc_shared.enums import Service, SourceStatus
from clearsoc_shared.ocsf import OcsfEvent, parse_ocsf
from connectors_support import create_organization

pytestmark = pytest.mark.docker

NOW = datetime(2027, 1, 15, 8, 0, tzinfo=UTC)
Sessions = async_sessionmaker[AsyncSession]


class FakeTime:
    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


class Interrupted(Exception):  # noqa: N818 - simule un crash du processus
    pass


class FakeConnector(BaseConnector):
    SERVICE: ClassVar[Service] = Service.GITHUB
    DISPLAY_NAME: ClassVar[str] = "Faux"
    REQUIRED_PERMISSIONS: ClassVar[tuple[Permission, ...]] = (
        Permission("alerts:read", "Lire les alertes de sécurité de la source de test."),
    )
    RATE_LIMIT: ClassVar[RateLimit] = RateLimit(max_calls=1_000, per_seconds=1)
    RETRY: ClassVar[RetryPolicy] = RetryPolicy(max_attempts=4, base_delay=2, max_delay=10)

    def __init__(self, context: ConnectorContext, pages: list[list[str]]) -> None:
        super().__init__(context)
        self.pages = pages
        self.calls: list[tuple[str | None, bool]] = []
        self.failures: dict[int, list[Exception]] = {}

    async def connect(self) -> None:
        return None

    async def validate_permissions(self) -> PermissionReport:
        return PermissionReport(ok=True)

    async def fetch_page(self, *, since: datetime, cursor: str | None, backfill: bool) -> Page:
        self.calls.append((cursor, backfill))
        index = int(cursor or 0)
        pending = self.failures.get(index)
        if pending:
            raise pending.pop(0)
        next_cursor = str(index + 1) if index + 1 < len(self.pages) else None
        records = [RawRecord("fake.alert", {"uid": uid}) for uid in self.pages[index]]
        return Page(records, next_cursor)

    def normalize(self, record: RawRecord) -> OcsfEvent:
        uid = record.payload["uid"]
        if uid == "invalide":
            raise ValueError("normalisation impossible")
        return parse_ocsf(
            {
                "class_uid": 2001,
                "category_uid": 2,
                "activity_id": 1,
                "severity_id": 3,
                "time": NOW.isoformat(),
                "message": f"alerte {uid}",
                "metadata": {"service": "github", "original_event_id": uid},
            }
        )

    async def disconnect(self) -> None:
        return None


async def _source(sessions: Sessions, org_id: uuid.UUID) -> uuid.UUID:
    source_id = uuid.uuid4()
    async with tenant_session(sessions, org_id) as session:
        session.add(
            Source(
                id=source_id,
                organization_id=org_id,
                service="github",
                name="acme-corp",
                account="acme-corp",
            )
        )
    return source_id


Factory = Callable[..., FakeConnector]


@pytest.fixture
async def make_connector(
    seed_sessions: Sessions, agent_sessions: Sessions, redis: aioredis.Redis
) -> Callable[..., Any]:
    org_id = await create_organization(seed_sessions)
    source_id = await _source(seed_sessions, org_id)
    time = FakeTime()

    async def factory(pages: list[list[str]]) -> FakeConnector:
        # Relit l'état en base, comme le ferait le poller après un redémarrage.
        async with tenant_session(agent_sessions, org_id) as session:
            row = await session.get(Source, source_id)
        assert row is not None
        context = ConnectorContext(
            source=SourceRef(org_id, source_id),
            sessions=agent_sessions,
            redis=redis,
            sync_state=dict(row.sync_state),
            clock=lambda: NOW,
            monotonic=time.monotonic,
            sleep=time.sleep,
            jitter=lambda: 1.0,
        )
        connector = FakeConnector(context, pages)
        connector.fake_time = time  # type: ignore[attr-defined]
        return connector

    return factory


async def _ingested(connector: BaseConnector) -> list[tuple[str, str]]:
    source = connector.context.source
    async with tenant_session(connector.context.sessions, source.organization_id) as session:
        rows = (await session.execute(select(RawEvent.payload, RawEvent.origin))).all()
    return sorted((row.payload["uid"], row.origin) for row in rows)


async def _source_row(connector: BaseConnector) -> Source:
    source = connector.context.source
    async with tenant_session(connector.context.sessions, source.organization_id) as session:
        row = await session.get(Source, source.source_id)
    assert row is not None
    return row


PAGES = [["a1", "a2"], ["b1", "b2"], ["c1"]]


async def test_backfill_walks_every_page_through_ingest(
    make_connector: Callable[..., Any], redis: aioredis.Redis
) -> None:
    connector = await make_connector(PAGES)
    result = await connector.backfill(NOW - timedelta(days=30))

    assert result.status is SourceStatus.ONLINE
    assert (result.ingested, result.pages) == (5, 3)
    assert await _ingested(connector) == [
        (uid, "backfill") for uid in ("a1", "a2", "b1", "b2", "c1")
    ]
    assert await redis.xlen("raw_events") == 5
    row = await _source_row(connector)
    assert row.status == "online"
    assert row.error is None
    assert row.last_sync_at == NOW
    assert row.sync_state["backfill"]["done"] is True
    assert all(backfill for _, backfill in connector.calls)


async def test_interrupted_backfill_resumes_from_the_saved_cursor(
    make_connector: Callable[..., Any],
) -> None:
    first = await make_connector(PAGES)
    first.failures[2] = [Interrupted()]  # crash en lisant la 3e page
    with pytest.raises(Interrupted):
        await first.backfill(NOW - timedelta(days=30))
    assert (await _source_row(first)).sync_state["backfill"]["cursor"] == "2"

    # « Redémarrage » : nouvelle instance, état relu en base.
    second = await make_connector(PAGES)
    result = await second.backfill(NOW - timedelta(days=30))

    assert result.status is SourceStatus.ONLINE
    assert second.calls == [("2", True)]  # les pages déjà ingérées ne sont pas relues
    assert [uid for uid, _ in await _ingested(second)] == ["a1", "a2", "b1", "b2", "c1"]


async def test_finished_backfill_is_not_run_again(make_connector: Callable[..., Any]) -> None:
    since = NOW - timedelta(days=30)
    await (await make_connector(PAGES)).backfill(since)
    again = await make_connector(PAGES)
    await again.backfill(since)
    assert again.calls == []


async def test_backfill_never_goes_further_back_than_backfill_days(
    make_connector: Callable[..., Any],
) -> None:
    connector = await make_connector([["a1"]])
    await connector.backfill(NOW - timedelta(days=365))
    saved = (await _source_row(connector)).sync_state["backfill"]["since"]
    assert datetime.fromisoformat(saved) == NOW - timedelta(days=FakeConnector.BACKFILL_DAYS)


async def test_source_is_syncing_during_backfill(make_connector: Callable[..., Any]) -> None:
    connector = await make_connector(PAGES)
    seen: list[str] = []
    original = connector.fetch_page

    async def spy(**kwargs: Any) -> Page:
        seen.append((await _source_row(connector)).status)
        return await original(**kwargs)

    connector.fetch_page = spy  # type: ignore[method-assign]
    await connector.backfill(NOW - timedelta(days=1))
    assert seen == ["syncing"] * 3
    assert (await _source_row(connector)).status == "online"


async def test_transient_errors_are_retried_with_backoff(
    make_connector: Callable[..., Any],
) -> None:
    connector = await make_connector(PAGES)
    connector.failures[1] = [TransientError("API indisponible"), TransientError("encore")]
    result = await connector.backfill(NOW - timedelta(days=1))

    assert result.status is SourceStatus.ONLINE
    assert result.ingested == 5
    # base 2 s, doublée à chaque essai (gigue fixée au maximum par le test).
    assert connector.fake_time.sleeps == [2, 4]


async def test_retry_after_from_the_source_is_respected(
    make_connector: Callable[..., Any],
) -> None:
    connector = await make_connector(PAGES)
    connector.failures[0] = [TransientError("limite atteinte", retry_after=42)]
    await connector.backfill(NOW - timedelta(days=1))
    assert connector.fake_time.sleeps == [42]


async def test_too_many_transient_errors_put_the_source_in_error(
    make_connector: Callable[..., Any],
) -> None:
    connector = await make_connector(PAGES)
    message = "GitHub ne répond plus. Nouvel essai au prochain cycle."
    connector.failures[1] = [TransientError(message) for _ in range(4)]
    result = await connector.backfill(NOW - timedelta(days=1))

    assert result.status is SourceStatus.ERROR
    row = await _source_row(connector)
    assert (row.status, row.error) == ("error", message)
    assert row.sync_state["backfill"]["cursor"] == "1"  # reprise possible au prochain cycle


async def test_permanent_error_stores_the_actionable_message_without_retry(
    make_connector: Callable[..., Any],
) -> None:
    connector = await make_connector(PAGES)
    message = "Le jeton a été révoqué. Créez-en un nouveau avec le scope security_events."
    connector.failures[0] = [PermanentError(message)]
    result = await connector.backfill(NOW - timedelta(days=1))

    assert result.status is SourceStatus.ERROR
    assert connector.fake_time.sleeps == []
    assert (await _source_row(connector)).error == message


async def test_unexpected_error_message_is_never_stored(
    make_connector: Callable[..., Any], caplog: pytest.LogCaptureFixture
) -> None:
    connector = await make_connector(PAGES)
    leaky = "https://api.example.com/?token=ghp_" + "S" * 36
    connector.failures[0] = [RuntimeError(leaky)]
    with pytest.raises(RuntimeError):
        await connector.backfill(NOW - timedelta(days=1))

    row = await _source_row(connector)
    assert (row.status, row.error) == ("error", UNEXPECTED_ERROR_MESSAGE)
    assert "ghp_" not in caplog.text


async def test_invalid_record_is_skipped_without_stopping_the_sync(
    make_connector: Callable[..., Any],
) -> None:
    connector = await make_connector([["a1", "invalide", "a2"]])
    result = await connector.backfill(NOW - timedelta(days=1))
    assert (result.status, result.ingested, result.rejected) == (SourceStatus.ONLINE, 2, 1)


async def test_rate_limit_spaces_out_calls(make_connector: Callable[..., Any]) -> None:
    connector = await make_connector([["x"]] * 6)
    connector.RATE_LIMIT = RateLimit(max_calls=2, per_seconds=10)  # type: ignore[misc]
    connector._throttle = type(connector._throttle)(connector.RATE_LIMIT, connector.context)
    await connector.backfill(NOW - timedelta(days=1))
    # Rafale de 2, puis un appel toutes les 5 s.
    assert connector.fake_time.sleeps == pytest.approx([5, 5, 5, 5])


async def test_poll_ingests_as_live_and_moves_its_window_forward(
    make_connector: Callable[..., Any],
) -> None:
    connector = await make_connector([["p1"], ["p2"]])
    result = await connector.poll()

    assert result.status is SourceStatus.ONLINE
    assert await _ingested(connector) == [("p1", "live"), ("p2", "live")]
    assert all(not backfill for _, backfill in connector.calls)
    state = (await _source_row(connector)).sync_state["poll"]
    assert state == {"since": NOW.isoformat(), "cursor": None}

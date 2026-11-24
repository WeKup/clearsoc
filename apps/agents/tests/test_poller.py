"""Poller : verrou Redis par source, backoff exponentiel, backfill avant poll, pannes isolées."""

import asyncio
import uuid
from datetime import datetime
from typing import Any, ClassVar

import pytest
import redis.asyncio as aioredis
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from agents_support import add_source, create_org_with_source
from clearsoc_agents.poller import Outcome, Poller, PollerSettings, SourceLock
from clearsoc_connectors.base import (
    BaseConnector,
    ConnectorContext,
    ConnectorMode,
    Page,
    PermanentError,
    Permission,
    PermissionReport,
    RawRecord,
)
from clearsoc_connectors.ingest import SourceRef
from clearsoc_connectors.registry import UnknownConnector
from clearsoc_db.models import Source
from clearsoc_db.repositories.sources import list_pollable_sources
from clearsoc_db.tenancy import tenant_session
from clearsoc_shared.enums import Service
from clearsoc_shared.ocsf import OcsfEvent

pytestmark = pytest.mark.docker

Sessions = async_sessionmaker[AsyncSession]


class FakeConnector(BaseConnector):
    SERVICE: ClassVar[Service] = Service.GITHUB
    DISPLAY_NAME: ClassVar[str] = "Connecteur de test"
    REQUIRED_PERMISSIONS: ClassVar[tuple[Permission, ...]] = (
        Permission("read:test", "Lecture des alertes de test, et rien d'autre."),
    )

    calls: ClassVar[list[tuple[uuid.UUID, str]]] = []
    failing: ClassVar[set[uuid.UUID]] = set()
    gate: ClassVar[asyncio.Event | None] = None

    async def connect(self) -> None:
        self._record("connect")

    async def validate_permissions(self) -> PermissionReport:
        return PermissionReport(ok=True)

    async def fetch_page(self, *, since: datetime, cursor: str | None, backfill: bool) -> Page:
        self._record("backfill" if backfill else "poll")
        if self.gate is not None:
            await self.gate.wait()
        if self.context.source.source_id in self.failing:
            raise PermanentError("Le jeton a été révoqué : reconnectez la source.")
        return Page(records=[], next_cursor=None)

    def normalize(self, record: RawRecord) -> OcsfEvent:
        raise AssertionError("aucun enregistrement dans ces tests")

    async def disconnect(self) -> None:
        self._record("disconnect")

    def _record(self, what: str) -> None:
        self.calls.append((self.context.source.source_id, what))


class PushConnector(FakeConnector):
    MODE: ClassVar[ConnectorMode] = ConnectorMode.PUSH


@pytest.fixture(autouse=True)
def _reset_fake() -> None:
    FakeConnector.calls = []
    FakeConnector.failing = set()
    FakeConnector.gate = None


class Clock:
    def __init__(self) -> None:
        self.now = 1_000.0

    def __call__(self) -> float:
        return self.now


def make_poller(
    sessions: Sessions,
    redis: aioredis.Redis,
    *sources: SourceRef,
    clock: Clock | None = None,
    connector: type[BaseConnector] = FakeConnector,
    **settings: Any,
) -> Poller:
    """Un poller qui ne charge que les sources du test : la base de test est partagée par toute
    la session, les sources des autres tests sont écartées sans requête."""
    mine = {s.source_id for s in sources}

    async def load(org: uuid.UUID, source_id: uuid.UUID) -> BaseConnector:
        if source_id not in mine:
            raise UnknownConnector("source d'un autre test")
        async with tenant_session(sessions, org) as session:
            source = await session.get(Source, source_id)
        assert source is not None
        if source.account == "indisponible":
            raise UnknownConnector("connecteur pas encore disponible")
        context = ConnectorContext(
            source=SourceRef(org, source_id),
            sessions=sessions,
            redis=redis,
            sync_state=dict(source.sync_state),
        )
        return connector(context)

    return Poller(
        sessions,
        redis,
        load,
        settings=PollerSettings(**settings),
        clock=clock or Clock(),
        jitter=lambda: 1.0,  # palier plein : délais exacts
    )


def _whats(source_id: uuid.UUID) -> list[str]:
    return [what for sid, what in FakeConnector.calls if sid == source_id]


async def test_lists_active_real_sources_of_every_organization(
    seed_sessions: Sessions, agent_sessions: Sessions
) -> None:
    a = await create_org_with_source(seed_sessions, "A")
    b = await create_org_with_source(seed_sessions, "B")
    demo = await add_source(seed_sessions, a.organization_id, is_demo=True)
    disabled = await add_source(seed_sessions, b.organization_id, enabled=False)
    async with agent_sessions() as session, session.begin():
        listed = {(s.organization_id, s.source_id) for s in await list_pollable_sources(session)}
    assert (a.organization_id, a.source_id) in listed
    assert (b.organization_id, b.source_id) in listed
    assert (demo.organization_id, demo.source_id) not in listed
    assert (disabled.organization_id, disabled.source_id) not in listed


async def test_backfill_runs_first_then_poll(
    seed_sessions: Sessions, agent_sessions: Sessions, redis: aioredis.Redis
) -> None:
    source = await create_org_with_source(seed_sessions)
    clock = Clock()
    poller = make_poller(agent_sessions, redis, source, clock=clock)

    outcomes = await poller.tick()
    assert outcomes[source.source_id] is Outcome.SYNCED
    assert _whats(source.source_id) == ["connect", "backfill", "disconnect"]

    clock.now += 60  # pas encore l'heure (POLL_INTERVAL = 5 min)
    assert source.source_id not in await poller.tick()
    clock.now += 5 * 60
    await poller.tick()
    assert _whats(source.source_id)[-3:] == ["connect", "poll", "disconnect"]
    async with tenant_session(agent_sessions, source.organization_id) as session:
        state = (
            await session.execute(select(Source.sync_state).where(Source.id == source.source_id))
        ).scalar_one()
    assert state["backfill"]["done"] is True


async def test_unfinished_backfill_keeps_its_period(
    seed_sessions: Sessions, agent_sessions: Sessions, redis: aioredis.Redis
) -> None:
    """Une période déjà engagée est reprise telle quelle : sinon le backfill repartirait de zéro."""
    source = await create_org_with_source(seed_sessions)
    since = "2026-09-01T00:00:00+00:00"
    async with tenant_session(agent_sessions, source.organization_id) as session:
        await session.execute(
            update(Source).values(
                sync_state={"backfill": {"since": since, "cursor": "page-3", "done": False}}
            )
        )
    seen: list[datetime] = []

    class Recording(FakeConnector):
        async def fetch_page(self, *, since: datetime, cursor: str | None, backfill: bool) -> Page:
            seen.append(since)
            assert cursor == "page-3"
            return Page(records=[], next_cursor=None)

    poller = make_poller(agent_sessions, redis, source, connector=Recording)
    poller.utcnow = lambda: datetime.fromisoformat("2026-11-07T00:00:00+00:00")
    await poller.tick()
    assert seen == [datetime.fromisoformat(since)]


async def test_one_poll_at_a_time_per_source(
    seed_sessions: Sessions, agent_sessions: Sessions, redis: aioredis.Redis
) -> None:
    """Deux pollers (deux instances du runner) sur la même source : un seul l'interroge."""
    source = await create_org_with_source(seed_sessions)
    FakeConnector.gate = asyncio.Event()
    first = make_poller(agent_sessions, redis, source)
    second = make_poller(agent_sessions, redis, source)

    running = asyncio.create_task(first.tick())
    lock_key = f"poller:lock:{source.source_id}"
    # Le premier prend le verrou puis reste bloqué dans fetch_page. Attente bornée plutôt
    # qu'un délai fixe : sous la charge de la suite complète, 0,2 s ne suffisait pas toujours.
    for _ in range(100):
        if await redis.exists(lock_key):
            break
        await asyncio.sleep(0.05)
    assert 0 < await redis.pttl(lock_key) <= 15 * 60 * 1000
    assert (await second.tick())[source.source_id] is Outcome.LOCKED

    FakeConnector.gate.set()
    assert (await running)[source.source_id] is Outcome.SYNCED
    assert _whats(source.source_id).count("backfill") == 1
    assert not await redis.exists(lock_key)  # libéré


async def test_failing_source_backs_off_exponentially_up_to_the_cap(
    seed_sessions: Sessions, agent_sessions: Sessions, redis: aioredis.Redis
) -> None:
    source = await create_org_with_source(seed_sessions)
    FakeConnector.failing = {source.source_id}
    clock = Clock()
    poller = make_poller(
        agent_sessions, redis, source, clock=clock, base_backoff_seconds=60, max_backoff_seconds=300
    )

    delays = []
    for _ in range(5):
        outcome = (await poller.tick())[source.source_id]
        assert outcome is Outcome.FAILED
        delays.append(poller.next_due(source.source_id) - clock.now)
        clock.now += 1
        assert source.source_id not in await poller.tick()  # pas avant l'échéance
        clock.now = poller.next_due(source.source_id)
    assert delays == [60, 120, 240, 300, 300]
    assert not await redis.exists(f"poller:lock:{source.source_id}")

    FakeConnector.failing = set()  # la source revient : backoff remis à zéro
    assert (await poller.tick())[source.source_id] is Outcome.SYNCED
    assert poller.next_due(source.source_id) - clock.now == 5 * 60


async def test_a_failing_source_does_not_block_the_others(
    seed_sessions: Sessions, agent_sessions: Sessions, redis: aioredis.Redis
) -> None:
    broken = await create_org_with_source(seed_sessions, "A")
    healthy = await create_org_with_source(seed_sessions, "B")
    FakeConnector.failing = {broken.source_id}

    class Exploding(FakeConnector):
        async def connect(self) -> None:
            if self.context.source.source_id == broken.source_id:
                raise RuntimeError("bug du connecteur")

    outcomes = await make_poller(agent_sessions, redis, broken, healthy, connector=Exploding).tick()
    assert outcomes[broken.source_id] is Outcome.FAILED
    assert outcomes[healthy.source_id] is Outcome.SYNCED


async def test_push_and_unavailable_sources_are_not_polled(
    seed_sessions: Sessions, agent_sessions: Sessions, redis: aioredis.Redis
) -> None:
    pushed = await create_org_with_source(seed_sessions, "A")
    poller = make_poller(agent_sessions, redis, pushed, connector=PushConnector)
    assert (await poller.tick())[pushed.source_id] is Outcome.NOT_POLLED
    assert _whats(pushed.source_id) == []

    unavailable = await create_org_with_source(seed_sessions, "B")
    async with tenant_session(seed_sessions, unavailable.organization_id) as session:
        await session.execute(update(Source).values(account="indisponible"))
    outcomes = await make_poller(agent_sessions, redis, unavailable).tick()
    assert outcomes[unavailable.source_id] is Outcome.NOT_POLLED
    assert not await redis.exists(f"poller:lock:{unavailable.source_id}")


async def test_lock_is_only_released_by_its_owner(redis: aioredis.Redis) -> None:
    source_id = uuid.uuid4()
    mine = SourceLock(redis, source_id, ttl_seconds=60)
    theirs = SourceLock(redis, source_id, ttl_seconds=60)
    assert await mine.acquire()
    assert not await theirs.acquire()
    await theirs.release()  # pas le sien : sans effet
    assert await redis.get(mine.key) == mine.token
    await mine.release()
    assert not await redis.exists(mine.key)


async def test_poller_stops_on_request(agent_sessions: Sessions, redis: aioredis.Redis) -> None:
    poller = make_poller(agent_sessions, redis, tick_seconds=0.05)
    stop = asyncio.Event()
    task = asyncio.create_task(poller.run(stop))
    await asyncio.sleep(0.2)
    stop.set()
    # L'arrêt attend la fin du tour en cours (base de données) : sous charge, une seconde ne
    # suffit pas. On borne largement ; ce qui compte, c'est que le poller s'arrête.
    await asyncio.wait_for(task, timeout=20)

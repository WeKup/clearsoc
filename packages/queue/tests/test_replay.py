"""Rejeu depuis raw_events : un message coupé par MAXLEN n'est jamais perdu pour de bon."""

import asyncio
import uuid
from datetime import UTC, datetime, timedelta

import pytest
import redis.asyncio as aioredis
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from clearsoc_db.models import RawEvent
from clearsoc_db.tenancy import tenant_session
from clearsoc_queue.replay import ReplayStalledError, build_parser, replay_raw_events
from clearsoc_queue.streams import StreamMessage, publish
from db_factories import OrgGraph, seed_org
from queue_support import GROUP, STREAM, Recorder, make_consumer

pytestmark = pytest.mark.docker

T0 = datetime(2026, 11, 6, 12, 0, tzinfo=UTC)


async def add_raw_events(
    sessions: async_sessionmaker[AsyncSession], graph: OrgGraph, count: int, *, start: datetime = T0
) -> list[uuid.UUID]:
    ids: list[uuid.UUID] = []
    async with tenant_session(sessions, graph.org_id) as s:
        for i in range(count):
            event = RawEvent(
                id=uuid.uuid4(),
                organization_id=graph.org_id,
                source_id=graph.source_id,
                event_type="test",
                payload={"n": i},
                normalized={"class_uid": 2001},
                received_at=start + timedelta(seconds=i),
            )
            s.add(event)
            ids.append(event.id)
    return ids


async def stream_ids(redis: aioredis.Redis) -> list[tuple[str, str]]:
    return [(f["organization_id"], f["raw_event_id"]) for _id, f in await redis.xrange(STREAM)]


async def test_replay_publishes_only_unprocessed_events_of_the_requested_organization(
    seed_sessions: async_sessionmaker[AsyncSession],
    agent_sessions: async_sessionmaker[AsyncSession],
    redis: aioredis.Redis,
) -> None:
    org_a = await seed_org(seed_sessions, "a")  # 1 événement DÉJÀ traité (il a une alerte)
    org_b = await seed_org(seed_sessions, "b")
    new_a = await add_raw_events(agent_sessions, org_a, 3)
    await add_raw_events(agent_sessions, org_b, 2)

    report = await replay_raw_events(
        agent_sessions, redis, org_a.org_id, since=datetime(2020, 1, 1, tzinfo=UTC)
    )

    assert report.published == 3
    published = await stream_ids(redis)
    assert sorted(raw for _, raw in published) == sorted(str(i) for i in new_a)
    assert {org for org, _ in published} == {str(org_a.org_id)}  # jamais l'autre organisation
    assert str(org_a.raw_event_id) not in {raw for _, raw in published}


async def test_replay_all_includes_already_processed_events(
    seed_sessions: async_sessionmaker[AsyncSession],
    agent_sessions: async_sessionmaker[AsyncSession],
    redis: aioredis.Redis,
) -> None:
    org = await seed_org(seed_sessions, "all")
    await add_raw_events(agent_sessions, org, 2)
    report = await replay_raw_events(
        agent_sessions,
        redis,
        org.org_id,
        since=datetime(2020, 1, 1, tzinfo=UTC),
        only_unprocessed=False,
    )
    assert report.published == 3  # 2 nouveaux + celui de seed_org (qui a une alerte)


async def test_dry_run_counts_without_publishing(
    seed_sessions: async_sessionmaker[AsyncSession],
    agent_sessions: async_sessionmaker[AsyncSession],
    redis: aioredis.Redis,
) -> None:
    org = await seed_org(seed_sessions, "dry")
    await add_raw_events(agent_sessions, org, 4)
    report = await replay_raw_events(
        agent_sessions, redis, org.org_id, since=datetime(2020, 1, 1, tzinfo=UTC), dry_run=True
    )
    assert report.published == 4
    assert await redis.xlen(STREAM) == 0


async def test_since_and_until_select_a_time_window(
    seed_sessions: async_sessionmaker[AsyncSession],
    agent_sessions: async_sessionmaker[AsyncSession],
    redis: aioredis.Redis,
) -> None:
    org = await seed_org(seed_sessions, "window")
    ids = await add_raw_events(agent_sessions, org, 10)  # une par seconde à partir de T0
    report = await replay_raw_events(
        agent_sessions,
        redis,
        org.org_id,
        since=T0 + timedelta(seconds=3),
        until=T0 + timedelta(seconds=7),
        batch_size=2,  # plusieurs lots : la pagination ne saute ni ne répète rien
    )
    assert report.published == 4
    assert [raw for _, raw in await stream_ids(redis)] == [str(i) for i in ids[3:7]]


async def test_replay_requires_timezone_aware_dates(
    agent_sessions: async_sessionmaker[AsyncSession], redis: aioredis.Redis
) -> None:
    with pytest.raises(ValueError, match="fuseau"):
        await replay_raw_events(
            agent_sessions,
            redis,
            uuid.uuid4(),
            since=datetime(2026, 11, 6),  # noqa: DTZ001
        )
    with pytest.raises(SystemExit):
        build_parser().parse_args(
            ["--organization-id", str(uuid.uuid4()), "--since", "2026-11-06T00:00:00"]
        )


async def test_message_cut_by_maxlen_is_recovered_by_replay_exactly_once(
    seed_sessions: async_sessionmaker[AsyncSession],
    agent_sessions: async_sessionmaker[AsyncSession],
    redis: aioredis.Redis,
) -> None:
    """Le scénario complet : MAXLEN coupe 20 messages sur 30, le rejeu les récupère,
    et ceux qui avaient survécu ne sont pas traités une seconde fois."""
    org = await seed_org(seed_sessions, "maxlen")
    ids = await add_raw_events(agent_sessions, org, 30)
    maxlen = 10

    for raw_id in ids:  # l'ingestion publie plus vite que le consumer ne lit
        message = StreamMessage(organization_id=org.org_id, raw_event_id=raw_id)
        await publish(redis, STREAM, message, maxlen=maxlen, approximate=False)
    assert await redis.xlen(STREAM) == maxlen  # 20 messages ont disparu de Redis

    handled = Recorder()
    consumer = await make_consumer(redis, handled, maxlen=maxlen)
    await consumer.poll_once()
    assert len(handled.calls) == maxlen
    stop = asyncio.Event()
    runner = asyncio.create_task(consumer.run(stop))

    report = await replay_raw_events(
        agent_sessions,
        redis,
        org.org_id,
        since=datetime(2020, 1, 1, tzinfo=UTC),
        maxlen=maxlen,
        batch_size=3,
        poll_interval=0.02,
        wait_timeout=20,
    )
    for _ in range(200):
        if {d.message.raw_event_id for d in handled.calls} == set(ids):
            break
        await asyncio.sleep(0.05)
    stop.set()
    await asyncio.wait_for(runner, timeout=5)

    assert report.published == 30
    assert {d.message.raw_event_id for d in handled.calls} == set(ids)  # plus rien de perdu
    assert len(handled.calls) == 30  # et aucun doublon de traitement


async def test_replay_stops_instead_of_overflowing_when_the_consumer_is_stuck(
    seed_sessions: async_sessionmaker[AsyncSession],
    agent_sessions: async_sessionmaker[AsyncSession],
    redis: aioredis.Redis,
) -> None:
    org = await seed_org(seed_sessions, "stalled")
    await add_raw_events(agent_sessions, org, 20)
    await make_consumer(redis, Recorder())  # un groupe existe, mais personne ne lit
    for _ in range(6):
        await publish(
            redis,
            STREAM,
            StreamMessage(organization_id=org.org_id, raw_event_id=uuid.uuid4()),
            maxlen=10,
            approximate=False,
        )

    with pytest.raises(ReplayStalledError, match=GROUP):
        await replay_raw_events(
            agent_sessions,
            redis,
            org.org_id,
            since=datetime(2020, 1, 1, tzinfo=UTC),
            maxlen=10,
            batch_size=3,
            poll_interval=0.01,
            wait_timeout=0.1,
        )
    assert await redis.xlen(STREAM) == 6  # rien n'a été ajouté par-dessus

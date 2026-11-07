"""Flux Redis : aller-retour, reprise après crash, dead letter, idempotence, MAXLEN."""

import asyncio
import logging
import uuid

import pytest
import redis.asyncio as aioredis

from clearsoc_queue.streams import (
    Delivery,
    PermanentFailure,
    backlog,
    dead_letter_stream,
    publish,
    warn_if_near_limit,
)
from clearsoc_shared.ocsf import MAX_EVENT_BYTES, parse_ocsf_json
from queue_support import GROUP, STREAM, Recorder, make_consumer, new_message

pytestmark = pytest.mark.docker


async def pending_count(redis: aioredis.Redis) -> int:
    info = await redis.xpending(STREAM, GROUP)
    return int(info["pending"])


async def dead_entries(redis: aioredis.Redis) -> list[dict[str, str]]:
    return [fields for _id, fields in await redis.xrange(dead_letter_stream(STREAM))]


# --- Aller-retour --------------------------------------------------------------


async def test_round_trip(redis: aioredis.Redis) -> None:
    recorder = Recorder()
    consumer = await make_consumer(redis, recorder)
    message = new_message()
    await publish(redis, STREAM, message)

    assert await consumer.poll_once() == 1

    assert [d.message for d in recorder.calls] == [message]
    assert recorder.calls[0].delivery_count == 1
    assert await pending_count(redis) == 0


async def test_messages_published_before_the_group_exists_are_read(
    redis: aioredis.Redis,
) -> None:
    message = new_message()
    await publish(redis, STREAM, message)
    recorder = Recorder()
    consumer = await make_consumer(redis, recorder)  # le groupe naît après le message
    await consumer.poll_once()
    assert [d.message for d in recorder.calls] == [message]


# --- Reprise après crash -------------------------------------------------------


async def test_unacknowledged_message_is_taken_over_by_another_consumer(
    redis: aioredis.Redis,
) -> None:
    message = new_message()
    await publish(redis, STREAM, message)
    await make_consumer(redis, Recorder(), name="crashed")
    # Le consumer lit le message puis meurt : il n'est jamais acquitté.
    await redis.xreadgroup(GROUP, "crashed", {STREAM: ">"}, count=10)
    assert await pending_count(redis) == 1

    recorder = Recorder()
    survivor = await make_consumer(redis, recorder, name="survivor")
    await survivor.poll_once()

    assert [d.message for d in recorder.calls] == [message]
    assert recorder.calls[0].delivery_count == 2  # deuxième livraison
    assert await pending_count(redis) == 0


async def test_recent_pending_message_is_not_stolen(redis: aioredis.Redis) -> None:
    """Tant que le premier consumer a du temps (min_idle), personne ne lui prend son message."""
    await publish(redis, STREAM, new_message())
    await make_consumer(redis, Recorder(), name="slow", min_idle_ms=60_000)
    await redis.xreadgroup(GROUP, "slow", {STREAM: ">"}, count=10)
    recorder = Recorder()
    other = await make_consumer(redis, recorder, name="other", min_idle_ms=60_000)
    await other.poll_once()
    assert recorder.calls == []


# --- Message toxique -----------------------------------------------------------


async def test_poison_message_goes_to_dead_letter_and_does_not_block_the_flow(
    redis: aioredis.Redis,
) -> None:
    poison, healthy = new_message(), new_message()

    async def explode(delivery: Delivery) -> None:
        if delivery.message == poison:
            raise ValueError("secret=AKIAIOSFODNN7EXAMPLE")

    recorder = Recorder(explode)
    consumer = await make_consumer(redis, recorder, max_deliveries=3)
    await publish(redis, STREAM, poison)
    await publish(redis, STREAM, healthy)

    for _ in range(6):
        await consumer.poll_once()

    attempts = [d for d in recorder.calls if d.message == poison]
    assert len(attempts) == 3  # max_deliveries, pas une de plus
    assert [d.message for d in recorder.calls if d.message == healthy] == [healthy]
    assert await pending_count(redis) == 0
    (dead,) = await dead_entries(redis)
    assert dead["raw_event_id"] == str(poison.raw_event_id)
    assert "3 tentatives" in dead["reason"]
    assert "ValueError" in dead["reason"]
    # Le texte de l'exception (qui peut contenir des données) n'est jamais conservé.
    assert "AKIA" not in str(dead)


async def test_malformed_message_goes_to_dead_letter_without_copying_its_fields(
    redis: aioredis.Redis,
) -> None:
    recorder = Recorder()
    consumer = await make_consumer(redis, recorder)
    await redis.xadd(
        STREAM,
        {
            "organization_id": str(uuid.uuid4()),
            "raw_event_id": str(uuid.uuid4()),
            "password": "hunter2",
        },
    )
    await redis.xadd(STREAM, {"organization_id": "pas-un-uuid"})
    good = new_message()
    await publish(redis, STREAM, good)

    await consumer.poll_once()

    assert [d.message for d in recorder.calls] == [good]
    entries = await dead_entries(redis)
    assert len(entries) == 2
    assert "hunter2" not in str(entries)
    assert "pas-un-uuid" not in str(entries)
    assert await pending_count(redis) == 0


async def test_permanent_failure_is_dead_lettered_after_a_single_attempt(
    redis: aioredis.Redis,
) -> None:
    async def refuse(_: Delivery) -> None:
        raise PermanentFailure("source supprimée")

    recorder = Recorder(refuse)
    consumer = await make_consumer(redis, recorder, max_deliveries=5)
    await publish(redis, STREAM, new_message())
    await consumer.poll_once()
    await consumer.poll_once()
    assert len(recorder.calls) == 1
    assert (await dead_entries(redis))[0]["reason"] == "source supprimée"


async def test_out_of_bounds_ocsf_event_is_rejected_clearly_and_consumer_keeps_going(
    redis: aioredis.Redis,
) -> None:
    oversized = '{"message": "' + "x" * (MAX_EVENT_BYTES + 10) + '"}'
    bad, good = new_message(), new_message()

    async def validate(delivery: Delivery) -> None:
        if delivery.message == bad:
            parse_ocsf_json(oversized)  # lève OcsfValidationError

    recorder = Recorder(validate)
    consumer = await make_consumer(redis, recorder)
    await publish(redis, STREAM, bad)
    await publish(redis, STREAM, good)

    await consumer.poll_once()
    await consumer.poll_once()

    assert len(recorder.calls) == 2  # le mauvais n'est pas rejoué, le bon est traité
    (dead,) = await dead_entries(redis)
    assert "Événement OCSF rejeté" in dead["reason"]
    assert "octets" in dead["reason"]
    assert "x" * 50 not in dead["reason"]
    assert await pending_count(redis) == 0


async def test_handler_timeout_counts_as_a_failure_not_a_hang(redis: aioredis.Redis) -> None:
    async def hang(_: Delivery) -> None:
        await asyncio.sleep(30)

    recorder = Recorder(hang)
    consumer = await make_consumer(redis, recorder, handler_timeout=0.05, max_deliveries=2)
    await publish(redis, STREAM, new_message())
    for _ in range(3):
        await consumer.poll_once()
    assert len(recorder.calls) == 2
    assert "TimeoutError" in (await dead_entries(redis))[0]["reason"]


# --- Idempotence ---------------------------------------------------------------


async def test_replaying_an_already_processed_message_creates_no_duplicate(
    redis: aioredis.Redis,
) -> None:
    """Le même fait publié deux fois (rejeu, double publication) n'est traité qu'une fois."""
    message = new_message()
    recorder = Recorder()
    consumer = await make_consumer(redis, recorder)

    await publish(redis, STREAM, message)
    await consumer.poll_once()
    await publish(redis, STREAM, message)  # autre id d'entrée Redis, même message métier
    await publish(redis, STREAM, message)
    await consumer.poll_once()

    assert recorder.keys == [message.idempotency_key]
    assert await pending_count(redis) == 0  # les doublons sont acquittés, pas laissés en attente


async def test_crash_between_processing_and_ack_does_not_reprocess(
    redis: aioredis.Redis,
) -> None:
    """Le cas classique « au moins une fois » : traité, puis crash avant l'ack."""
    message = new_message()
    effects = Recorder()
    first = await make_consumer(redis, effects, name="first")

    async def crash(_: str) -> None:
        raise RuntimeError("crash simulé avant XACK")

    first._ack = crash  # type: ignore[method-assign]
    await publish(redis, STREAM, message)
    with pytest.raises(RuntimeError, match="crash simulé"):
        await first.poll_once()
    assert len(effects.calls) == 1
    assert await pending_count(redis) == 1  # Redis va relivrer ce message

    second = await make_consumer(redis, effects, name="second")
    await second.poll_once()

    assert len(effects.calls) == 1, "le message relivré a été traité une seconde fois"
    assert await pending_count(redis) == 0


async def test_two_consumers_receiving_the_same_fact_at_once_process_it_once(
    redis: aioredis.Redis,
) -> None:
    message = new_message()

    async def slow(_: Delivery) -> None:
        await asyncio.sleep(0.3)

    effects = Recorder(slow)
    a = await make_consumer(redis, effects, name="a")
    b = await make_consumer(redis, effects, name="b")
    await publish(redis, STREAM, message)
    await publish(redis, STREAM, message)

    await asyncio.gather(a.poll_once(), b.poll_once())
    assert len(effects.calls) == 1

    # Le consumer qui a trouvé le verrou pris a laissé son entrée en attente : à la reprise
    # suivante, le marqueur « traité » existe et elle est simplement acquittée.
    await b.poll_once()
    await a.poll_once()
    assert len(effects.calls) == 1
    assert await pending_count(redis) == 0


async def test_same_raw_event_id_in_two_organizations_is_two_distinct_facts(
    redis: aioredis.Redis,
) -> None:
    shared_id = uuid.uuid4()
    recorder = Recorder()
    consumer = await make_consumer(redis, recorder)
    await publish(redis, STREAM, new_message(raw_event_id=shared_id))
    await publish(redis, STREAM, new_message(raw_event_id=shared_id))
    await consumer.poll_once()
    assert len(recorder.calls) == 2


async def test_failed_attempt_leaves_no_done_marker(redis: aioredis.Redis) -> None:
    calls = 0

    async def fail_once(_: Delivery) -> None:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise ConnectionError("base indisponible")

    consumer = await make_consumer(redis, Recorder(fail_once))
    await publish(redis, STREAM, new_message())
    await consumer.poll_once()  # échec
    await consumer.poll_once()  # reprise : réussit
    assert calls == 2
    assert await pending_count(redis) == 0


# --- MAXLEN --------------------------------------------------------------------


async def test_stream_is_trimmed_to_maxlen(redis: aioredis.Redis) -> None:
    for _ in range(25):
        await publish(redis, STREAM, new_message(), maxlen=10, approximate=False)
    assert await redis.xlen(STREAM) == 10


async def test_default_publish_does_not_lose_messages_below_the_limit(
    redis: aioredis.Redis,
) -> None:
    for _ in range(5):
        await publish(redis, STREAM, new_message(), maxlen=100)
    assert await redis.xlen(STREAM) == 5


async def test_warning_when_backlog_approaches_maxlen(
    redis: aioredis.Redis, caplog: pytest.LogCaptureFixture
) -> None:
    await make_consumer(redis, Recorder())  # crée le groupe
    for _ in range(2):
        await publish(redis, STREAM, new_message(), maxlen=10, approximate=False)
    assert await warn_if_near_limit(redis, STREAM, GROUP, maxlen=10) is False
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]

    for _ in range(7):
        await publish(redis, STREAM, new_message(), maxlen=10, approximate=False)
    with caplog.at_level(logging.WARNING, logger="clearsoc.queue"):
        assert await warn_if_near_limit(redis, STREAM, GROUP, maxlen=10) is True
    assert "MAXLEN" in caplog.text
    assert "clearsoc_queue.replay" in caplog.text  # le message dit quoi faire
    assert "non_lus=9" in caplog.text


async def test_backlog_is_counted_even_when_redis_cannot_compute_lag(
    redis: aioredis.Redis,
) -> None:
    await make_consumer(redis, Recorder())
    ids = [await publish(redis, STREAM, new_message()) for _ in range(6)]
    await redis.xdel(STREAM, ids[2])  # une entrée supprimée au milieu : Redis perd le « lag »
    state = await backlog(redis, STREAM, GROUP, maxlen=10)
    assert state.unread == 5
    assert state.ratio == 0.5


async def test_running_consumer_logs_the_warning(
    redis: aioredis.Redis, caplog: pytest.LogCaptureFixture
) -> None:
    recorder = Recorder()
    consumer = await make_consumer(redis, recorder, maxlen=10, backlog_check_interval=0)
    for _ in range(9):
        await publish(redis, STREAM, new_message(), maxlen=10, approximate=False)
    stop = asyncio.Event()
    with caplog.at_level(logging.WARNING, logger="clearsoc.queue"):
        task = asyncio.create_task(consumer.run(stop))
        for _ in range(100):
            if len(recorder.calls) == 9:
                break
            await asyncio.sleep(0.05)
        stop.set()
        await asyncio.wait_for(task, timeout=5)
    assert len(recorder.calls) == 9
    assert "MAXLEN" in caplog.text


async def test_pending_messages_trimmed_by_maxlen_are_reported_not_fatal(
    redis: aioredis.Redis, caplog: pytest.LogCaptureFixture
) -> None:
    await publish(redis, STREAM, new_message(), maxlen=3, approximate=False)
    await make_consumer(redis, Recorder(), name="crashed")
    await redis.xreadgroup(GROUP, "crashed", {STREAM: ">"}, count=10)  # en attente
    for _ in range(10):  # le flux tourne : l'entrée en attente est tronquée
        await publish(redis, STREAM, new_message(), maxlen=3, approximate=False)

    recorder = Recorder()
    survivor = await make_consumer(redis, recorder, name="survivor")
    with caplog.at_level(logging.WARNING, logger="clearsoc.queue"):
        await survivor.poll_once()

    assert "tronqués par MAXLEN" in caplog.text
    assert len(recorder.calls) == 3
    assert await pending_count(redis) == 0

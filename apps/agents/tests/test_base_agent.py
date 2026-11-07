"""`BaseAgent` : retry avec backoff sur erreur passagère, jamais sur erreur définitive."""

import uuid

import pytest
import redis.asyncio as aioredis
from redis.exceptions import ConnectionError as RedisConnectionError
from sqlalchemy.exc import DBAPIError, OperationalError

from clearsoc_agents.base import BaseAgent, RetryPolicy, consumer_name, is_transient
from clearsoc_queue.streams import (
    STREAM_RAW_EVENTS,
    Delivery,
    PermanentFailure,
    StreamMessage,
    dead_letter_stream,
    publish,
)

FAST = RetryPolicy(attempts=3, base_delay=0.001, max_delay=0.002)


class _OrigError(Exception):
    def __init__(self, sqlstate: str) -> None:
        super().__init__("détail SQL")
        self.sqlstate = sqlstate


class FlakyAgent(BaseAgent):
    name = "flaky"
    stream = STREAM_RAW_EVENTS
    group = "flaky-test"

    def __init__(self, errors: list[BaseException], retry: RetryPolicy = FAST) -> None:
        super().__init__(retry=retry)
        self.errors = errors
        self.calls = 0

    async def process(self, delivery: Delivery) -> None:
        self.calls += 1
        if self.errors:
            raise self.errors.pop(0)


def _delivery() -> Delivery:
    return Delivery(
        StreamMessage(organization_id=uuid.uuid4(), raw_event_id=uuid.uuid4()), "1-0", 1
    )


async def test_transient_errors_are_retried_then_succeed() -> None:
    agent = FlakyAgent(
        [OperationalError("SELECT", {}, _OrigError("08006")), RedisConnectionError()]
    )
    await agent.handle(_delivery())
    assert agent.calls == 3


async def test_transient_errors_give_up_after_the_last_attempt() -> None:
    agent = FlakyAgent([TimeoutError()] * 5)
    with pytest.raises(TimeoutError):
        await agent.handle(_delivery())
    assert agent.calls == 3


@pytest.mark.parametrize(
    "error", [ValueError("bug"), PermanentFailure("définitif"), KeyError("x")], ids=type
)
async def test_other_errors_are_not_retried(error: Exception) -> None:
    agent = FlakyAgent([error])
    with pytest.raises(type(error)):
        await agent.handle(_delivery())
    assert agent.calls == 1


def test_retryable_sqlstates() -> None:
    assert is_transient(DBAPIError("SELECT", {}, _OrigError("40001")))  # sérialisation
    assert is_transient(DBAPIError("SELECT", {}, _OrigError("40P01")))  # interblocage
    assert not is_transient(DBAPIError("SELECT", {}, _OrigError("23505")))  # unicité : un vrai bug
    assert not is_transient(ValueError())


def test_backoff_is_exponential_bounded_and_jittered() -> None:
    policy = RetryPolicy(attempts=6, base_delay=0.2, max_delay=2.0)
    for attempt, step in [(1, 0.2), (2, 0.4), (3, 0.8), (4, 1.6), (5, 2.0), (6, 2.0)]:
        delays = [policy.delay(attempt) for _ in range(200)]
        assert all(step / 2 <= d <= step for d in delays)
        assert len(set(delays)) > 1  # gigue


def test_consumer_names_are_unique_per_process_and_agent() -> None:
    assert consumer_name("triage") != consumer_name("analyst")
    assert consumer_name("triage").endswith("-triage")


@pytest.mark.docker
async def test_toxic_message_ends_in_dead_letter_and_does_not_block_the_stream(
    redis: aioredis.Redis,
) -> None:
    """Une erreur qui revient à chaque fois : après `max_deliveries`, dead letter, et le
    message suivant est traité normalement."""
    poison = StreamMessage(organization_id=uuid.uuid4(), raw_event_id=uuid.uuid4())
    healthy = StreamMessage(organization_id=uuid.uuid4(), raw_event_id=uuid.uuid4())

    class Poisoned(FlakyAgent):
        processed: list[uuid.UUID] = []  # noqa: RUF012 - état de test

        async def process(self, delivery: Delivery) -> None:
            self.calls += 1
            if delivery.message == poison:
                raise RuntimeError("toujours en échec")
            self.processed.append(delivery.message.raw_event_id)

    agent = Poisoned([])
    consumer = agent.consumer(redis, "c", min_idle_ms=0, max_deliveries=3)
    await consumer.setup()
    await publish(redis, STREAM_RAW_EVENTS, poison)
    await publish(redis, STREAM_RAW_EVENTS, healthy)
    for _ in range(6):
        await consumer.poll_once()

    assert agent.processed == [healthy.raw_event_id]
    [(_, dead)] = await redis.xrange(dead_letter_stream(STREAM_RAW_EVENTS))
    assert dead["raw_event_id"] == str(poison.raw_event_id)
    assert "RuntimeError" in dead["reason"]
    assert "toujours en échec" not in dead["reason"]  # le type, jamais le texte

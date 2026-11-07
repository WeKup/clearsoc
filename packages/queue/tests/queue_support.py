"""Outils communs aux tests de la file (importable par nom, voir `pythonpath` du pyproject)."""

import uuid
from collections.abc import Awaitable, Callable

import redis.asyncio as aioredis

from clearsoc_queue.streams import Consumer, Delivery, Handler, StreamMessage

STREAM = "raw_events"
GROUP = "triage"


def new_message(
    organization_id: uuid.UUID | None = None, raw_event_id: uuid.UUID | None = None
) -> StreamMessage:
    return StreamMessage(
        organization_id=organization_id or uuid.uuid4(),
        raw_event_id=raw_event_id or uuid.uuid4(),
    )


class Recorder:
    """Handler de test : garde chaque traitement réellement effectué."""

    def __init__(self, behaviour: Callable[[Delivery], Awaitable[None]] | None = None) -> None:
        self.calls: list[Delivery] = []
        self._behaviour = behaviour

    async def __call__(self, delivery: Delivery) -> None:
        self.calls.append(delivery)
        if self._behaviour is not None:
            await self._behaviour(delivery)

    @property
    def keys(self) -> list[str]:
        return [d.idempotency_key for d in self.calls]


async def make_consumer(
    redis: aioredis.Redis,
    handler: Handler,
    name: str = "c1",
    *,
    min_idle_ms: int = 0,
    **options: float,
) -> Consumer:
    consumer = Consumer(
        redis,
        stream=STREAM,
        group=GROUP,
        name=name,
        handler=handler,
        min_idle_ms=min_idle_ms,
        **options,  # type: ignore[arg-type]
    )
    await consumer.setup()
    return consumer

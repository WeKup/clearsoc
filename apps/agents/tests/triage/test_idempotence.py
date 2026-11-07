"""Idempotence du Triage face au crash noté en 2.4.

Redis et Postgres ne forment pas une transaction : le processus peut mourir APRÈS le
traitement (alerte écrite, publiée) et AVANT la pose du marqueur « traité ». Le message,
non acquitté, est alors repris par un autre consumer et traité une seconde fois. Ce second
passage ne doit créer ni deuxième alerte ni compte gonflé : c'est la base qui en décide
(clé d'unicité `(organization_id, dedupe_hash)`), pas le marqueur.

Le crash est simulé au point exact : l'écriture du marqueur échoue (connexion perdue).
"""

from typing import Any

import pytest
import redis.asyncio as aioredis
from redis.exceptions import ConnectionError as RedisConnectionError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from agents_support import (
    T0,
    alerts_of,
    auth_failure,
    classified_messages,
    create_org_with_source,
    event,
    ingest_event,
    secret_finding,
)
from clearsoc_agents.triage import TriageAgent
from clearsoc_queue.streams import STREAM_RAW_EVENTS, dead_letter_stream

pytestmark = pytest.mark.docker


class CrashBeforeDoneMarker:
    """Client Redis qui « meurt » au moment de poser le marqueur « traité »."""

    def __init__(self, redis: aioredis.Redis) -> None:
        self._redis = redis
        self.crashes = 0

    def __getattr__(self, name: str) -> Any:
        return getattr(self._redis, name)

    async def set(self, key: str, *args: Any, **kwargs: Any) -> Any:
        if key.startswith("idem:done:"):
            self.crashes += 1
            raise RedisConnectionError("crash simulé avant le marqueur")
        return await self._redis.set(key, *args, **kwargs)


async def _crash_then_recover(triage: TriageAgent, redis: aioredis.Redis) -> CrashBeforeDoneMarker:
    crashing = CrashBeforeDoneMarker(redis)
    first = triage.consumer(crashing, "worker-qui-meurt", min_idle_ms=0)  # type: ignore[arg-type]
    await first.setup()
    with pytest.raises(RedisConnectionError):
        await first.poll_once()
    assert crashing.crashes == 1
    # Le message n'est pas acquitté : il est toujours en attente.
    assert (await redis.xpending(STREAM_RAW_EVENTS, triage.group))["pending"] == 1

    second = triage.consumer(redis, "worker-de-reprise", min_idle_ms=0)
    assert await second.poll_once() == 1  # repris par XAUTOCLAIM, traité à nouveau
    assert (await redis.xpending(STREAM_RAW_EVENTS, triage.group))["pending"] == 0
    assert await redis.xlen(dead_letter_stream(STREAM_RAW_EVENTS)) == 0
    return crashing


@pytest.mark.parametrize(
    "build",
    [
        pytest.param(lambda: secret_finding(), id="finding"),
        pytest.param(
            lambda: event(class_uid=0, message="Événement générique sans IP"), id="info-sans-ip"
        ),
    ],
)
async def test_crash_after_handler_creates_a_single_alert(
    app_sessions: async_sessionmaker[AsyncSession],
    redis: aioredis.Redis,
    triage: TriageAgent,
    build: Any,
) -> None:
    source = await create_org_with_source(app_sessions)
    await ingest_event(app_sessions, redis, source, build())

    await _crash_then_recover(triage, redis)

    [alert] = await alerts_of(app_sessions, source.organization_id)
    # Publiée deux fois (une par passage), avec la MÊME clé d'idempotence : l'Analyst
    # (consumer idempotent + clé d'unicité en base) n'en tirera qu'un traitement.
    published = await classified_messages(redis)
    assert [m.alert_id for m in published] == [alert.id, alert.id]
    assert len({m.idempotency_key for m in published}) == 1


async def test_crash_on_the_threshold_event_keeps_the_exact_count(
    app_sessions: async_sessionmaker[AsyncSession],
    redis: aioredis.Redis,
    triage: TriageAgent,
) -> None:
    """Crash sur le 11ᵉ échec, celui qui crée l'alerte de brute force : au second passage, le
    même échec n'est pas recompté (11, pas 12) et l'alerte reste unique."""
    from datetime import timedelta

    source = await create_org_with_source(app_sessions)
    for n in range(10):
        await ingest_event(app_sessions, redis, source, auth_failure(at=T0 + timedelta(seconds=n)))
    ok = triage.consumer(redis, "worker", min_idle_ms=0)
    await ok.setup()
    while await ok.poll_once():
        pass
    await ingest_event(app_sessions, redis, source, auth_failure(at=T0 + timedelta(seconds=10)))

    await _crash_then_recover(triage, redis)

    [alert] = await alerts_of(app_sessions, source.organization_id)
    assert alert.event_count == 11
    assert {m.alert_id for m in await classified_messages(redis)} == {alert.id}


async def test_processing_the_same_message_many_times_changes_nothing(
    app_sessions: async_sessionmaker[AsyncSession],
    redis: aioredis.Redis,
    triage: TriageAgent,
) -> None:
    """Sans passer par le consumer : `process` appelé 5 fois sur le même message."""
    from clearsoc_queue.streams import Delivery, StreamMessage

    source = await create_org_with_source(app_sessions)
    raw_id = await ingest_event(app_sessions, redis, source, secret_finding())
    delivery = Delivery(
        StreamMessage(organization_id=source.organization_id, raw_event_id=raw_id), "1-0", 1
    )
    for _ in range(5):
        await triage.process(delivery)

    [alert] = await alerts_of(app_sessions, source.organization_id)
    assert alert.event_count == 1
    assert alert.rule_ids == ["R-SECRET-EXPOSED"]

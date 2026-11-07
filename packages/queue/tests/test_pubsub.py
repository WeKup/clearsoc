"""Notifications temps réel : un canal par organisation."""

import asyncio
import uuid

import pytest
import redis.asyncio as aioredis

from clearsoc_queue.pubsub import Notification, channel_for, notify, subscribe

pytestmark = pytest.mark.docker


def test_channel_is_built_from_a_validated_uuid_only() -> None:
    org = uuid.uuid4()
    assert channel_for(org) == f"notifications:{org}"
    with pytest.raises(TypeError):
        channel_for("*")  # type: ignore[arg-type]


async def test_subscriber_receives_only_its_own_organization(redis: aioredis.Redis) -> None:
    org_a, org_b = uuid.uuid4(), uuid.uuid4()
    incident_a, incident_b = uuid.uuid4(), uuid.uuid4()
    received: list[Notification] = []

    async def listen() -> None:
        async for item in subscribe(redis, org_a):
            received.append(item)
            return

    task = asyncio.create_task(listen())
    for _ in range(100):  # attendre que l'abonnement soit effectif
        if await notify(redis, org_b, Notification(type="incident.created", entity_id=incident_b)):
            pytest.fail("l'organisation B n'a aucun abonné")
        if (await redis.pubsub_numsub(channel_for(org_a)))[0][1] == 1:
            break
        await asyncio.sleep(0.02)

    await notify(redis, org_b, Notification(type="incident.created", entity_id=incident_b))
    await notify(redis, org_a, Notification(type="incident.updated", entity_id=incident_a))
    await asyncio.wait_for(task, timeout=5)

    assert received == [Notification(type="incident.updated", entity_id=incident_a)]

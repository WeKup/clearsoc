"""Notifications temps réel : un journal Redis plafonné par organisation (2.8 C).

Un Redis Stream par organisation plutôt qu'un canal pub/sub : le flux SSE doit pouvoir
reprendre là où le navigateur s'était arrêté (`Last-Event-ID`), ce que le pub/sub ne permet
pas (un message publié sans abonné est perdu). L'isolation reste structurelle : la clé est
construite depuis un UUID validé.
"""

import asyncio
import uuid

import pytest
import redis.asyncio as aioredis

from clearsoc_queue.notifications import (
    DEFAULT_RETENTION,
    Notification,
    bounds,
    channel_for,
    notify,
    read,
    trimmed_before,
    window,
)

pytestmark = pytest.mark.docker


def test_channel_is_built_from_a_validated_uuid_only() -> None:
    org = uuid.uuid4()
    assert channel_for(org) == f"notifications:{org}"
    with pytest.raises(TypeError):
        channel_for("*")  # type: ignore[arg-type]


async def test_a_reader_only_sees_its_own_organization(redis: aioredis.Redis) -> None:
    org_a, org_b = uuid.uuid4(), uuid.uuid4()
    incident_a, incident_b = uuid.uuid4(), uuid.uuid4()
    await notify(redis, org_b, Notification(type="incident.created", entity_id=incident_b))
    event_id = await notify(
        redis, org_a, Notification(type="incident.updated", entity_id=incident_a)
    )
    batch = await read(redis, org_a, "0-0", count=10)
    assert batch.items == [(event_id, Notification(type="incident.updated", entity_id=incident_a))]
    assert batch.last_id == event_id


async def test_ids_are_ordered_and_reading_resumes_after_an_id(redis: aioredis.Redis) -> None:
    org = uuid.uuid4()
    ids = [
        await notify(redis, org, Notification(type="incident.created", entity_id=uuid.uuid4()))
        for _ in range(4)
    ]
    assert ids == sorted(ids, key=lambda i: tuple(map(int, i.split("-"))))
    assert [i for i, _ in (await read(redis, org, ids[1], count=10)).items] == ids[2:]
    assert [i for i, _ in (await read(redis, org, ids[0], count=2)).items] == ids[1:3]
    assert await bounds(redis, org) == (ids[0], ids[-1])
    assert await bounds(redis, uuid.uuid4()) == (None, None)


async def test_a_blocking_read_wakes_up_on_a_new_event(redis: aioredis.Redis) -> None:
    org = uuid.uuid4()
    start = (await bounds(redis, org))[1] or "0-0"
    reader = asyncio.create_task(read(redis, org, start, count=10, block_ms=5000))
    await asyncio.sleep(0.05)
    event_id = await notify(redis, org, Notification(type="source.updated", entity_id=org))
    assert [i for i, _ in (await asyncio.wait_for(reader, 5)).items] == [event_id]
    # Sans événement : un lot vide à l'expiration du blocage, pas une erreur.
    empty = await read(redis, org, event_id, count=10, block_ms=20)
    assert empty.items == []
    assert empty.last_id is None


async def test_the_journal_is_capped(redis: aioredis.Redis) -> None:
    org = uuid.uuid4()
    for _ in range(15):
        await notify(
            redis, org, Notification(type="incident.created", entity_id=uuid.uuid4()), retention=10
        )
    assert await redis.xlen(channel_for(org)) == 10
    assert DEFAULT_RETENTION >= 100
    # Le journal d'une organisation inactive finit par disparaître.
    assert 0 < await redis.ttl(channel_for(org)) <= 7 * 24 * 3600


async def test_illegible_entries_are_skipped_not_fatal(redis: aioredis.Redis) -> None:
    org = uuid.uuid4()
    await redis.xadd(channel_for(org), {"type": "incident.created", "entity_id": "*"})
    await redis.xadd(channel_for(org), {"type": "drop.tables", "entity_id": str(uuid.uuid4())})
    await redis.xadd(channel_for(org), {"x": "y"})
    good = Notification(type="incident.created", entity_id=uuid.uuid4())
    event_id = await notify(redis, org, good)
    found = await read(redis, org, "0-0", count=10)
    assert found.items == [(event_id, good)]
    # Une entrée illisible en dernier fait quand même avancer la position : le lecteur ne la
    # relit pas en boucle.
    garbage = await redis.xadd(channel_for(org), {"x": "y"})
    tail = await read(redis, org, event_id, count=10)
    assert tail.items == []
    assert tail.last_id == garbage


async def test_trimming_is_detected_for_an_exact_resume(redis: aioredis.Redis) -> None:
    org = uuid.uuid4()
    assert await trimmed_before(redis, org) is None  # journal absent
    ids = [
        await notify(
            redis, org, Notification(type="incident.created", entity_id=uuid.uuid4()), retention=5
        )
        for _ in range(5)
    ]
    assert await trimmed_before(redis, org) is None  # rien d'effacé : toute reprise est exacte
    ids += [
        await notify(
            redis, org, Notification(type="incident.created", entity_id=uuid.uuid4()), retention=5
        )
        for _ in range(3)
    ]
    assert await trimmed_before(redis, org) == ids[3]
    resumed = await window(redis, org, ids[5], count=10)
    assert [i for i, _ in resumed.items] == ids[6:]
    assert resumed.seen == 2

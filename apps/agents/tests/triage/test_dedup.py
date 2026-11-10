"""Déduplication D-3 : `H(org, source, classe, activité, IP, ressource ou id d'origine, 5 min)`."""

import asyncio
import uuid
from datetime import timedelta
from typing import Any

import pytest
import redis.asyncio as aioredis
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from agents_support import (
    T0,
    TriageRunner,
    add_source,
    alerts_of,
    classified_messages,
    create_org_with_source,
    event,
    ingest_event,
    secret_finding,
)
from clearsoc_agents.triage import TriageAgent, dedupe_hash
from clearsoc_queue.streams import Delivery, StreamMessage
from clearsoc_shared.ocsf import OcsfEvent

pytestmark = pytest.mark.docker

minute = timedelta(minutes=1)


def _scan(**fields: Any) -> OcsfEvent:
    return event(
        class_uid=4001,
        category_uid=4,
        activity_id=6,
        severity_id=4,
        message="Scan de ports",
        src_endpoint={"ip": "45.155.205.233"},
        **fields,
    )


def test_hash_ignores_what_does_not_identify_the_fact() -> None:
    org, source = uuid.uuid4(), uuid.uuid4()
    a = secret_finding(message="premier texte")
    b = secret_finding(message="autre texte", severity_id=5, time=T0 + 4 * minute)
    assert dedupe_hash(org, source, a) == dedupe_hash(org, source, b)


def test_hash_separates_what_identifies_the_fact() -> None:
    org, source = uuid.uuid4(), uuid.uuid4()
    base = dedupe_hash(org, source, secret_finding())
    variants = [
        secret_finding(class_uid=2001),
        secret_finding(activity_id=2),
        secret_finding(src_endpoint={"ip": "203.0.113.9"}),
        secret_finding(resource={"uid": "R_2"}),
        secret_finding(time=T0 + 5 * minute),  # tranche suivante
    ]
    hashes = {dedupe_hash(org, source, v) for v in variants}
    assert base not in hashes
    assert len(hashes) == len(variants)


def test_without_resource_the_original_id_separates_two_findings() -> None:
    org, source = uuid.uuid4(), uuid.uuid4()
    a = secret_finding(resource={"uid": None}, metadata={"original_event_id": "alert-1"})
    b = secret_finding(resource={"uid": None}, metadata={"original_event_id": "alert-2"})
    assert dedupe_hash(org, source, a) != dedupe_hash(org, source, b)


async def test_duplicates_within_five_minutes_give_one_alert_published_once(
    seed_sessions: async_sessionmaker[AsyncSession],
    agent_sessions: async_sessionmaker[AsyncSession],
    redis: aioredis.Redis,
    run_triage: TriageRunner,
) -> None:
    source = await create_org_with_source(seed_sessions)
    for n in range(3):
        await ingest_event(agent_sessions, redis, source, _scan(time=T0 + n * minute))
    await run_triage()

    [alert] = await alerts_of(agent_sessions, source.organization_id)
    assert [m.alert_id for m in await classified_messages(redis)] == [alert.id]


async def test_same_fact_from_two_sources_gives_two_alerts(
    seed_sessions: async_sessionmaker[AsyncSession],
    agent_sessions: async_sessionmaker[AsyncSession],
    redis: aioredis.Redis,
    run_triage: TriageRunner,
) -> None:
    """Deux sources ne partagent pas une alerte : c'est l'Analyst qui les réunit en incident."""
    source = await create_org_with_source(seed_sessions)
    other = await add_source(seed_sessions, source.organization_id, service="github")
    await ingest_event(agent_sessions, redis, source, _scan())
    await ingest_event(agent_sessions, redis, other, _scan())
    await run_triage()

    assert len(await alerts_of(agent_sessions, source.organization_id)) == 2


async def test_concurrent_duplicates_give_one_alert(
    seed_sessions: async_sessionmaker[AsyncSession],
    agent_sessions: async_sessionmaker[AsyncSession],
    redis: aioredis.Redis,
    triage: TriageAgent,
) -> None:
    """Deux consumers traitent en même temps deux doublons : la contrainte d'unicité tranche."""
    source = await create_org_with_source(seed_sessions)
    raw_ids = [
        await ingest_event(
            agent_sessions, redis, source, _scan(time=T0 + n * timedelta(seconds=10))
        )
        for n in range(8)
    ]
    deliveries = [
        Delivery(StreamMessage(organization_id=source.organization_id, raw_event_id=r), f"{i}-0", 1)
        for i, r in enumerate(raw_ids)
    ]
    await asyncio.gather(*(triage.process(d) for d in deliveries))

    [alert] = await alerts_of(agent_sessions, source.organization_id)
    published = await classified_messages(redis)
    assert [m.alert_id for m in published] == [alert.id]
    assert alert.raw_event_id in raw_ids

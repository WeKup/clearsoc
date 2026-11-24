"""Étape 3.4 : `is_demo` est fixé à la création, et le reset ne touche jamais une donnée réelle.

- Seule l'API crée une source de démo (colonne ajoutée à son INSERT) ; aucune route, aucun
  rôle applicatif ne peut changer `is_demo` ensuite, et un trigger l'interdit à tous.
- `purge_demo_data` (rôle de maintenance seulement) supprime les sources et incidents de démo
  d'une organisation qui a aussi des données réelles, et laisse ces dernières intactes.
- Le compteur des numéros d'incident n'est remis à 1000 que si l'organisation n'a plus AUCUN
  incident (un numéro réel n'est jamais réutilisé).
"""

import uuid
from typing import Any

import pytest
from sqlalchemy import select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from clearsoc_db.maintenance import purge_demo_data
from clearsoc_db.models import Alert, Incident, IncidentActivity, Organization, RawEvent, Source
from clearsoc_db.tenancy import tenant_session
from db_factories import (
    OrgGraph,
    _incident,
    add_activity,
    create_org,
    insert_row,
    row_values,
    seed_org,
)

pytestmark = pytest.mark.docker

Sessions = async_sessionmaker[AsyncSession]


async def _add_demo_source(seed: Sessions, org: OrgGraph) -> uuid.UUID:
    """Une source de démo avec un événement brut, une alerte et un incident de démo."""
    source_id = uuid.uuid4()
    values = row_values("sources", org) | {"id": source_id, "is_demo": True, "name": "Démo"}
    async with tenant_session(seed, org.org_id) as session:
        await insert_row(session, "sources", values)
        raw_id = uuid.uuid4()
        await insert_row(
            session,
            "raw_events",
            row_values("raw_events", org) | {"id": raw_id, "source_id": source_id},
        )
        await insert_row(
            session,
            "alerts",
            row_values("alerts", org)
            | {"source_id": source_id, "raw_event_id": raw_id, "dedupe_hash": "demo-" + "x" * 8},
        )
    return source_id


async def _demo_incident_count(seed: Sessions, org_id: uuid.UUID) -> int:
    async with tenant_session(seed, org_id) as session:
        rows = await session.execute(
            select(Incident.id).where(Incident.organization_id == org_id, Incident.is_demo)
        )
        return len(rows.all())


async def _count(seed: Sessions, org_id: uuid.UUID, model: Any) -> int:
    async with tenant_session(seed, org_id) as session:
        # Le superuser de test ignore la RLS : l'organisation se filtre explicitement.
        rows = await session.execute(select(model).where(model.organization_id == org_id))
        return len(rows.all())


async def test_the_api_can_create_a_demo_source_but_not_change_the_flag(
    seed_sessions: Sessions, api_sessions: Sessions
) -> None:
    org = await seed_org(seed_sessions, "demo-flag")
    async with tenant_session(api_sessions, org.org_id) as session:
        await insert_row(
            session,
            "sources",
            row_values("sources", org) | {"id": uuid.uuid4(), "is_demo": True, "name": "Démo"},
        )
    async with tenant_session(api_sessions, org.org_id) as session:
        demo = (await session.execute(select(Source.id).where(Source.is_demo))).scalar_one()
    # Aucune route ne change le drapeau : l'UPDATE du rôle de l'API est refusé par la base.
    for flag, wanted in ((True, False), (False, True)):
        target = demo if flag else org.source_id
        with pytest.raises(DBAPIError):
            async with tenant_session(api_sessions, org.org_id) as session:
                await session.execute(
                    update(Source).where(Source.id == target).values(is_demo=wanted)
                )


async def test_the_agents_cannot_flip_is_demo_either(
    agent_sessions: Sessions, seed_sessions: Sessions
) -> None:
    org = await seed_org(seed_sessions, "demo-agents")
    with pytest.raises(DBAPIError):
        async with tenant_session(agent_sessions, org.org_id) as session:
            await session.execute(
                text("UPDATE sources SET is_demo = NOT is_demo WHERE id = :id"),
                {"id": org.source_id},
            )


async def test_not_even_the_superuser_flips_is_demo(seed_sessions: Sessions) -> None:
    org = await seed_org(seed_sessions, "demo-trigger")
    with pytest.raises(DBAPIError, match="is_demo"):
        async with tenant_session(seed_sessions, org.org_id) as session:
            await session.execute(
                text("UPDATE sources SET is_demo = NOT is_demo WHERE id = :id"),
                {"id": org.source_id},
            )


async def test_purge_removes_demo_data_and_keeps_every_real_row(
    seed_sessions: Sessions, maintenance_sessions: Sessions
) -> None:
    org = await seed_org(seed_sessions, "demo-purge")
    demo_source = await _add_demo_source(seed_sessions, org)
    # Le journal de l'incident de démo (la chaîne de démo) et celui de l'incident réel.
    await add_activity(seed_sessions, org, action="acknowledged", demo=True)
    real_activity = await add_activity(seed_sessions, org, action="acknowledged")
    real_before = {
        Source: await _count(seed_sessions, org.org_id, Source),
        Incident: await _count(seed_sessions, org.org_id, Incident),
    }
    demo_incidents = await _demo_incident_count(seed_sessions, org.org_id)
    assert demo_incidents >= 1

    result = await purge_demo_data(maintenance_sessions, org.org_id)

    assert result.sources >= 1
    assert result.incidents >= 1
    async with tenant_session(seed_sessions, org.org_id) as session:
        sources = (
            await session.execute(
                select(Source.id, Source.is_demo).where(Source.organization_id == org.org_id)
            )
        ).all()
        incidents = (
            await session.execute(
                select(Incident.id, Incident.is_demo).where(Incident.organization_id == org.org_id)
            )
        ).all()
        raw = (
            await session.execute(select(RawEvent.id).where(RawEvent.source_id == demo_source))
        ).all()
        alerts = (
            await session.execute(select(Alert.id).where(Alert.source_id == demo_source))
        ).all()
    assert not any(is_demo for _, is_demo in sources)
    assert not any(is_demo for _, is_demo in incidents)
    assert (org.source_id,) in [(s,) for s, _ in sources]
    assert (org.incident_id,) in [(i,) for i, _ in incidents]
    assert raw == []  # les enfants de la source de démo partent avec elle
    assert alerts == []
    async with tenant_session(seed_sessions, org.org_id) as session:
        journal = (
            await session.execute(
                select(IncidentActivity.seq, IncidentActivity.is_demo).where(
                    IncidentActivity.organization_id == org.org_id
                )
            )
        ).all()
    assert (real_activity.seq, False) in [(r.seq, r.is_demo) for r in journal]
    assert not any(r.is_demo for r in journal)  # la chaîne de démo est partie, la réelle reste
    # Une source de démo et un incident de démo de moins, rien d'autre.
    assert len(sources) == real_before[Source] - 1
    assert len(incidents) == real_before[Incident] - demo_incidents


async def test_purge_is_refused_without_the_maintenance_role(agent_sessions: Sessions) -> None:
    with pytest.raises(PermissionError):
        await purge_demo_data(agent_sessions, uuid.uuid4())


async def test_counter_is_reset_only_when_no_incident_is_left(
    seed_sessions: Sessions, maintenance_sessions: Sessions
) -> None:
    # Une organisation avec un incident réel : son compteur n'est jamais touché.
    mixed = await seed_org(seed_sessions, "demo-counter-mixed")
    async with tenant_session(seed_sessions, mixed.org_id) as session:
        before = (
            await session.execute(
                select(Organization.next_incident_number).where(Organization.id == mixed.org_id)
            )
        ).scalar_one()
    await purge_demo_data(maintenance_sessions, mixed.org_id)
    async with tenant_session(seed_sessions, mixed.org_id) as session:
        after = (
            await session.execute(
                select(Organization.next_incident_number).where(Organization.id == mixed.org_id)
            )
        ).scalar_one()
    assert after == before
    assert await _count(seed_sessions, mixed.org_id, Incident) >= 1


async def test_counter_goes_back_to_1000_for_an_organization_with_demo_incidents_only(
    seed_sessions: Sessions, maintenance_sessions: Sessions
) -> None:
    org_id = await create_org(seed_sessions, "demo-only")
    source_id = uuid.uuid4()
    async with tenant_session(seed_sessions, org_id) as session:
        await session.execute(
            text(
                "INSERT INTO sources (id, organization_id, service, name, account, is_demo)"
                " VALUES (:id, :org, 'webhook', 'Démo', 'webhook', true)"
            ),
            {"id": source_id, "org": org_id},
        )
        for number in (1000, 1001, 1002):
            await insert_row(session, "incidents", _incident(org_id, number, source_id, demo=True))
        await session.execute(
            text("UPDATE organizations SET next_incident_number = 1003 WHERE id = :o"),
            {"o": org_id},
        )

    await purge_demo_data(maintenance_sessions, org_id)

    async with tenant_session(seed_sessions, org_id) as session:
        counter = (
            await session.execute(
                select(Organization.next_incident_number).where(Organization.id == org_id)
            )
        ).scalar_one()
    assert counter == 1000
    assert await _count(seed_sessions, org_id, Incident) == 0


async def test_purge_is_limited_to_the_organization_it_is_given(
    seed_sessions: Sessions, maintenance_sessions: Sessions
) -> None:
    target = await seed_org(seed_sessions, "demo-scope-target")
    other = await seed_org(seed_sessions, "demo-scope-other")
    other_demo_before = await _demo_incident_count(seed_sessions, other.org_id)
    assert other_demo_before >= 1

    await purge_demo_data(maintenance_sessions, target.org_id)

    assert await _demo_incident_count(seed_sessions, target.org_id) == 0
    assert await _demo_incident_count(seed_sessions, other.org_id) == other_demo_before

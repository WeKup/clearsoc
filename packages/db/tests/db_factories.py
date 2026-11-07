"""Construction de données de test : une organisation complète, une ligne par table.

Tout passe par `tenant_session` et le rôle applicatif, comme en production.
"""

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from clearsoc_db.models import (
    Alert,
    Attack,
    Base,
    Incident,
    IncidentActivity,
    IncidentAlert,
    IncidentEntity,
    IncidentPlaybookProgress,
    IncidentTimelineEvent,
    Invitation,
    Membership,
    NotificationPreferences,
    Organization,
    RawEvent,
    Source,
    User,
)
from clearsoc_db.repositories.incidents import allocate_incident_number
from clearsoc_db.tenancy import tenant_session, user_session

NOW = datetime(2026, 11, 1, 8, 0, tzinfo=UTC)


@dataclass
class OrgGraph:
    """Identifiants des lignes créées pour une organisation."""

    org_id: uuid.UUID
    user_id: uuid.UUID
    source_id: uuid.UUID
    raw_event_id: uuid.UUID
    alert_id: uuid.UUID
    incident_id: uuid.UUID
    demo_incident_id: uuid.UUID
    extra: dict[str, Any] = field(default_factory=dict)


def _incident(
    org_id: uuid.UUID, number: int, source_id: uuid.UUID, *, demo: bool
) -> dict[str, Any]:
    return {
        "id": uuid.uuid4(),
        "organization_id": org_id,
        "number": number,
        "title": "Clé d'accès AWS exposée dans un commit public",
        "severity": "critical",
        "summary_json": {"happened": "…", "impact": "…", "exposed": {"heading": "…", "lines": []}},
        "reasoning": ["R-SECRET-EXPOSED"],
        "playbook_json": [{"id": "step-1", "title": "Révoquer", "description": "…"}],
        "is_demo": demo,
        "first_seen": NOW - timedelta(minutes=10),
        "last_seen": NOW,
        "trigger_source_id": source_id,
    }


def _attack(org_id: uuid.UUID, source_id: uuid.UUID) -> dict[str, Any]:
    return {
        "organization_id": org_id,
        "source_id": source_id,
        "ip": "198.51.100.23",
        "country_name": "Allemagne",
        "country_code": "DE",
        "origin_lon": 8.68,
        "origin_lat": 50.11,
        "target_name": "prod-eu-west-3",
        "target_lon": 2.35,
        "target_lat": 48.86,
        "attack_type": "brute-force",
        "label": "SSH Brute Force",
        "severity": "warning",
        "at": NOW,
    }


def row_values(table: str, g: OrgGraph) -> dict[str, Any]:
    """Une nouvelle ligne valide de `table`, rattachée aux lignes existantes de `g`."""
    org = g.org_id
    rows: dict[str, dict[str, Any]] = {
        "organizations": {"id": org, "name": "doublon"},
        "memberships": {
            "organization_id": org,
            "user_id": g.extra["second_user_id"],
            "role": "member",
        },
        "invitations": {
            "organization_id": org,
            "email": f"invite-{uuid.uuid4().hex[:8]}@example.com",
            "role": "member",
            "token_hash": uuid.uuid4().bytes,
            "expires_at": NOW + timedelta(days=7),
        },
        "notification_preferences": {"organization_id": org, "user_id": g.extra["second_user_id"]},
        "sources": {
            "organization_id": org,
            "service": "github",
            "name": "Organisation acme-corp",
            "account": "acme-corp",
        },
        "raw_events": {
            "organization_id": org,
            "source_id": g.source_id,
            "event_type": "secret_scanning_alert",
            "payload": {"alert": {"number": 7}},
            "normalized": {"class_uid": 2001},
        },
        "alerts": {
            "organization_id": org,
            "source_id": g.source_id,
            "raw_event_id": g.raw_event_id,
            "event_type": "secret_scanning_alert",
            "severity": "critical",
            "title": "Secret exposé",
            "description": "…",
            "dedupe_hash": uuid.uuid4().hex,
            "occurred_at": NOW,
            "last_occurred_at": NOW,
        },
        "incidents": _incident(org, 9000 + uuid.uuid4().int % 1000, g.source_id, demo=False),
        "incident_alerts": {
            "organization_id": org,
            "incident_id": g.demo_incident_id,
            "alert_id": g.alert_id,
        },
        "incident_timeline": {
            "organization_id": org,
            "incident_id": g.incident_id,
            "at": NOW,
            "title": "Commit poussé",
            "source_service": "github",
            "source_name": "acme-corp/api-gateway",
        },
        "incident_entities": {
            "organization_id": org,
            "incident_id": g.incident_id,
            "kind": "ip",
            "value": f"203.0.113.{uuid.uuid4().int % 250 + 1}",
        },
        "incident_playbook_progress": {
            "organization_id": org,
            "incident_id": g.incident_id,
            "step_id": f"step-{uuid.uuid4().hex[:6]}",
        },
        "attacks": _attack(org, g.source_id),
        "incident_activity": {
            "organization_id": org,
            "incident_id": g.incident_id,
            "actor_type": "agent",
            "actor_id": "analyst",
            "action": "created",
        },
    }
    return rows[table]


async def insert_row(session: AsyncSession, table: str, values: dict[str, Any]) -> None:
    await session.execute(insert(Base.metadata.tables[table]).values(**values))


async def create_org(sessions: async_sessionmaker[AsyncSession], label: str) -> uuid.UUID:
    """Organisation seule, sans aucune donnée."""
    org_id = uuid.uuid4()
    async with tenant_session(sessions, org_id) as s:
        s.add(Organization(id=org_id, name=f"Org {label}"))
    return org_id


async def create_user(
    sessions: async_sessionmaker[AsyncSession], label: str, email: str | None = None
) -> uuid.UUID:
    """Un utilisateur ne peut être créé que par lui-même (RLS sur users)."""
    user_id = uuid.uuid4()
    async with user_session(sessions, user_id) as s:
        s.add(
            User(
                id=user_id,
                name=f"Membre {label}",
                email=email or f"{label}-{uuid.uuid4().hex[:8]}@example.com",
                hashed_password=f"$argon2id$test${user_id.hex}",
            )
        )
    return user_id


async def seed_org(sessions: async_sessionmaker[AsyncSession], label: str) -> OrgGraph:
    """Une organisation avec au moins une ligne dans chaque table métier (hors journal).

    `second_user_id` est un utilisateur qui n'est membre d'aucune organisation.
    """
    org_id = uuid.uuid4()
    user_id = await create_user(sessions, label)
    second_id = await create_user(sessions, f"{label}-2")
    async with tenant_session(sessions, org_id) as s:
        s.add(Organization(id=org_id, name=f"Org {label}"))
        await s.flush()
        s.add(Membership(organization_id=org_id, user_id=user_id, role="owner"))
        s.add(NotificationPreferences(organization_id=org_id, user_id=user_id))
        s.add(
            Invitation(
                organization_id=org_id,
                email=f"invite-{label}@example.com",
                role="member",
                token_hash=uuid.uuid4().bytes,
                expires_at=NOW + timedelta(days=7),
            )
        )
        source = Source(
            organization_id=org_id,
            service="aws",
            name="Production",
            account="412958307716 · eu-west-3",
            status="online",
        )
        s.add(source)
        await s.flush()
        raw = RawEvent(
            organization_id=org_id,
            source_id=source.id,
            event_type="guardduty_finding",
            payload={"Type": "UnauthorizedAccess:EC2/SSHBruteForce"},
            normalized={"class_uid": 2004},
        )
        s.add(raw)
        await s.flush()
        alert = Alert(
            organization_id=org_id,
            source_id=source.id,
            raw_event_id=raw.id,
            event_type="guardduty_finding",
            severity="warning",
            source_ip="203.0.113.7",
            title="Brute force SSH",
            description="…",
            dedupe_hash=uuid.uuid4().hex,
            occurred_at=NOW,
            last_occurred_at=NOW,
        )
        s.add(alert)
        await s.flush()
        incident = Incident(
            **_incident(org_id, await allocate_incident_number(s), source.id, demo=False)
        )
        demo_incident = Incident(
            **_incident(org_id, await allocate_incident_number(s), source.id, demo=True)
        )
        s.add_all([incident, demo_incident])
        await s.flush()
        s.add(IncidentAlert(organization_id=org_id, incident_id=incident.id, alert_id=alert.id))
        s.add(
            IncidentTimelineEvent(
                organization_id=org_id,
                incident_id=incident.id,
                at=NOW,
                title="Premier échec SSH",
                source_service="aws",
                source_name="prod-eu-west-3",
                is_trigger=True,
            )
        )
        s.add(
            IncidentEntity(
                organization_id=org_id, incident_id=incident.id, kind="ip", value="203.0.113.7"
            )
        )
        s.add(
            IncidentPlaybookProgress(
                organization_id=org_id,
                incident_id=incident.id,
                step_id="step-1",
                checked_by=user_id,
            )
        )
        s.add(Attack(**_attack(org_id, source.id)))
        return OrgGraph(
            org_id=org_id,
            user_id=user_id,
            source_id=source.id,
            raw_event_id=raw.id,
            alert_id=alert.id,
            incident_id=incident.id,
            demo_incident_id=demo_incident.id,
            extra={"second_user_id": second_id},
        )


async def add_activity(
    sessions: async_sessionmaker[AsyncSession],
    g: OrgGraph,
    *,
    action: str = "viewed",
    demo: bool = False,
    metadata: dict[str, Any] | None = None,
) -> IncidentActivity:
    async with tenant_session(sessions, g.org_id) as s:
        row = IncidentActivity(
            organization_id=g.org_id,
            incident_id=g.demo_incident_id if demo else g.incident_id,
            actor_type="user",
            actor_id=str(g.user_id),
            action=action,
            metadata_=metadata or {},
        )
        s.add(row)
        await s.flush()
        await s.refresh(row)
        return row

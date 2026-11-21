"""Deux organisations complètes, A et B, pour les tests d'isolation et de contrat.

Les comptes passent par la vraie inscription et la vraie connexion (API). Les données
métier (sources, incidents, attaques…) sont préparées en base par le superuser de test,
comme si les agents les avaient produites. B a plus d'incidents que A : ses numéros
`inc-1004` à `inc-1007` n'existent pas chez A, ce qui permet de viser une ressource de B
par son identifiant public (D-5 : les numéros sont propres à chaque organisation).
"""

import hashlib
import hmac
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
from sqlalchemy import insert, select, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from api_support import NOW, ClientFactory
from auth_support import access_claims, signed_up
from clearsoc_db.models import (
    Attack,
    Incident,
    IncidentActivity,
    IncidentEntity,
    IncidentPlaybookProgress,
    IncidentTimelineEvent,
    Invitation,
    NotificationPreferences,
    Organization,
    Source,
)

Sessions = async_sessionmaker[AsyncSession]
T0 = datetime.fromtimestamp(NOW, tz=UTC)

PLAYBOOK = [
    {
        "id": "revoke-key",
        "title": "Révoquer la clé AKIA••••MPLE",
        "description": "Désactivez la clé dans IAM, puis supprimez-la.",
    },
    {
        "id": "check-cloudtrail",
        "title": "Vérifier CloudTrail",
        "description": "Recherchez les appels faits avec la clé depuis 72 h.",
    },
    {
        "id": "rotate",
        "title": "Remplacer la clé",
        "description": "Créez une nouvelle clé pour le service concerné.",
    },
]


# Clé d'accès de démonstration d'AWS (identifiant public, pas un secret).
ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"


def fingerprint(salt: str, credential_uid: str) -> str:
    """Empreinte d'une credential, calculée comme l'Analyst (recopiée : pas d'import croisé)."""
    digest = hmac.new(salt.encode(), credential_uid.encode(), hashlib.sha256).hexdigest()
    return f"hmac-sha256:{digest}"


@dataclass
class Tenant:
    label: str
    client: httpx.AsyncClient
    email: str
    org_id: uuid.UUID
    user_id: uuid.UUID
    # Identifiants publics des incidents (inc-1000…) et UUID des sources.
    incidents: list[str] = field(default_factory=list)
    incident_ids: dict[str, uuid.UUID] = field(default_factory=dict)
    sources: list[uuid.UUID] = field(default_factory=list)
    # Chaînes propres à cette organisation : elles ne doivent JAMAIS apparaître chez l'autre.
    markers: list[str] = field(default_factory=list)
    # Ressources rattachées à chaque incident (cibles des actions préparées).
    attacker_ip: str = ""
    bucket: str = ""


@dataclass
class World:
    a: Tenant
    b: Tenant


async def _tenant(
    make_client: ClientFactory, seed: Sessions, label: str, ip: str, incidents: int
) -> Tenant:
    client = await make_client(ip=ip)
    email = await signed_up(client, f"world-{label}")
    claims = access_claims(client)
    tenant = Tenant(
        label=label,
        client=client,
        email=email,
        org_id=uuid.UUID(claims["org"]),
        user_id=uuid.UUID(claims["sub"]),
    )
    tag = f"{label.upper()}{uuid.uuid4().hex[:8]}"
    org = tenant.org_id
    tenant.markers += [email, str(org), f"source-{tag}", f"incident-{tag}", f"invite-{tag}"]
    attacker_ip = "192.0.2.250" if label == "b" else "203.0.113.42"
    tenant.markers.append(attacker_ip)
    tenant.attacker_ip = attacker_ip
    tenant.bucket = f"clearsoc-{label}-{tag.lower()}-backups"

    async with seed() as session, session.begin():
        salt = (
            await session.execute(select(Organization.entity_salt).where(Organization.id == org))
        ).scalar_one()
        aws = uuid.uuid4()
        github = uuid.uuid4()
        hook = uuid.uuid4()
        await session.execute(
            insert(Source).values(
                [
                    {
                        "id": aws,
                        "organization_id": org,
                        "service": "aws",
                        "name": f"source-{tag}",
                        "account": "412958307716 · eu-west-3",
                        "region": "eu-west-3",
                        "status": "error",
                        "error": "Accès refusé à GuardDuty (guardduty:ListFindings)",
                        "last_sync_at": T0 - timedelta(hours=2),
                        "credentials_encrypted": b"chiffre",
                    },
                    {
                        "id": hook,
                        "organization_id": org,
                        "service": "webhook",
                        "name": f"Grafana {tag}",
                        "account": "webhook",
                        "region": None,
                        "status": "online",
                        "error": None,
                        "last_sync_at": T0 - timedelta(minutes=3),
                        "credentials_encrypted": b"chiffre",
                    },
                    {
                        "id": github,
                        "organization_id": org,
                        "service": "github",
                        "name": f"GitHub {tag}",
                        "account": "acme-corp",
                        "region": None,
                        "status": "error",
                        "error": "GitHub refuse le jeton : il a expiré ou a été révoqué.",
                        "last_sync_at": T0 - timedelta(hours=5),
                        "credentials_encrypted": b"chiffre",
                    },
                ]
            )
        )
        tenant.sources += [aws, hook, github]
        for n in range(incidents):
            number = 1000 + n
            incident_id = uuid.uuid4()
            severity = ("critical", "warning", "info", "warning")[n % 4]
            detected = T0 - timedelta(hours=n + 1)
            await session.execute(
                insert(Incident).values(
                    id=incident_id,
                    organization_id=org,
                    number=number,
                    title=f"incident-{tag} n°{number} : clé AWS exposée",
                    severity=severity,
                    status="open",
                    summary_json={
                        "happened": f"Une clé d'accès AWS a été publiée (incident-{tag}).",
                        "impact": "La clé permet de lister les buckets S3.",
                        "exposed": {
                            "heading": "Clé exposée",
                            "lines": ["AKIA••••MPLE", f"{attacker_ip}"],
                        },
                    },
                    reasoning=[
                        "La clé apparaît dans un commit public.",
                        "La clé est encore active.",
                        "Le dépôt est public depuis 2 jours.",
                    ],
                    playbook_json=PLAYBOOK,
                    text_source="template",
                    alert_count=1,
                    first_seen=detected,
                    last_seen=detected,
                    trigger_source_id=aws,
                    created_at=detected,
                )
            )
            await session.execute(
                insert(IncidentTimelineEvent).values(
                    organization_id=org,
                    incident_id=incident_id,
                    at=detected,
                    title=f"Secret détecté dans source-{tag}",
                    source_service="aws",
                    source_name=f"source-{tag}",
                    is_trigger=True,
                )
            )
            await session.execute(
                insert(IncidentEntity).values(
                    [
                        {
                            "organization_id": org,
                            "incident_id": incident_id,
                            "kind": kind,
                            "value": value,
                            "role": role,
                        }
                        for kind, value, role in (
                            ("ip", attacker_ip, "source"),
                            ("resource", tenant.bucket, "target"),
                            ("credential", fingerprint(salt, ACCESS_KEY_ID), "credential"),
                        )
                    ]
                )
            )
            await session.execute(
                insert(IncidentActivity).values(
                    organization_id=org,
                    incident_id=incident_id,
                    actor_type="agent",
                    actor_id="analyst",
                    action="created",
                )
            )
            public_id = f"inc-{number}"
            tenant.incidents.append(public_id)
            tenant.incident_ids[public_id] = incident_id
        await session.execute(
            update(Organization)
            .where(Organization.id == org)
            .values(next_incident_number=1000 + incidents)
        )
        await session.execute(
            insert(IncidentPlaybookProgress).values(
                organization_id=org,
                incident_id=tenant.incident_ids[tenant.incidents[-1]],
                step_id="revoke-key",
                checked_by=tenant.user_id,
            )
        )
        await session.execute(
            insert(Attack).values(
                organization_id=org,
                source_id=aws,
                ip=attacker_ip,
                country_name="Pays-Bas",
                country_code="NL",
                origin_lon=4.90,
                origin_lat=52.37,
                target_name=f"source-{tag}",
                target_lon=2.35,
                target_lat=48.86,
                attack_type="brute-force",
                label="SSH Brute Force",
                severity="critical",
                at=T0 - timedelta(minutes=30),
            )
        )
        await session.execute(
            insert(Invitation).values(
                organization_id=org,
                email=f"invite-{tag}@example.com",
                role="member",
                token_hash=uuid.uuid4().bytes,
                invited_by=tenant.user_id,
                expires_at=T0 + timedelta(days=7),
            )
        )
        await session.execute(
            pg_insert(NotificationPreferences)
            .values(organization_id=org, user_id=tenant.user_id)
            .on_conflict_do_nothing()
        )
    return tenant


async def build_world(make_client: ClientFactory, seed: Sessions) -> World:
    a = await _tenant(make_client, seed, "a", "198.51.100.101", incidents=4)
    b = await _tenant(make_client, seed, "b", "198.51.100.102", incidents=8)
    return World(a=a, b=b)


async def snapshot(seed: Sessions, org: uuid.UUID) -> dict[str, Any]:
    """Tout ce qu'une requête de l'autre organisation pourrait modifier chez `org`."""
    queries = {
        "incidents": "SELECT number, status FROM incidents WHERE organization_id = :o ORDER BY 1",
        "playbook": "SELECT incident_id::text, step_id FROM incident_playbook_progress"
        " WHERE organization_id = :o ORDER BY 1, 2",
        "activity": "SELECT count(*) FROM incident_activity WHERE organization_id = :o",
        "sources": "SELECT id::text, status, error, name, credentials_encrypted FROM sources"
        " WHERE organization_id = :o ORDER BY 1",
        "invitations": "SELECT email FROM invitations WHERE organization_id = :o ORDER BY 1",
        "preferences": "SELECT user_id::text, email_enabled, slack_enabled, critical_only"
        " FROM notification_preferences WHERE organization_id = :o ORDER BY 1",
        "members": "SELECT user_id::text FROM memberships WHERE organization_id = :o ORDER BY 1",
        "journal": "SELECT count(*) FROM organization_activity WHERE organization_id = :o",
    }
    found: dict[str, Any] = {}
    async with seed() as session:
        for name, sql in queries.items():
            found[name] = [tuple(r) for r in await session.execute(text(sql), {"o": org})]
    return found

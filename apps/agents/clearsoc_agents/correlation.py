"""Corrélation : à quel incident ouvert une alerte appartient-elle ?

Deux alertes vont dans le même incident si elles partagent une **IP**, une **ressource** (la
spec : « même IP source OU même asset ») ou une **credential** (la même clé exposée puis
utilisée, ajout du 2026-11-08) dans une fenêtre de **15 minutes**, et rien d'autre.

Une credential n'est jamais stockée en clair : l'entité porte une empreinte
`HMAC-SHA256(sel de l'organisation, identifiant)` (`credential_fingerprint`). Le sel est propre à
chaque organisation (`organizations.entity_salt`, 0007). Le connecteur doit donner le même
identifiant des deux côtés (l'ID d'une clé d'accès, pas son secret) : une valeur masquée ne
corrèle qu'avec la même valeur masquée.

Les garanties :

- **même organisation** : filtre explicite sur `organization_id`, en plus de la RLS. Les deux
  barrières sont testées séparément (la RLS seule, puis sans RLS) ;
- **même chaîne** : une alerte réelle ne rejoint jamais un incident de démo, ni l'inverse ;
- **jamais un incident résolu** (D-28) : une nouvelle alerte ouvre un nouvel incident ;
- **déterministe** : s'il y a plusieurs candidats, le plus récemment actif, puis le plus récent.

L'identité de l'acteur (`user`) est enregistrée comme entité mais ne sert pas à corréler :
deux actions légitimes d'un même développeur ne forment pas un incident.
"""

import hashlib
import hmac
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import select, tuple_
from sqlalchemy.ext.asyncio import AsyncSession

from clearsoc_agents.rules import source_ip
from clearsoc_db.models import Incident, IncidentEntity
from clearsoc_shared.enums import EntityKind, IncidentStatus
from clearsoc_shared.ocsf import OcsfEvent

CORRELATION_WINDOW = timedelta(minutes=15)

ROLE_ACTOR = "actor"
ROLE_SOURCE = "source"
ROLE_TARGET = "target"
ROLE_CREDENTIAL = "credential"

CORRELATING_KINDS = frozenset({EntityKind.IP, EntityKind.RESOURCE, EntityKind.CREDENTIAL})
FINGERPRINT_PREFIX = "hmac-sha256:"


@dataclass(frozen=True)
class Entity:
    kind: EntityKind
    value: str
    role: str


def credential_fingerprint(salt: str, credential_uid: str) -> str:
    """Empreinte d'un identifiant de credential, salée par organisation. Jamais réversible."""
    digest = hmac.new(salt.encode(), credential_uid.strip().encode(), hashlib.sha256)
    return FINGERPRINT_PREFIX + digest.hexdigest()


def credentials_of(event: OcsfEvent) -> list[str]:
    """Identifiants de credential de l'événement : celle exposée, celle utilisée."""
    found = []
    if event.finding is not None and event.finding.credential_uid:
        found.append(event.finding.credential_uid)
    if event.actor is not None and event.actor.credential_uid:
        found.append(event.actor.credential_uid)
    return [c for c in found if c.strip()]


def entities_of(
    event: OcsfEvent | None, alert_ip: str | None, salt: str | None = None
) -> list[Entity]:
    """Qui et quoi : acteur, IP d'origine, ressource visée, credentials (en empreinte, si le sel
    de l'organisation est fourni). Valeurs déjà bornées par l'OCSF.

    Sans événement (purgé avant l'analyse), seule l'IP de l'alerte est connue.
    """
    found: list[Entity] = []
    if event is not None and event.actor is not None and event.actor.user:
        found.append(Entity(EntityKind.USER, event.actor.user, ROLE_ACTOR))
    ip = (source_ip(event) if event is not None else None) or alert_ip
    if ip:
        found.append(Entity(EntityKind.IP, ip, ROLE_SOURCE))
    if event is not None and event.resource is not None:
        resource = event.resource.uid or event.resource.name
        if resource:
            found.append(Entity(EntityKind.RESOURCE, resource, ROLE_TARGET))
    if event is not None and salt:
        for uid in dict.fromkeys(credentials_of(event)):
            fingerprint = credential_fingerprint(salt, uid)
            found.append(Entity(EntityKind.CREDENTIAL, fingerprint, ROLE_CREDENTIAL))
    return found


def correlation_keys(entities: list[Entity]) -> list[tuple[str, str]]:
    return sorted({(e.kind.value, e.value) for e in entities if e.kind in CORRELATING_KINDS})


async def find_correlated_incident(
    session: AsyncSession,
    organization_id: uuid.UUID,
    entities: list[Entity],
    occurred_at: datetime,
    *,
    is_demo: bool,
) -> uuid.UUID | None:
    """L'incident ouvert de l'organisation qui partage une IP ou une ressource dans la fenêtre.

    La ligne trouvée est verrouillée (`FOR UPDATE`) jusqu'à la fin de la transaction.
    """
    keys = correlation_keys(entities)
    if not keys:
        return None
    statement = (
        select(Incident.id)
        .join(
            IncidentEntity,
            (IncidentEntity.incident_id == Incident.id)
            & (IncidentEntity.organization_id == Incident.organization_id),
        )
        .where(
            Incident.organization_id == organization_id,
            IncidentEntity.organization_id == organization_id,
            Incident.is_demo.is_(is_demo),
            Incident.status != IncidentStatus.RESOLVED.value,
            tuple_(IncidentEntity.kind, IncidentEntity.value).in_(keys),
            Incident.first_seen - CORRELATION_WINDOW <= occurred_at,
            Incident.last_seen + CORRELATION_WINDOW >= occurred_at,
        )
        .order_by(Incident.last_seen.desc(), Incident.number.desc())
        .limit(1)
        .with_for_update(of=Incident)
    )
    return (await session.execute(statement)).scalar_one_or_none()

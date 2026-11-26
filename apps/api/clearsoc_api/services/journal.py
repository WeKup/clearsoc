"""Le journal des actions, par une seule fonction : `record`.

Toute mutation d'une route écrit sa ligne ICI, avec la session de la mutation elle-même :
même transaction, donc l'une n'existe jamais sans l'autre. Une action sur un incident va
dans `incident_activity` (chaîné, 0002), une action sur l'organisation dans
`organization_activity` (0010) ; le choix découle du type d'action, pas de l'appelant.

Une action visible par l'équipe inscrit aussi sa notification temps réel (`NOTIFIES`) dans la
transaction ouverte par `realtime.mutation` : elle ne part qu'après la validation.

Les métadonnées passent par une liste blanche de clés et de types simples, et une valeur
qui ressemble à un secret (préfixe `whsec_`, motif de clé connu) est refusée : le journal
ne peut pas devenir un endroit où un secret traîne.
"""

import uuid
from dataclasses import dataclass
from typing import Any

from sqlalchemy import insert
from sqlalchemy.ext.asyncio import AsyncSession

from clearsoc_db.models import IncidentActivity, OrganizationActivity
from clearsoc_queue.notifications import Notification, NotificationType
from clearsoc_shared.enums import ActivityAction, ActorType, OrganizationAction
from clearsoc_shared.redact import find_secrets

from . import realtime

# Clés admises dans `metadata`, et la longueur maximale de leur valeur texte.
METADATA_KEYS: dict[str, int] = {
    "from": 32,
    "to": 32,
    "stepId": 64,
    "actionId": 64,
    "status": 32,
    "target": 300,
    "service": 32,
    "email": 0,
    "slack": 0,
    "criticalOnly": 0,
    # Source de démonstration créée par le simulateur (3.4) : booléen.
    "demo": 0,
}
SECRET_PREFIXES = ("whsec_",)

# Actions qui changent ce que voit l'équipe → notification après validation. Les autres
# (`viewed`, rotation d'un secret, préférences personnelles) ne publient rien.
NOTIFIES: dict[ActivityAction | OrganizationAction, NotificationType] = {
    ActivityAction.ACKNOWLEDGED: "incident.updated",
    ActivityAction.ESCALATED: "incident.updated",
    ActivityAction.RESOLVED: "incident.updated",
    ActivityAction.REOPENED: "incident.updated",
    ActivityAction.PLAYBOOK_STEP_CHECKED: "incident.updated",
    ActivityAction.PLAYBOOK_STEP_UNCHECKED: "incident.updated",
    ActivityAction.ACTION_PREPARED: "incident.updated",
    OrganizationAction.SOURCE_CREATED: "source.updated",
    OrganizationAction.SOURCE_RECONNECT_REQUESTED: "source.updated",
}


class JournalError(ValueError):
    """Métadonnées refusées : erreur de programmation, jamais une donnée du client."""


@dataclass(frozen=True)
class Actor:
    type: ActorType
    id: str


def user_actor(user_id: uuid.UUID) -> Actor:
    return Actor(ActorType.USER, str(user_id))


def _clean(metadata: dict[str, Any]) -> dict[str, Any]:
    for key, value in metadata.items():
        if key not in METADATA_KEYS:
            raise JournalError(f"clé de journal non prévue : {key}")
        if isinstance(value, bool) or value is None:
            continue
        if not isinstance(value, str) or len(value) > METADATA_KEYS[key]:
            raise JournalError(f"valeur de journal refusée pour {key}")
        if value.startswith(SECRET_PREFIXES) or find_secrets(value):
            raise JournalError(f"valeur de journal refusée pour {key}")
    return dict(metadata)


async def _insert(session: AsyncSession, table: Any, values: dict[str, Any]) -> None:
    # Sans RETURNING : l'API n'a pas le droit de relire `organization_activity`.
    await session.execute(insert(table).values(**values))


async def record(
    session: AsyncSession,
    *,
    organization_id: uuid.UUID,
    actor: Actor,
    action: ActivityAction | OrganizationAction,
    incident_id: uuid.UUID | None = None,
    subject_id: uuid.UUID | None = None,
    metadata: dict[str, Any] | None = None,
) -> None:
    clean = _clean(metadata or {})
    entity: uuid.UUID | None
    common = {
        "organization_id": organization_id,
        "actor_type": actor.type.value,
        "actor_id": actor.id,
        "action": action.value,
        "metadata_": clean,
    }
    if isinstance(action, ActivityAction):
        if incident_id is None or subject_id is not None:
            raise JournalError("une action d'incident vise un incident, et lui seul")
        await _insert(session, IncidentActivity, {**common, "incident_id": incident_id})
        entity = incident_id
    else:
        if incident_id is not None:
            raise JournalError("une action d'organisation ne vise pas un incident")
        await _insert(
            session,
            OrganizationActivity,
            {**common, "id": uuid.uuid4(), "subject_id": subject_id},
        )
        entity = subject_id
    kind = NOTIFIES.get(action)
    if kind is not None:
        if entity is None:
            raise JournalError("une action notifiée vise une ressource")
        realtime.register(session, Notification(type=kind, entity_id=entity))

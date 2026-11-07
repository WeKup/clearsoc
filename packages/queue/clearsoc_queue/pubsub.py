"""Notifications temps réel : un canal Redis par organisation (`notifications:{org_id}`).

L'isolation tient à la structure : le nom du canal est construit à partir d'un UUID
validé, et un abonné ne reçoit que le canal de son organisation. Aucun filtre à
« penser à appliquer ». Une notification ne porte qu'un type et un identifiant ;
le front relit la donnée par l'API (donc sous RLS).
"""

import uuid
from collections.abc import AsyncIterator
from typing import Literal

import redis.asyncio as aioredis
from pydantic import BaseModel, ConfigDict, ValidationError

NotificationType = Literal["incident.created", "incident.updated", "alert.created"]


class Notification(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    type: NotificationType
    entity_id: uuid.UUID


def channel_for(organization_id: uuid.UUID) -> str:
    if not isinstance(organization_id, uuid.UUID):
        raise TypeError("organization_id doit être un UUID")
    return f"notifications:{organization_id}"


async def notify(
    redis: aioredis.Redis, organization_id: uuid.UUID, notification: Notification
) -> int:
    """Publie une notification ; renvoie le nombre d'abonnés qui l'ont reçue."""
    receivers: int = await redis.publish(
        channel_for(organization_id), notification.model_dump_json()
    )
    return receivers


async def subscribe(
    redis: aioredis.Redis, organization_id: uuid.UUID
) -> AsyncIterator[Notification]:
    """Notifications de CETTE organisation. Un message illisible est ignoré, pas fatal."""
    channel = channel_for(organization_id)
    async with redis.pubsub() as pubsub:
        await pubsub.subscribe(channel)
        async for item in pubsub.listen():
            if item["type"] != "message":
                continue
            try:
                yield Notification.model_validate_json(item["data"])
            except ValidationError:
                continue

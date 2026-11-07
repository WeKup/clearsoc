"""`ingest()` : LA seule entrée du pipeline. Connecteurs, webhook et simulateur y passent.

Deux étapes, toujours dans cet ordre :
1. écriture de `raw_events` (payload brut + événement OCSF) dans une transaction liée à
   l'organisation de la source (`tenant_session`, donc sous RLS) ;
2. publication sur le flux `raw_events` d'un message qui ne contient que des identifiants.

L'organisation vient TOUJOURS de `SourceRef`, construit par l'appelant à partir de la source
en base, jamais du contenu reçu. La clé étrangère composite `(organization_id, source_id)`
garantit en plus que la source appartient bien à cette organisation.

Limite : Postgres et Redis ne forment pas une transaction. Si la publication échoue après
l'écriture, l'événement reste en base, non publié ; l'erreur est loguée avec son identifiant
et `python -m clearsoc_queue.replay` le republie (il cible les `raw_events` sans alerte).
"""

import logging
import re
import uuid
from dataclasses import dataclass
from typing import Any

import redis.asyncio as aioredis
from redis.exceptions import RedisError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from clearsoc_db.models import RawEvent
from clearsoc_db.tenancy import tenant_session
from clearsoc_queue.streams import STREAM_RAW_EVENTS, StreamMessage, publish
from clearsoc_shared.enums import IncidentOrigin
from clearsoc_shared.ocsf import OcsfEvent, check_raw_payload

log = logging.getLogger("clearsoc.ingest")

# Type d'événement propre au connecteur (« dependabot.alert.created », « webhook.event »…).
_EVENT_TYPE = re.compile(r"[a-z0-9][a-z0-9_.:-]{0,63}")


@dataclass(frozen=True)
class SourceRef:
    """Une source telle que lue en base : son organisation n'est jamais fournie par l'extérieur."""

    organization_id: uuid.UUID
    source_id: uuid.UUID


async def ingest(
    sessions: async_sessionmaker[AsyncSession],
    redis: aioredis.Redis,
    source: SourceRef,
    *,
    payload: dict[str, Any],
    event: OcsfEvent,
    event_type: str,
    origin: IncidentOrigin = IncidentOrigin.LIVE,
) -> uuid.UUID:
    """Écrit l'événement puis le publie. Renvoie l'identifiant du `raw_event` créé."""
    if not _EVENT_TYPE.fullmatch(event_type):
        raise ValueError("type d'événement invalide")
    check_raw_payload(payload)

    raw_event_id = uuid.uuid4()
    async with tenant_session(sessions, source.organization_id) as session:
        session.add(
            RawEvent(
                id=raw_event_id,
                organization_id=source.organization_id,
                source_id=source.source_id,
                event_type=event_type,
                payload=payload,
                normalized=event.to_json_dict(),
                origin=origin.value,
            )
        )

    message = StreamMessage(organization_id=source.organization_id, raw_event_id=raw_event_id)
    try:
        await publish(redis, STREAM_RAW_EVENTS, message)
    except RedisError as exc:
        log.error(
            "Événement enregistré mais non publié (%s) : à republier avec clearsoc_queue.replay",
            type(exc).__name__,
            extra={
                "organization_id": str(source.organization_id),
                "raw_event_id": str(raw_event_id),
            },
        )
    return raw_event_id

"""Notifications temps réel des mutations de l'API, publiées APRÈS la validation.

Toute route qui modifie ouvre sa transaction par `mutation(deps, org)`. `journal.record`
y inscrit la notification qui correspond à l'action (`incident.updated`, `source.updated`),
et elle n'est publiée qu'une fois la transaction validée : une mutation annulée ne prévient
personne, et un membre prévenu relit toujours un état qui existe.

La publication est au mieux : Redis indisponible ne fait pas échouer une mutation déjà
validée (le front relit à la reconnexion). L'échec est noté par son type d'exception.
"""

import logging
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import TYPE_CHECKING

from redis.exceptions import RedisError
from sqlalchemy.ext.asyncio import AsyncSession

from clearsoc_db.tenancy import tenant_session
from clearsoc_queue.notifications import Notification, notify

if TYPE_CHECKING:
    from ..app import ApiDeps

log = logging.getLogger("clearsoc.api")

_PENDING = "clearsoc.pending_notifications"


class OutsideMutationError(RuntimeError):
    """Une action qui notifie, écrite hors de `mutation()` : erreur de programmation."""


def register(session: AsyncSession, notification: Notification) -> None:
    pending = session.info.get(_PENDING)
    if pending is None:
        raise OutsideMutationError("action notifiée hors de realtime.mutation()")
    pending.append(notification)


@asynccontextmanager
async def mutation(deps: "ApiDeps", organization_id: uuid.UUID) -> AsyncIterator[AsyncSession]:
    pending: list[Notification] = []
    async with tenant_session(deps.sessions, organization_id) as session:
        session.info[_PENDING] = pending
        yield session
    # Atteint seulement si la transaction a été validée.
    await publish(deps, organization_id, pending)


async def publish(deps: "ApiDeps", organization_id: uuid.UUID, pending: list[Notification]) -> None:
    for notification in dict.fromkeys(pending):  # une fois chacune, dans l'ordre
        try:
            await notify(deps.redis, organization_id, notification, retention=deps.stream.retention)
        except RedisError as exc:
            log.warning("Notification temps réel non publiée (%s)", type(exc).__name__)

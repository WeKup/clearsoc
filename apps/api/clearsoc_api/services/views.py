"""Consultation d'un incident : une ligne `viewed` au journal, au mieux (spec, section 11).

Au plus une ligne par utilisateur, par incident et par heure GLISSANTE (horloge de
l'application) : sans cela, chaque rechargement de page allongerait la chaîne du journal.
La dernière consultation journalisée est notée dans Redis ; un script Lua compare et note
d'un seul coup (deux onglets ouverts ensemble ne font qu'une ligne).

L'écriture est au mieux, dans sa propre transaction, APRÈS la lecture : si Redis ou la base
échouent, la consultation réussit quand même. L'échec n'est noté que par le type de
l'exception (jamais son message, l'incident ni l'utilisateur). Si le journal échoue après
la réservation, celle-ci est rendue : la consultation suivante sera journalisée.

Les lignes `viewed` ne comptent dans aucune métrique (services/dashboard.py) et ne publient
aucune notification.
"""

import logging
import uuid
from typing import TYPE_CHECKING

import redis.asyncio as aioredis

from clearsoc_db.tenancy import tenant_session
from clearsoc_shared.enums import ActivityAction

from . import journal

if TYPE_CHECKING:
    from ..app import ApiDeps

log = logging.getLogger("clearsoc.api")

VIEW_WINDOW_SECONDS = 3600
_PREFIX = "journal:viewed:"

# KEYS[1] : la clé ; ARGV : maintenant, fenêtre, durée de vie de la clé.
_CLAIM = """
local last = redis.call('GET', KEYS[1])
if last and (tonumber(ARGV[1]) - tonumber(last)) < tonumber(ARGV[2]) then
  return 0
end
redis.call('SET', KEYS[1], ARGV[1], 'EX', ARGV[3])
return 1
"""
# Rend la réservation, seulement si c'est encore la nôtre.
_RELEASE = """
if redis.call('GET', KEYS[1]) == ARGV[1] then
  return redis.call('DEL', KEYS[1])
end
return 0
"""


def _key(organization_id: uuid.UUID, user_id: uuid.UUID, incident_id: uuid.UUID) -> str:
    return f"{_PREFIX}{organization_id}:{user_id}:{incident_id}"


def _stamp(now: float) -> str:
    return repr(float(now))


async def claim_view(
    redis: aioredis.Redis,
    organization_id: uuid.UUID,
    user_id: uuid.UUID,
    incident_id: uuid.UUID,
    now: float,
) -> bool:
    """Vrai si cette consultation doit être journalisée (et la réserve)."""
    claimed = await redis.eval(
        _CLAIM,
        1,
        _key(organization_id, user_id, incident_id),
        _stamp(now),
        VIEW_WINDOW_SECONDS,
        VIEW_WINDOW_SECONDS + 60,
    )
    return bool(claimed)


async def release_view(
    redis: aioredis.Redis,
    organization_id: uuid.UUID,
    user_id: uuid.UUID,
    incident_id: uuid.UUID,
    now: float,
) -> None:
    await redis.eval(_RELEASE, 1, _key(organization_id, user_id, incident_id), _stamp(now))


async def record_view(
    deps: "ApiDeps", organization_id: uuid.UUID, user_id: uuid.UUID, incident_id: uuid.UUID
) -> None:
    now = deps.clock()
    try:
        if not await claim_view(deps.redis, organization_id, user_id, incident_id, now):
            return
    except Exception as exc:  # noqa: BLE001 - au mieux : la lecture a déjà réussi
        log.warning("Consultation non journalisée (viewed, %s)", type(exc).__name__)
        return
    try:
        async with tenant_session(deps.sessions, organization_id) as session:
            await journal.record(
                session,
                organization_id=organization_id,
                actor=journal.user_actor(user_id),
                action=ActivityAction.VIEWED,
                incident_id=incident_id,
            )
    except Exception as exc:  # noqa: BLE001 - au mieux : la lecture a déjà réussi
        log.warning("Consultation non journalisée (viewed, %s)", type(exc).__name__)
        try:
            await release_view(deps.redis, organization_id, user_id, incident_id, now)
        except Exception as again:  # noqa: BLE001
            log.warning("Réservation de consultation non rendue (%s)", type(again).__name__)

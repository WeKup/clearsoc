"""Tâches de maintenance, exécutées avec le rôle `clearsoc_maintenance` uniquement.

La purge est lancée périodiquement par le runner des agents (étape 2.6).
"""

from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from .models import RawEvent
from .roles import MAINTENANCE_ROLE

RAW_EVENTS_RETENTION = timedelta(days=7)


async def _require_maintenance_role(session: AsyncSession) -> None:
    # Avec le rôle applicatif, la purge ne verrait qu'une organisation (RLS) et n'aurait
    # pas le droit DELETE : on refuse explicitement plutôt que d'échouer à moitié.
    current = (await session.execute(text("SELECT current_user"))).scalar_one()
    if current != MAINTENANCE_ROLE:
        raise PermissionError(f"Tâche de maintenance lancée avec le rôle {current}")


async def purge_raw_events(
    sessions: async_sessionmaker[AsyncSession],
    *,
    retention: timedelta = RAW_EVENTS_RETENTION,
    now: datetime | None = None,
) -> int:
    """Supprime les événements bruts plus anciens que `retention`, toutes organisations.

    Les alertes qui les référencent sont conservées (raw_event_id passe à NULL).
    Renvoie le nombre d'événements supprimés.
    """
    cutoff = (now or datetime.now(UTC)) - retention
    async with sessions() as session, session.begin():
        await _require_maintenance_role(session)
        result = await session.execute(delete(RawEvent).where(RawEvent.received_at < cutoff))
    return int(result.rowcount)  # type: ignore[attr-defined]

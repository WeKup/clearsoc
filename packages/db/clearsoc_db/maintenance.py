"""Tâches de maintenance, exécutées avec le rôle `clearsoc_maintenance` uniquement.

La purge est lancée périodiquement par le runner des agents (étape 2.6).
"""

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from .models import Incident, IncidentActivity, RawEvent, Source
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


@dataclass(frozen=True)
class DemoPurge:
    incidents: int
    sources: int
    counter_reset: bool


async def purge_demo_data(
    sessions: async_sessionmaker[AsyncSession], organization_id: uuid.UUID
) -> DemoPurge:
    """Reset du simulateur : supprime les incidents et les sources de DÉMO d'UNE organisation.

    Rôle de maintenance seulement. Ce qui est réel n'est jamais touché : la base borne déjà le
    rôle aux lignes `is_demo` (politiques de 0003, trigger du journal), et chaque suppression
    filtre aussi `is_demo` ici, dans l'organisation demandée. Les alertes, événements bruts,
    attaques et chronologies de ces sources et incidents partent par cascade.

    Les numéros d'incident repartent de 1000 seulement si l'organisation n'a plus aucun
    incident (`reset_demo_incident_counter`) : un numéro réel n'est jamais réutilisé.
    """
    async with sessions() as session, session.begin():
        await _require_maintenance_role(session)
        # D'abord la chaîne de journal de DÉMO (la clé étrangère n'est pas en cascade : le
        # journal est append-only). La chaîne réelle de l'organisation est une autre chaîne
        # (D-23) : elle reste vérifiable.
        await session.execute(
            delete(IncidentActivity).where(
                IncidentActivity.organization_id == organization_id, IncidentActivity.is_demo
            )
        )
        incidents = await session.execute(
            delete(Incident).where(Incident.organization_id == organization_id, Incident.is_demo)
        )
        sources = await session.execute(
            delete(Source).where(Source.organization_id == organization_id, Source.is_demo)
        )
        counter = (
            await session.execute(
                text("SELECT reset_demo_incident_counter(:organization)"),
                {"organization": organization_id},
            )
        ).scalar_one()
    return DemoPurge(
        incidents=int(incidents.rowcount),  # type: ignore[attr-defined]
        sources=int(sources.rowcount),  # type: ignore[attr-defined]
        counter_reset=bool(counter),
    )

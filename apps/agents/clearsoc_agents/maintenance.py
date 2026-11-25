"""Tâche de maintenance périodique : purge des `raw_events` de plus de 7 jours.

Elle n'utilise QUE `DATABASE_MAINTENANCE_URL` (rôle `clearsoc_maintenance`). Sans cette URL,
elle ne tourne pas : jamais de repli sur le rôle applicatif, qui n'a d'ailleurs ni le droit
DELETE sur `raw_events` ni la vue sur toutes les organisations. La base borne elle-même ce
que ce rôle peut supprimer (événements de plus de 7 jours, RLS de 0003).
"""

import asyncio
import logging
from collections.abc import Callable
from contextlib import AbstractContextManager, nullcontext
from datetime import timedelta

from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from clearsoc_agents.base import sleep_until_stopped
from clearsoc_agents.settings import AgentSettings
from clearsoc_db.maintenance import purge_raw_events
from clearsoc_db.session import create_engine, create_sessionmaker

log = logging.getLogger("clearsoc.agents.maintenance")

PURGE_INTERVAL = timedelta(hours=1)


def maintenance_engine(settings: AgentSettings) -> AsyncEngine | None:
    """Moteur du rôle de maintenance, ou None si `DATABASE_MAINTENANCE_URL` est absente."""
    if not settings.database_maintenance_url:
        log.warning(
            "DATABASE_MAINTENANCE_URL absente : la purge des événements bruts ne tournera pas"
        )
        return None
    return create_engine(settings.database_maintenance_url, pool_size=1, max_overflow=0)


class MaintenanceTask:
    name = "maintenance"

    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        *,
        interval: timedelta = PURGE_INTERVAL,
        activity: Callable[[], AbstractContextManager[None]] = nullcontext,
    ) -> None:
        self.sessions = sessions
        self.interval = interval
        # Phase de travail signalée à la pulsation des agents (une purge = un appel).
        self.activity = activity

    @classmethod
    def from_engine(
        cls,
        engine: AsyncEngine,
        *,
        interval: timedelta = PURGE_INTERVAL,
        activity: Callable[[], AbstractContextManager[None]] = nullcontext,
    ) -> "MaintenanceTask":
        return cls(create_sessionmaker(engine), interval=interval, activity=activity)

    async def run_once(self) -> int:
        purged = await purge_raw_events(self.sessions)
        log.info("Purge des événements bruts : %d supprimé(s)", purged)
        return purged

    async def run(self, stop: asyncio.Event) -> None:
        while not stop.is_set():
            try:
                with self.activity():
                    await self.run_once()
            except Exception as exc:  # noqa: BLE001 - une purge ratée sera refaite au cycle suivant
                log.error("Purge en échec (%s)", type(exc).__name__)
            if await sleep_until_stopped(stop, self.interval.total_seconds()):
                return

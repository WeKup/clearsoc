"""Runner : lance tous les travaux de fond dans un seul processus asyncio.

    uv run python -m clearsoc_agents.runner

Services lancés : Triage, Analyst (consumers Redis), poller des connecteurs, et la purge si
`DATABASE_MAINTENANCE_URL` est fournie. Les stubs (Veille, Réponse, Briefing) ne sont pas
lancés.

- **Job bloqué sans plantage** : chaque job signale ses phases de travail à la pulsation
  (`heartbeat.py`) ; un job bloqué, ou la boucle figée, fait terminer le processus par le chien
  de garde, et Docker le relance. Le contrôle de santé lit le fichier de pulsation.

- **Isolation des pannes** : chaque job tourne sous `supervise`. S'il lève une exception
  (ou s'arrête seul), il est relancé après un délai croissant (1 s, 2, 4… jusqu'à 60 s) ; les
  autres jobs continuent. Seul le type de l'erreur est logué.
- **Arrêt propre** : SIGTERM ou SIGINT positionne l'événement d'arrêt. Chaque job termine
  ce qu'il fait (un consumer finit son message en cours ; un message non acquitté sera repris
  par XAUTOCLAIM, jamais perdu), puis le runner attend au plus `shutdown_timeout` avant
  d'annuler ceux qui traînent, et ferme ses connexions.
- **Message toxique** : géré par le consumer (dead letter après `max_deliveries`), il ne fait
  jamais tomber le job.
"""

import asyncio
import logging
import signal
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

import redis.asyncio as aioredis

from clearsoc_agents.analyst import AnalystAgent
from clearsoc_agents.base import BaseAgent, sleep_until_stopped
from clearsoc_agents.briefing import BriefingAgent
from clearsoc_agents.geoip import load_geolocator
from clearsoc_agents.heartbeat import Heartbeat, Watchdog, heartbeat_file, pulse
from clearsoc_agents.maintenance import MaintenanceTask, maintenance_engine
from clearsoc_agents.poller import Poller, connector_loader
from clearsoc_agents.response import ResponseAgent
from clearsoc_agents.settings import AgentSettings
from clearsoc_agents.triage import TriageAgent
from clearsoc_agents.veille import VeilleAgent
from clearsoc_db.roles import AGENTS_ROLE, require_role
from clearsoc_db.session import create_engine, create_sessionmaker
from clearsoc_shared.crypto import CredentialCipher

log = logging.getLogger("clearsoc.agents.runner")

Runnable = Callable[[asyncio.Event], Awaitable[None]]
Closer = Callable[[], Awaitable[None]]

RESTART_MIN_SECONDS = 1.0
RESTART_MAX_SECONDS = 60.0
# Un job resté debout aussi longtemps repart du délai minimal à sa prochaine panne.
HEALTHY_AFTER_SECONDS = 60.0


@dataclass(frozen=True)
class Job:
    name: str
    run: Runnable


async def supervise(
    job: Job,
    stop: asyncio.Event,
    *,
    min_delay: float = RESTART_MIN_SECONDS,
    max_delay: float = RESTART_MAX_SECONDS,
) -> None:
    """Fait tourner `job` jusqu'à l'arrêt, en le relançant après chaque panne."""
    delay = min_delay
    while not stop.is_set():
        started = time.monotonic()
        try:
            await job.run(stop)
            if stop.is_set():
                return
            log.warning("Job %s arrêté de lui-même, relance dans %.0f s", job.name, delay)
        except Exception as exc:  # noqa: BLE001 - une panne n'arrête jamais les autres jobs
            log.error(
                "Job %s en échec (%s), relance dans %.0f s",
                job.name,
                type(exc).__name__,
                delay,
            )
        if time.monotonic() - started >= HEALTHY_AFTER_SECONDS:
            delay = min_delay
        if await sleep_until_stopped(stop, delay):
            return
        delay = min(delay * 2, max_delay)


def install_signal_handlers(stop: asyncio.Event) -> Callable[[], None]:
    """SIGTERM et SIGINT → arrêt demandé. Renvoie de quoi rétablir les gestionnaires d'avant."""
    loop = asyncio.get_running_loop()
    signals = (signal.SIGTERM, signal.SIGINT)
    try:
        for sig in signals:
            loop.add_signal_handler(sig, stop.set)
    except NotImplementedError:  # Windows : pas de add_signal_handler
        previous = {sig: signal.getsignal(sig) for sig in signals}

        def request_stop(_signum: int, _frame: object) -> None:
            loop.call_soon_threadsafe(stop.set)

        for sig in signals:
            signal.signal(sig, request_stop)

        def restore_windows() -> None:
            for sig, handler in previous.items():
                signal.signal(sig, handler)

        return restore_windows

    def restore() -> None:
        for sig in signals:
            loop.remove_signal_handler(sig)

    return restore


class Runner:
    def __init__(
        self,
        jobs: list[Job],
        *,
        closers: list[Closer] | None = None,
        shutdown_timeout: float = 30.0,
        min_restart_delay: float = RESTART_MIN_SECONDS,
    ) -> None:
        self.jobs = jobs
        self.closers = closers or []
        self.shutdown_timeout = shutdown_timeout
        self.min_restart_delay = min_restart_delay

    async def run(self, stop: asyncio.Event | None = None) -> None:
        stop = stop or asyncio.Event()
        restore = install_signal_handlers(stop)
        tasks = [
            asyncio.create_task(
                supervise(job, stop, min_delay=self.min_restart_delay), name=job.name
            )
            for job in self.jobs
        ]
        log.info("Agents démarrés : %s", ", ".join(s.name for s in self.jobs))
        try:
            await stop.wait()
            log.info("Arrêt demandé : fin des traitements en cours")
            _, pending = await asyncio.wait(tasks, timeout=self.shutdown_timeout)
            for task in pending:
                log.warning("Job %s annulé : arrêt trop long", task.get_name())
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
        finally:
            restore()
            for close in self.closers:
                try:
                    await close()
                except Exception as exc:  # noqa: BLE001 - fermer le reste quoi qu'il arrive
                    log.warning("Fermeture incomplète (%s)", type(exc).__name__)
        log.info("Agents arrêtés")


def _sync_closer(close: Callable[[], None]) -> Closer:
    async def closer() -> None:
        close()

    return closer


def build_jobs(
    settings: AgentSettings, *, heartbeat: Heartbeat | None = None
) -> tuple[list[Job], list[Closer]]:
    """Construit les jobs et ce qu'il faudra fermer. Aucune connexion n'est ouverte ici.

    Avec `heartbeat`, chaque job lui signale ses phases de travail et un job `pulsation`
    écrit le fichier lu par le contrôle de santé.
    """
    beat = heartbeat or Heartbeat()
    engine = create_engine(settings.database_url)
    sessions = create_sessionmaker(engine)
    redis = aioredis.Redis.from_url(settings.redis_url, decode_responses=True)
    cipher = CredentialCipher.from_setting(settings.encryption_key)
    closers: list[Closer] = [engine.dispose, redis.aclose]

    # Base ouverte une seule fois, ici : jamais dans le chemin d'un message. Absente, elle ne
    # bloque rien (avertissement, attaques sans position).
    geolocate, close_geoip = load_geolocator(settings.geoip_database)
    if close_geoip is not None:
        closers.append(_sync_closer(close_geoip))

    agents: list[BaseAgent] = [
        TriageAgent(sessions, redis),
        AnalystAgent(sessions, redis, geolocate=geolocate),
        VeilleAgent(),
        ResponseAgent(),
        BriefingAgent(),
    ]
    jobs = [
        Job(a.name, a.consumer(redis, activity=beat.activity(a.name)).run)
        for a in agents
        if a.enabled
    ]
    poller = Poller(
        sessions,
        redis,
        connector_loader(sessions, redis, cipher),
        activity=beat.activity(Poller.name),
    )
    jobs.append(Job(poller.name, poller.run))

    maintenance = maintenance_engine(settings)
    if maintenance is not None:
        task = MaintenanceTask.from_engine(
            maintenance, activity=beat.activity(MaintenanceTask.name)
        )
        jobs.append(Job(task.name, task.run))
        closers.append(maintenance.dispose)
    if heartbeat is not None:
        path = heartbeat_file()

        async def heartbeat_job(stop: asyncio.Event) -> None:
            await pulse(heartbeat, path, stop)

        jobs.append(Job("pulsation", heartbeat_job))
    return jobs, closers


async def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    settings = AgentSettings.from_env()
    # Jamais les droits de l'API : une URL interchangée arrête le démarrage.
    await require_role(settings.database_url, AGENTS_ROLE)
    heartbeat = Heartbeat()
    jobs, closers = build_jobs(settings, heartbeat=heartbeat)
    watchdog = Watchdog(heartbeat)
    watchdog.start()
    try:
        await Runner(jobs, closers=closers).run()
    finally:
        watchdog.stop()


if __name__ == "__main__":
    asyncio.run(main())

"""Pulsation des agents : détecter un job bloqué SANS plantage, et redémarrer le processus.

Docker (hors Swarm) ne relance pas un conteneur « unhealthy » : seul un processus qui se
termine l'est (`restart: unless-stopped`). D'où trois pièces :

- `Heartbeat.working(job)` : chaque job déclare sa phase de travail (une passe d'un consumer,
  un tour du poller, une purge). Une attente entre deux tours n'est pas du travail : un job
  inactif est sain. Un job au travail depuis plus de `max_busy` est BLOQUÉ (appel réseau ou
  base qui ne répond jamais, par exemple).
- `pulse` (job asyncio du runner) : toutes les `interval` secondes, si aucun job n'est bloqué,
  écrit l'heure dans le fichier de pulsation (lu par le contrôle de santé de Docker) et le
  signale au chien de garde. Sinon il n'écrit rien et nomme le job bloqué.
- `Watchdog` (thread) : sans pulsation depuis `max_silence` secondes, il termine le processus
  (code 70), que Docker relance. Un thread, parce qu'un appel bloquant fige toute la boucle
  asyncio, et la pulsation avec elle.

Contrôle de santé (compose.yml) : `python -m clearsoc_agents.heartbeat`, 0 si le fichier
(`HEARTBEAT_FILE`) a moins de `MAX_SILENCE_SECONDS`, 1 sinon.
"""

import asyncio
import logging
import os
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager
from pathlib import Path

from clearsoc_agents.base import sleep_until_stopped

log = logging.getLogger("clearsoc.agents.heartbeat")

PULSE_INTERVAL_SECONDS = 10.0
MAX_SILENCE_SECONDS = 60.0
# Plus long qu'une passe normale : un consumer traite au plus quelques dizaines de messages par
# passe, chacun borné par son délai (30 s) ; un tour du poller est borné par les délais des
# connecteurs. Au-delà, quelque chose ne répond plus.
MAX_BUSY_SECONDS = 900.0
EXIT_STUCK = 70
DEFAULT_FILE = Path(tempfile.gettempdir()) / "clearsoc-agents.heartbeat"


def heartbeat_file() -> Path:
    return Path(os.environ.get("HEARTBEAT_FILE", "").strip() or DEFAULT_FILE)


class Heartbeat:
    def __init__(
        self,
        *,
        max_busy: float = MAX_BUSY_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.max_busy = max_busy
        self._clock = clock
        self._busy: dict[str, float] = {}
        self._last_pulse = clock()

    @contextmanager
    def working(self, job: str) -> Iterator[None]:
        self._busy[job] = self._clock()
        try:
            yield
        finally:
            self._busy.pop(job, None)

    def activity(self, job: str) -> Callable[[], AbstractContextManager[None]]:
        """Fabrique à donner à un composant : `with activity(): …` = une phase de travail."""
        return lambda: self.working(job)

    def busy(self) -> list[str]:
        return sorted(self._busy)

    def stuck(self) -> list[str]:
        now = self._clock()
        return sorted(job for job, since in self._busy.items() if now - since > self.max_busy)

    def pulsed(self) -> None:
        self._last_pulse = self._clock()

    def silence(self) -> float:
        return self._clock() - self._last_pulse


def _write(path: Path, value: float) -> None:
    """Écriture d'un coup : le contrôle de santé ne lit jamais un fichier à moitié écrit."""
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(f"{value:.3f}", encoding="ascii")
    temporary.replace(path)


async def pulse(
    heartbeat: Heartbeat,
    path: Path,
    stop: asyncio.Event,
    *,
    interval: float = PULSE_INTERVAL_SECONDS,
) -> None:
    while not stop.is_set():
        stuck = heartbeat.stuck()
        if stuck:
            log.error("Job bloqué : %s (pas de pulsation)", ", ".join(stuck))
        else:
            _write(path, time.time())
            heartbeat.pulsed()
        if await sleep_until_stopped(stop, interval):
            return


class Watchdog:
    def __init__(
        self,
        heartbeat: Heartbeat,
        *,
        max_silence: float = MAX_SILENCE_SECONDS,
        interval: float = 5.0,
        on_silence: Callable[[int], object] = os._exit,
    ) -> None:
        self._heartbeat = heartbeat
        self.max_silence = max_silence
        self.interval = interval
        self._exit = on_silence
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, name="watchdog", daemon=True)

    def check(self) -> bool:
        """True (et fin du processus) si la pulsation s'est tue trop longtemps."""
        silence = self._heartbeat.silence()
        if silence <= self.max_silence:
            return False
        log.critical(
            "Aucune pulsation depuis %.0f s : arrêt du processus pour redémarrage", silence
        )
        for handler in logging.getLogger().handlers:
            handler.flush()
        self._exit(EXIT_STUCK)
        return True

    def _loop(self) -> None:
        while not self._stop.wait(self.interval):
            if self.check():
                return

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=self.interval * 2)


def check_file(path: Path, *, max_age: float = MAX_SILENCE_SECONDS) -> int:
    try:
        written = float(path.read_text(encoding="ascii"))
    except (OSError, ValueError):
        return 1
    age = time.time() - written
    return 0 if -5 <= age <= max_age else 1


def main() -> int:
    return check_file(heartbeat_file())


if __name__ == "__main__":
    sys.exit(main())

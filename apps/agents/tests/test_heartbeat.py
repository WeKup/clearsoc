"""Pulsation des agents : un job bloqué sans planter est détecté, et le processus redémarré.

Docker (hors Swarm) ne relance pas un conteneur « unhealthy » : seul un processus qui se
termine l'est. Le chien de garde termine donc le processus quand la pulsation s'arrête.
"""

import asyncio
import time
from pathlib import Path

import pytest

from clearsoc_agents import heartbeat
from clearsoc_agents.heartbeat import Heartbeat, Watchdog, check_file, pulse
from clearsoc_agents.runner import Job, Runner


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


# --- Jobs au travail ---------------------------------------------------------


def test_an_idle_job_is_healthy() -> None:
    clock = Clock()
    beat = Heartbeat(max_busy=60, clock=clock)
    with beat.working("triage"):
        pass
    clock.now += 10_000  # longue attente entre deux tours : ce n'est pas du travail
    assert beat.stuck() == []


def test_a_job_working_too_long_is_stuck() -> None:
    clock = Clock()
    beat = Heartbeat(max_busy=60, clock=clock)
    with beat.working("poller"):
        clock.now += 59
        assert beat.stuck() == []
        clock.now += 2
        assert beat.stuck() == ["poller"]
    assert beat.stuck() == []


def test_working_ends_even_on_error() -> None:
    clock = Clock()
    beat = Heartbeat(max_busy=1, clock=clock)
    with pytest.raises(RuntimeError), beat.working("analyst"):
        raise RuntimeError("panne")
    clock.now += 100
    assert beat.stuck() == []


# --- Pulsation ---------------------------------------------------------------


async def test_pulse_writes_while_every_job_progresses(tmp_path: Path) -> None:
    target = tmp_path / "heartbeat"
    beat = Heartbeat(max_busy=60)
    stop = asyncio.Event()
    task = asyncio.create_task(pulse(beat, target, stop, interval=0.01))
    await asyncio.sleep(0.05)
    stop.set()
    await task
    assert abs(float(target.read_text(encoding="ascii")) - time.time()) < 5
    assert check_file(target, max_age=60) == 0


async def test_pulse_stops_writing_when_a_job_is_stuck(tmp_path: Path) -> None:
    target = tmp_path / "heartbeat"
    clock = Clock()
    beat = Heartbeat(max_busy=60, clock=clock)
    stop = asyncio.Event()
    with beat.working("triage"):
        clock.now += 61
        task = asyncio.create_task(pulse(beat, target, stop, interval=0.01))
        await asyncio.sleep(0.05)
        stop.set()
        await task
    assert not target.exists()
    assert check_file(target, max_age=60) == 1


# --- Contrôle de santé (python -m clearsoc_agents.heartbeat) ------------------------


def test_check_file(tmp_path: Path) -> None:
    target = tmp_path / "heartbeat"
    assert check_file(target, max_age=60) == 1  # absent
    target.write_text("pas un nombre", encoding="ascii")
    assert check_file(target, max_age=60) == 1
    target.write_text(str(time.time() - 120), encoding="ascii")
    assert check_file(target, max_age=60) == 1  # trop ancien
    target.write_text(str(time.time() + 3600), encoding="ascii")
    assert check_file(target, max_age=60) == 1  # dans le futur : illisible, donc refusé
    target.write_text(str(time.time()), encoding="ascii")
    assert check_file(target, max_age=60) == 0


def test_main_uses_the_configured_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "heartbeat"
    monkeypatch.setenv("HEARTBEAT_FILE", str(target))
    assert heartbeat.main() == 1
    target.write_text(str(time.time()), encoding="ascii")
    assert heartbeat.main() == 0


# --- Chien de garde ----------------------------------------------------------


def test_watchdog_exits_only_after_a_silence() -> None:
    clock = Clock()
    beat = Heartbeat(max_busy=60, clock=clock)
    exits: list[int] = []
    dog = Watchdog(beat, max_silence=60, on_silence=exits.append)
    beat.pulsed()
    clock.now += 59
    assert dog.check() is False
    clock.now += 2
    assert dog.check() is True
    assert exits == [heartbeat.EXIT_STUCK]


async def test_a_job_blocked_without_crashing_ends_the_process(tmp_path: Path) -> None:
    """Bout en bout : runner + pulsation + chien de garde, un job qui ne rend jamais la main."""
    beat = Heartbeat(max_busy=0.05)
    exits: list[int] = []
    dog = Watchdog(beat, max_silence=0.3, interval=0.02, on_silence=exits.append)

    async def blocked(stop: asyncio.Event) -> None:
        with beat.working("bloqué"):
            await asyncio.Event().wait()  # appel réseau qui ne répond jamais

    async def heartbeat_job(stop: asyncio.Event) -> None:
        await pulse(beat, tmp_path / "heartbeat", stop, interval=0.02)

    stop = asyncio.Event()
    runner = Runner([Job("bloqué", blocked), Job("pulsation", heartbeat_job)], shutdown_timeout=0.1)
    dog.start()
    task = asyncio.create_task(runner.run(stop))
    for _ in range(200):
        if exits:
            break
        await asyncio.sleep(0.02)
    stop.set()
    await task
    dog.stop()
    assert exits == [heartbeat.EXIT_STUCK]


async def test_a_frozen_event_loop_ends_the_process() -> None:
    """Un appel BLOQUANT fige toute la boucle : seul un thread peut encore le voir."""
    beat = Heartbeat(max_busy=60)
    exits: list[int] = []
    dog = Watchdog(beat, max_silence=0.1, interval=0.02, on_silence=exits.append)
    beat.pulsed()
    dog.start()
    time.sleep(0.3)  # noqa: ASYNC251 - c'est exactement le défaut simulé
    dog.stop()
    assert exits == [heartbeat.EXIT_STUCK]

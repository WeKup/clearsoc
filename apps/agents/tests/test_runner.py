"""Runner : un job en panne ne tue pas les autres, arrêt propre sur SIGTERM."""

import asyncio
import itertools
import signal

import pytest
from cryptography.fernet import Fernet

from clearsoc_agents.runner import Job, Runner, build_jobs, supervise
from clearsoc_agents.settings import AgentSettings, SettingsError


class Worker:
    """Job de test : compte ses tours, s'arrête proprement quand on le lui demande."""

    def __init__(self) -> None:
        self.ticks = 0
        self.stopped_cleanly = False

    async def run(self, stop: asyncio.Event) -> None:
        while not stop.is_set():
            self.ticks += 1
            await asyncio.sleep(0.01)
        self.stopped_cleanly = True


async def test_a_crashing_job_does_not_kill_the_others() -> None:
    healthy = Worker()
    crashes = 0

    async def crashing(stop: asyncio.Event) -> None:
        nonlocal crashes
        crashes += 1
        raise RuntimeError("panne")

    stop = asyncio.Event()
    runner = Runner(
        [Job("sain", healthy.run), Job("en-panne", crashing)],
        min_restart_delay=0.01,
        shutdown_timeout=2,
    )
    task = asyncio.create_task(runner.run(stop))
    await asyncio.sleep(0.3)
    ticks_while_crashing = healthy.ticks
    stop.set()
    await asyncio.wait_for(task, timeout=3)

    assert crashes >= 3  # relancé plusieurs fois
    assert ticks_while_crashing > 5  # l'autre a continué pendant ce temps
    assert healthy.stopped_cleanly


async def test_restart_delay_grows_and_is_capped() -> None:
    attempts: list[float] = []
    loop = asyncio.get_running_loop()

    async def crashing(stop: asyncio.Event) -> None:
        attempts.append(loop.time())
        raise RuntimeError("panne")

    stop = asyncio.Event()
    task = asyncio.create_task(supervise(Job("x", crashing), stop, min_delay=0.05, max_delay=0.2))
    await asyncio.sleep(1.0)
    stop.set()
    await asyncio.wait_for(task, timeout=1)
    gaps = [b - a for a, b in itertools.pairwise(attempts)]
    # 0,05 → 0,1 → 0,2 → 0,2… (timers Windows : ~15 ms de précision, d'où les marges)
    assert gaps[1] > gaps[0] * 1.4  # croissant
    assert gaps[2] > gaps[1] * 1.4
    assert max(gaps) < 0.2 * 1.5  # plafonné


async def test_sigterm_stops_everything_cleanly() -> None:
    workers = [Worker(), Worker()]
    runner = Runner([Job(f"w{i}", w.run) for i, w in enumerate(workers)], shutdown_timeout=2)
    previous = signal.getsignal(signal.SIGTERM)
    task = asyncio.create_task(runner.run())
    await asyncio.sleep(0.1)

    signal.raise_signal(signal.SIGTERM)
    await asyncio.wait_for(task, timeout=3)

    assert all(w.stopped_cleanly for w in workers)
    assert signal.getsignal(signal.SIGTERM) == previous  # gestionnaire d'avant rétabli


async def test_a_job_ignoring_the_stop_is_cancelled_after_the_timeout() -> None:
    cancelled = asyncio.Event()

    async def stubborn(stop: asyncio.Event) -> None:
        try:
            await asyncio.sleep(3600)
        except asyncio.CancelledError:
            cancelled.set()
            raise

    closed: list[str] = []

    async def close() -> None:
        closed.append("fermé")

    stop = asyncio.Event()
    runner = Runner([Job("têtu", stubborn)], closers=[close], shutdown_timeout=0.1)
    task = asyncio.create_task(runner.run(stop))
    await asyncio.sleep(0.05)
    stop.set()
    await asyncio.wait_for(task, timeout=2)
    assert cancelled.is_set()
    assert closed == ["fermé"]  # les connexions sont fermées même dans ce cas


# --- Assemblage et configuration -------------------------------------------------------

ENV = {
    "DATABASE_AGENTS_URL": "postgresql://clearsoc_agents:x@db:5432/clearsoc",
    "REDIS_URL": "redis://:x@redis:6379/0",
    "ENCRYPTION_KEY": Fernet.generate_key().decode(),
}


async def test_jobs_launched_by_the_runner() -> None:
    settings = AgentSettings.from_env(
        {**ENV, "DATABASE_MAINTENANCE_URL": "postgresql://clearsoc_maintenance:y@db:5432/clearsoc"}
    )
    jobs, closers = build_jobs(settings)
    try:
        # Les stubs (veille, response, briefing) ne sont pas lancés.
        assert [s.name for s in jobs] == ["triage", "analyst", "poller", "maintenance"]
    finally:
        for close in closers:
            await close()


def test_the_geolocation_database_path_is_optional_and_configurable() -> None:
    assert AgentSettings.from_env(ENV).geoip_database == "data/geoip/dbip-city-lite.mmdb"
    custom = AgentSettings.from_env({**ENV, "GEOIP_DATABASE": "/srv/geo/city.mmdb"})
    assert custom.geoip_database == "/srv/geo/city.mmdb"


async def test_a_missing_geolocation_database_does_not_stop_the_agents(
    caplog: pytest.LogCaptureFixture,
) -> None:
    settings = AgentSettings.from_env({**ENV, "GEOIP_DATABASE": "/nulle/part/city.mmdb"})
    jobs, closers = build_jobs(settings)
    try:
        assert "analyst" in [s.name for s in jobs]
        assert "refresh_geoip" in caplog.text
    finally:
        for close in closers:
            await close()


async def test_without_maintenance_url_the_purge_does_not_run() -> None:
    """Jamais de repli sur DATABASE_AGENTS_URL : sans URL de maintenance, pas de purge."""
    jobs, closers = build_jobs(AgentSettings.from_env(ENV))
    try:
        assert "maintenance" not in [s.name for s in jobs]
    finally:
        for close in closers:
            await close()


def test_maintenance_url_must_differ_from_the_app_url() -> None:
    with pytest.raises(SettingsError, match="rôle de maintenance"):
        AgentSettings.from_env({**ENV, "DATABASE_MAINTENANCE_URL": ENV["DATABASE_AGENTS_URL"]})


@pytest.mark.parametrize("missing", ["DATABASE_AGENTS_URL", "REDIS_URL", "ENCRYPTION_KEY"])
def test_required_settings(missing: str) -> None:
    env = {**ENV, missing: "change-me"}
    with pytest.raises(SettingsError, match=missing):
        AgentSettings.from_env(env)


def test_settings_never_show_their_secrets() -> None:
    settings = AgentSettings.from_env(ENV)
    assert "clearsoc_agents:x" not in repr(settings)
    assert ENV["ENCRYPTION_KEY"] not in repr(settings)


def test_llm_provider_defaults_to_template_and_refuses_unavailable_ones() -> None:
    assert AgentSettings.from_env(ENV).llm_provider == "template"
    assert AgentSettings.from_env({**ENV, "LLM_PROVIDER": " Template "}).llm_provider == "template"
    for name in ("gemini", "anthropic", "ollama"):
        with pytest.raises(SettingsError, match="LLM_PROVIDER"):
            AgentSettings.from_env({**ENV, "LLM_PROVIDER": name})


async def test_every_job_reports_its_work_to_the_heartbeat() -> None:
    from clearsoc_agents.heartbeat import Heartbeat

    settings = AgentSettings.from_env(
        {**ENV, "DATABASE_MAINTENANCE_URL": "postgresql://clearsoc_maintenance:y@db:5432/clearsoc"}
    )
    beat = Heartbeat(max_busy=60)
    jobs, closers = build_jobs(settings, heartbeat=beat)
    try:
        names = [s.name for s in jobs]
        assert names == ["triage", "analyst", "poller", "maintenance", "pulsation"]
        for job in jobs[:-1]:
            component = getattr(job.run, "__self__", None)
            assert component is not None, job.name
            with component.activity():
                assert beat.busy() == [job.name]
            assert beat.busy() == []
    finally:
        for close in closers:
            await close()

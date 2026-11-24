"""Étape 3.4 : le simulateur est un CLIENT de l'API publique et du webhook signé.

Sans Docker : l'API est remplacée par un faux serveur (`httpx.MockTransport`) qui enregistre
ce qu'il reçoit. Ces tests établissent ce que le simulateur ne fait JAMAIS :

- accepter autre chose qu'un nom de la liste blanche (pas de chemin, pas de traversée) ;
- écrire en base, ou utiliser le rôle des agents ou le superuser (test de structure) ;
- contourner une protection du webhook (il ralentit sur 429, il s'arrête sur 401) ;
- écrire le mot de passe du compte de démo ou le secret du webhook dans ses sorties ;
- dater un événement dans le futur, ou perdre l'écart entre deux événements.
"""

import ast
import base64
import json
import uuid
from datetime import UTC, datetime, timedelta
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any

import httpx
import pytest

from clearsoc_shared.ocsf import parse_ocsf
from scripts.scenarios import SCENARIOS, load_scenario
from scripts.simulate import (
    DemoSettings,
    ScenarioNotAllowed,
    SimulationError,
    Simulator,
    allowed_scenario,
    last_night_anchor,
    plan,
    rebase,
)

ROOT = Path(__file__).resolve().parent.parent
NOW = datetime(2027, 1, 15, 8, 0, tzinfo=UTC)
PASSWORD = "mot-de-passe-de-test-" + uuid.uuid4().hex  # jamais écrit dans le dépôt
WEBHOOK_SECRET = "whsec_" + "Z" * 43
ACCESS_COOKIE = "__Host-clearsoc_access"
CSRF_COOKIE = "__Host-clearsoc_csrf"
ORG = uuid.uuid4()


def settings(**overrides: str) -> DemoSettings:
    return DemoSettings.from_env(
        {
            "CLEARSOC_API_URL": "http://api.test",
            "APP_ORIGIN": "http://localhost:3000",
            "CLEARSOC_DEMO_PASSWORD": PASSWORD,
            **overrides,
        }
    )


# --- Liste blanche -------------------------------------------------------------------------


@pytest.mark.parametrize("name", SCENARIOS)
def test_every_known_scenario_is_allowed(name: str) -> None:
    assert allowed_scenario(name) == name


@pytest.mark.parametrize(
    "name",
    [
        "../night",
        "..\\night",
        "night.json",
        "scenarios/night",
        "/etc/passwd",
        "C:\\Windows\\win.ini",
        "night\x00",
        "night\n",
        " night",
        "NIGHT",
        "",
        "offline",
        "__init__",
        "nuit-calme",
    ],
)
def test_a_scenario_outside_the_whitelist_is_refused(name: str) -> None:
    with pytest.raises(ScenarioNotAllowed):
        allowed_scenario(name)
    with pytest.raises(ValueError, match="scénario inconnu"):
        load_scenario(name)


def test_the_command_line_refuses_a_path_before_doing_anything(
    capsys: pytest.CaptureFixture[str],
) -> None:
    from scripts.simulate import main

    with pytest.raises(SystemExit) as exit_:
        main(["../night"])
    assert exit_.value.code == 2
    assert "night" in capsys.readouterr().err


@pytest.mark.parametrize("speed", ["0", "-1", "nan", "inf", "abc", ""])
def test_the_speed_must_be_a_positive_finite_number(speed: str) -> None:
    from scripts.simulate import main

    with pytest.raises(SystemExit) as exit_:
        main(["night", "--speed", speed])
    assert exit_.value.code == 2


# --- Réglages et secrets -------------------------------------------------------------------


def test_the_demo_password_is_required_and_never_has_a_default() -> None:
    with pytest.raises(SimulationError, match="CLEARSOC_DEMO_PASSWORD"):
        DemoSettings.from_env({"APP_ORIGIN": "http://localhost:3000"})
    with pytest.raises(SimulationError, match="CLEARSOC_DEMO_PASSWORD"):
        DemoSettings.from_env({"CLEARSOC_DEMO_PASSWORD": "change-me"})


def test_loading_without_protection_keeps_the_full_values_and_adds_no_fingerprint() -> None:
    event = next(
        e.event
        for e in load_scenario("exposed-key", protect=False).events
        if e.event.finding is not None and e.event.finding.credential_uid
    )
    assert event.finding is not None
    assert event.finding.credential_uid == "AKIAIOSFODNN7EXAMPLE"
    assert event.finding.credential_fingerprint is None


def test_the_password_is_not_in_the_repr() -> None:
    assert PASSWORD not in repr(settings())
    assert PASSWORD not in str(settings())


def test_no_credential_is_written_in_the_repository_sources() -> None:
    simulate = (ROOT / "scripts" / "simulate.py").read_text(encoding="utf-8")
    assert "whsec_" not in simulate.replace('"whsec_"', "")  # préfixe public seulement
    tree = ast.parse(simulate)
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Assign)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
            and any(
                isinstance(t, ast.Name)
                and any(word in t.id.upper() for word in ("PASSWORD", "SECRET", "TOKEN"))
                and t.id != "PASSWORD_ENV"
                for t in node.targets
            )
        ):
            pytest.fail("un mot de passe ne s'écrit pas dans le code")


def test_the_simulator_never_touches_the_database_with_the_agent_or_admin_role() -> None:
    """Un client : ni ORM, ni agents, ni `ingest()`, ni URL de base autre que la maintenance."""
    source = (ROOT / "scripts" / "simulate.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
    forbidden = {
        "sqlalchemy",
        "asyncpg",
        "clearsoc_agents",
        "clearsoc_api",
        "clearsoc_queue",
        "clearsoc_connectors",
        "clearsoc_db.models",
        "clearsoc_db.tenancy",
        "redis",
    }
    assert not {m for m in imported if m.split(".")[0] in forbidden or m in forbidden}
    for variable in (
        "DATABASE_AGENTS_URL",
        "DATABASE_ADMIN_URL",
        "DATABASE_API_URL",
        "DATABASE_URL",
    ):
        assert variable not in source
    # Le seul accès à la base : le reset, par le rôle de maintenance existant.
    assert source.count("DATABASE_MAINTENANCE_URL") >= 1


# --- Recalage des heures et rythme ---------------------------------------------------------


def test_rebase_shifts_every_timestamp_and_changes_nothing_else() -> None:
    scenario = load_scenario("night")
    event = scenario.events[0].event.to_json_dict()
    original = json.dumps(event, sort_keys=True)
    delta = timedelta(days=75, hours=1, minutes=2)
    shifted = rebase(event, delta)
    assert json.dumps(event, sort_keys=True) == original  # l'entrée n'est pas modifiée
    assert datetime.fromisoformat(shifted["time"]) == event_time(event) + delta
    without_time = {k: v for k, v in shifted.items() if k != "time"}
    assert without_time == {k: v for k, v in event.items() if k != "time"}
    parse_ocsf(shifted)  # toujours un événement OCSF valide


def event_time(event: dict[str, Any]) -> datetime:
    return datetime.fromisoformat(event["time"].replace("Z", "+00:00"))


def test_rebase_shifts_the_start_and_end_of_an_aggregated_event() -> None:
    event = {
        "class_uid": 2004,
        "category_uid": 2,
        "activity_id": 1,
        "severity_id": 3,
        "time": "2026-11-01T03:00:00Z",
        "message": "x",
        "count": 40,
        "start_time": "2026-11-01T02:50:00Z",
        "end_time": "2026-11-01T03:00:00Z",
        "metadata": {"service": "aws", "product": "p", "original_event_id": "a"},
    }
    shifted = rebase(event, timedelta(hours=2))
    assert shifted["start_time"] == "2026-11-01T04:50:00Z"
    assert shifted["end_time"] == "2026-11-01T05:00:00Z"
    assert shifted["time"] == "2026-11-01T05:00:00Z"


@pytest.mark.parametrize("name", SCENARIOS)
@pytest.mark.parametrize("speed", [1.0, 60.0, 3600.0])
def test_the_plan_keeps_relative_time_and_never_dates_an_event_in_the_future(
    name: str, speed: float
) -> None:
    scenario = load_scenario(name)
    steps = plan(scenario, now=NOW, speed=speed)
    assert len(steps) == len(scenario.events)
    times = [event_time(s.payload) for s in steps]
    assert times == sorted(times)
    assert max(times) <= NOW
    # L'écart entre deux événements est celui du scénario ; l'attente est cet écart / vitesse.
    originals = [e.event.time for e in scenario.events]
    for index in range(1, len(steps)):
        gap = originals[index] - originals[index - 1]
        assert times[index] - times[index - 1] == gap
        assert steps[index].delay == pytest.approx(gap.total_seconds() / speed)
    assert steps[0].delay == 0
    # La dernière heure du scénario est ramenée à « maintenant » moins l'écart à l'ancre.
    assert times[-1] == NOW - (scenario.anchor - originals[-1])


def test_the_plan_keeps_the_hour_order_of_the_scenario() -> None:
    """Les numéros d'incident suivent l'ordre de détection : l'ordre d'envoi ne change pas."""
    scenario = load_scenario("night")
    steps = plan(scenario, now=NOW, speed=60)
    assert [s.payload["metadata"]["original_event_id"] for s in steps] == [
        e.event.metadata.original_event_id for e in scenario.events
    ]


# --- Ancrage dans la nuit précédente (--anchor last-night) -------------------------------


def test_last_night_ends_half_an_hour_before_the_morning_window_closes() -> None:
    # Hiver (UTC+1) : la fenêtre 23h → 8h locale s'arrête à 07:00 UTC ; l'ancre tombe 30 min avant.
    assert last_night_anchor(datetime(2027, 1, 15, 14, 0, tzinfo=UTC), "Europe/Paris") == datetime(
        2027, 1, 15, 6, 30, tzinfo=UTC
    )
    # Avant 8h locale, la dernière nuit ÉCOULÉE est celle d'avant.
    assert last_night_anchor(datetime(2027, 1, 15, 5, 0, tzinfo=UTC), "Europe/Paris") == datetime(
        2027, 1, 14, 6, 30, tzinfo=UTC
    )
    # Été (UTC+2) : la fenêtre s'arrête à 06:00 UTC.
    assert last_night_anchor(datetime(2027, 7, 15, 14, 0, tzinfo=UTC), "Europe/Paris") == datetime(
        2027, 7, 15, 5, 30, tzinfo=UTC
    )


def test_an_unknown_timezone_is_refused() -> None:
    with pytest.raises(SimulationError):
        last_night_anchor(NOW, "Mars/Olympus")


@pytest.mark.parametrize("name", SCENARIOS)
def test_the_anchored_plan_keeps_the_gaps_and_only_dates_events_in_the_past(name: str) -> None:
    scenario = load_scenario(name)
    anchor_at = last_night_anchor(NOW, "Europe/Paris")
    steps = plan(scenario, now=NOW, speed=60, anchor_at=anchor_at)
    times = [event_time(s.payload) for s in steps]
    originals = [e.event.time for e in scenario.events]
    assert max(times) < NOW
    for index in range(1, len(steps)):
        assert times[index] - times[index - 1] == originals[index] - originals[index - 1]
        assert steps[index].delay == pytest.approx(
            (originals[index] - originals[index - 1]).total_seconds() / 60
        )
    assert times[-1] == anchor_at - (scenario.anchor - originals[-1])


def test_the_night_scenario_fits_inside_the_night_window() -> None:
    """Toutes les heures de `night` tombent dans 23h → 8h (Paris), sans toucher aux écarts."""
    scenario = load_scenario("night")
    now = datetime(2027, 1, 15, 14, 0, tzinfo=UTC)
    steps = plan(scenario, now=now, speed=3600, anchor_at=last_night_anchor(now, "Europe/Paris"))
    start, end = datetime(2027, 1, 14, 22, 0, tzinfo=UTC), datetime(2027, 1, 15, 7, 0, tzinfo=UTC)
    assert all(start <= event_time(s.payload) < end for s in steps)


# --- Faux serveur --------------------------------------------------------------------------


def _jwt(org: uuid.UUID) -> str:
    def part(data: dict[str, Any]) -> str:
        return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()

    return f"{part({'alg': 'HS256'})}.{part({'org': str(org), 'sub': 'u', 'sid': 's'})}.sig"


class FakeApi:
    """Les routes de l'API publique que le simulateur appelle, et le webhook."""

    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []
        self.sources: dict[str, dict[str, Any]] = {}
        self.incidents: list[dict[str, Any]] = []
        self.webhook_status: list[int] = []  # statuts à renvoyer avant 202, dans l'ordre
        self.retry_after = "2"
        self.registered = False
        self.delivered: list[tuple[str, dict[str, Any]]] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path, method = request.url.path, request.method
        if path == "/api/v1/auth/register":
            self.registered = True
            return httpx.Response(202, json={"status": "accepted"})
        if path == "/api/v1/auth/login":
            if not self.registered:
                return httpx.Response(401, json={"error": "invalid_credentials"})
            return httpx.Response(
                204,
                headers=[
                    ("set-cookie", f"{ACCESS_COOKIE}={_jwt(ORG)}; Secure; Path=/"),
                    ("set-cookie", f"{CSRF_COOKIE}=csrf-token; Secure; Path=/"),
                ],
            )
        if path.startswith("/api/v1/ingest/webhook/"):
            if self.webhook_status:
                status = self.webhook_status.pop(0)
                headers = {"Retry-After": self.retry_after} if status == 429 else {}
                return httpx.Response(status, json={"error": "x"}, headers=headers)
            self.delivered.append((path.rsplit("/", 1)[1], json.loads(request.content)))
            return httpx.Response(202, json={"id": str(uuid.uuid4())})
        if ACCESS_COOKIE not in request.headers.get("cookie", ""):
            return httpx.Response(401, json={"error": "unauthorized"})
        if path == "/api/v1/sources" and method == "GET":
            return httpx.Response(200, json={"items": list(self.sources.values())})
        if path == "/api/v1/sources" and method == "POST":
            body = json.loads(request.content)
            assert request.headers["x-csrf-token"] == "csrf-token"
            assert request.headers["origin"] == "http://localhost:3000"
            assert body["service"] == "webhook"
            assert body["demo"] is True
            source = {"id": str(uuid.uuid4()), "name": body["name"], "service": "webhook"}
            self.sources[source["id"]] = source
            return httpx.Response(
                201,
                json={
                    "source": source,
                    "webhook": {
                        "ingestPath": f"/api/v1/ingest/webhook/{source['id']}",
                        "secret": WEBHOOK_SECRET,
                    },
                },
            )
        if path.endswith("/rotate-secret"):
            source_id = path.split("/")[-2]
            return httpx.Response(
                200,
                json={
                    "ingestPath": f"/api/v1/ingest/webhook/{source_id}",
                    "secret": WEBHOOK_SECRET,
                },
            )
        if path == "/api/v1/incidents":
            return httpx.Response(200, json={"items": self.incidents, "nextCursor": None})
        return httpx.Response(404, json={"error": "not_found"})


class Recorder:
    def __init__(self) -> None:
        self.lines: list[str] = []
        self.sleeps: list[float] = []

    def log(self, line: str) -> None:
        self.lines.append(line)

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)

    @property
    def text(self) -> str:
        return "\n".join(self.lines)


def build(api: FakeApi, recorder: Recorder) -> Simulator:
    client = httpx.AsyncClient(
        transport=httpx.MockTransport(api.handler), base_url="http://api.test"
    )
    return Simulator(
        client,
        settings(),
        clock=lambda: NOW.timestamp(),
        sleep=recorder.sleep,
        log=recorder.log,
    )


# --- Parcours ------------------------------------------------------------------------------


async def test_it_registers_logs_in_creates_demo_sources_and_posts_signed_events() -> None:
    api, recorder = FakeApi(), Recorder()
    report = await build(api, recorder).run("night", speed=3600)

    scenario = load_scenario("night")
    assert report.sent == len(scenario.events)
    assert len(api.sources) == len(scenario.sources)
    assert {s["name"] for s in api.sources.values()} == {
        f"Démo · {s.name}" for s in scenario.sources.values()
    }
    assert len(api.delivered) == report.sent
    webhook_calls = [r for r in api.requests if "/ingest/webhook/" in r.url.path]
    for call in webhook_calls:
        assert call.headers["content-type"] == "application/json"
        assert call.headers["x-clearsoc-timestamp"] == str(int(NOW.timestamp()))
        assert call.headers["x-clearsoc-signature"].startswith("v1=")
        assert "cookie" not in call.headers  # le webhook n'est pas une route de session
        assert "origin" not in call.headers


async def test_the_signature_is_the_documented_hmac_of_timestamp_and_body() -> None:
    import hashlib
    import hmac

    api, recorder = FakeApi(), Recorder()
    await build(api, recorder).run("quiet", speed=3600)
    call = next(r for r in api.requests if "/ingest/webhook/" in r.url.path)
    timestamp = call.headers["x-clearsoc-timestamp"]
    expected = hmac.new(
        WEBHOOK_SECRET.encode(), timestamp.encode() + b"." + call.content, hashlib.sha256
    ).hexdigest()
    assert call.headers["x-clearsoc-signature"] == f"v1={expected}"


async def test_it_only_ever_uses_the_public_api_routes() -> None:
    api, recorder = FakeApi(), Recorder()
    await build(api, recorder).run("exposed-key", speed=3600)
    allowed = (
        "/api/v1/auth/register",
        "/api/v1/auth/login",
        "/api/v1/sources",
        "/api/v1/incidents",
        "/api/v1/ingest/webhook/",
    )
    assert all(r.url.path.startswith(allowed) for r in api.requests)


async def test_the_rhythm_is_the_scenario_rhythm_divided_by_the_speed() -> None:
    api, recorder = FakeApi(), Recorder()
    await build(api, recorder).run("exposed-key", speed=60)
    scenario = load_scenario("exposed-key")
    gaps = [
        (b.event.time - a.event.time).total_seconds() / 60
        for a, b in zip(scenario.events, scenario.events[1:], strict=False)
    ]
    assert recorder.sleeps == pytest.approx([g for g in gaps if g > 0])


async def test_an_existing_source_is_reused_with_a_fresh_secret_not_duplicated() -> None:
    api, recorder = FakeApi(), Recorder()
    await build(api, recorder).run("quiet", speed=3600)
    created = dict(api.sources)
    api.delivered.clear()
    await build(api, recorder).run("quiet", speed=3600)
    assert api.sources == created
    assert any(r.url.path.endswith("/rotate-secret") for r in api.requests)
    assert api.delivered


async def test_a_second_run_is_refused_when_incidents_already_exist() -> None:
    api, recorder = FakeApi(), Recorder()
    api.incidents = [{"id": "inc-1000"}]
    with pytest.raises(SimulationError, match="--reset"):
        await build(api, recorder).run("night", speed=3600)
    assert api.delivered == []
    assert not any("/ingest/webhook/" in r.url.path for r in api.requests)


# --- Protections du webhook : le simulateur ralentit, il ne contourne rien -----------------


async def test_a_429_makes_the_simulator_wait_then_resend_the_same_event() -> None:
    api, recorder = FakeApi(), Recorder()
    api.webhook_status = [429, 429]
    api.retry_after = "7"
    report = await build(api, recorder).run("quiet", speed=3600)
    assert report.sent == len(load_scenario("quiet").events)
    assert recorder.sleeps.count(7.0) == 2
    # Les mêmes octets, un nouveau timestamp : aucune limite n'est modifiée ni évitée.
    attempts = [r for r in api.requests if "/ingest/webhook/" in r.url.path]
    assert attempts[0].content == attempts[1].content == attempts[2].content


async def test_a_401_stops_the_simulation_without_retrying() -> None:
    api, recorder = FakeApi(), Recorder()
    api.webhook_status = [401]
    with pytest.raises(SimulationError, match="401"):
        await build(api, recorder).run("quiet", speed=3600)
    assert len([r for r in api.requests if "/ingest/webhook/" in r.url.path]) == 1


async def test_endless_429s_end_in_an_error_not_in_an_endless_loop() -> None:
    api, recorder = FakeApi(), Recorder()
    api.webhook_status = [429] * 1000
    with pytest.raises(SimulationError, match="429"):
        await build(api, recorder).run("quiet", speed=3600)


@pytest.mark.parametrize("status", [400, 413, 415, 500, 503])
async def test_any_other_refusal_stops_the_simulation(status: int) -> None:
    api, recorder = FakeApi(), Recorder()
    api.webhook_status = [status]
    with pytest.raises(SimulationError):
        await build(api, recorder).run("quiet", speed=3600)


# --- Secrets -------------------------------------------------------------------------------


async def test_neither_the_password_nor_the_webhook_secret_nor_the_cookies_are_written(
    capsys: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(0)
    api, recorder = FakeApi(), Recorder()
    api.webhook_status = [429, 401]
    with pytest.raises(SimulationError) as raised:
        await build(api, recorder).run("quiet", speed=3600)
    api.webhook_status = []
    await build(api, recorder).run("exposed-key", speed=3600)

    output = recorder.text + capsys.readouterr().out + caplog.text + str(raised.value)
    for secret in (PASSWORD, WEBHOOK_SECRET, WEBHOOK_SECRET[6:], "csrf-token", _jwt(ORG)):
        assert secret not in output
        assert secret not in repr(raised.value)


async def test_the_simulator_computes_nothing_about_credentials() -> None:
    """Comme un vrai expéditeur : la valeur complète du scénario, sans empreinte ni masque.

    L'empreinte est calculée par le serveur, à l'ingestion, avec le sel de l'organisation
    (`apps/api/tests/test_webhook_credentials.py`).
    """
    api, recorder = FakeApi(), Recorder()
    await build(api, recorder).run("exposed-key", speed=3600)
    sent = json.dumps([payload for _, payload in api.delivered])
    assert "AKIAIOSFODNN7EXAMPLE" in sent
    assert "credential_fingerprint" not in sent
    assert "hmac-sha256" not in sent
    source = (ROOT / "scripts" / "simulate.py").read_text(encoding="utf-8")
    for forbidden in ("credential_salt", "protect_credential", "fingerprint", "entity_salt"):
        assert forbidden not in source.split('"""', 2)[2], forbidden


def test_cookies_are_parsed_from_set_cookie_headers() -> None:
    parsed: SimpleCookie = SimpleCookie()
    parsed.load(f"{CSRF_COOKIE}=abc; Secure; Path=/")
    assert parsed[CSRF_COOKIE].value == "abc"

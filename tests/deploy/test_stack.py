"""Test de fumée sous Docker (3.6) : toute la stack de compose.yml, comme un utilisateur.

    uv run pytest tests/deploy/test_stack.py -m stack -s     # ≈ 10 min (construction, démo)

Projet Compose séparé (`clearsoc-smoke`, port 3390, secrets neufs dans un dossier temporaire),
supprimé à la fin avec ses volumes : la stack locale de l'utilisateur n'est pas touchée.

Vérifie : démarrage et santé, migrations passées, environnement réel de chaque conteneur
(chaque URL de base dans le bon conteneur, DEMO_MODE absent hors démo), aucun port publié
hormis le point d'entrée, processus sans privilège, l'API à travers le front, le webhook sur
son propre chemin, la VRAIE adresse du client vue sur les deux chemins malgré un
X-Forwarded-For falsifié, la démo `night` (2 critiques, 5 à vérifier) et la mémoire.
"""

import hashlib
import hmac
import json
import subprocess
import time
import uuid
from collections.abc import Iterator
from dataclasses import dataclass, field
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any

import httpx
import pytest

from deploy_support import DEFAULT_SERVICES, ONE_SHOT, ROOT, VARIABLE_RECIPIENTS
from scripts import init_env

pytestmark = pytest.mark.stack

PROJECT = "clearsoc-smoke"
PORT = 3390
BASE = f"http://localhost:{PORT}"
FORGED = ("203.0.113.7", "198.51.100.9")
RUNNING = DEFAULT_SERVICES - ONE_SHOT
MAX_TOTAL_MEMORY = 3 * 1024**3


@dataclass
class Stack:
    env_file: Path
    secrets: dict[str, str]

    def compose(self, *args: str, check: bool = True, timeout: int = 900) -> str:
        result = subprocess.run(  # noqa: S603 - arguments fixes
            ["docker", "compose", "-p", PROJECT, "--env-file", str(self.env_file), *args],  # noqa: S607
            cwd=ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=timeout,
            check=False,
        )
        if check and result.returncode != 0:
            output = (result.stdout + result.stderr)[-3000:]
            raise AssertionError(f"docker compose {' '.join(args)} : {output}")
        return result.stdout

    def container(self, service: str) -> dict[str, Any]:
        ids = self.compose("ps", "-a", "-q", service).split()
        assert len(ids) == 1, service
        out = subprocess.run(  # noqa: S603
            ["docker", "inspect", ids[0]],  # noqa: S607
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        result: dict[str, Any] = json.loads(out)[0]
        return result

    def redis_keys(self, pattern: str) -> list[str]:
        out = self.compose(
            "exec",
            "-T",
            "redis",
            "sh",
            "-c",
            f'REDISCLI_AUTH="$REDIS_PASSWORD" redis-cli --scan --pattern "{pattern}"',
        )
        return sorted(out.split())


@dataclass
class Session:
    """Un navigateur minimal : cookies posés à la main (ils sont `Secure`, et l'on parle en
    http à localhost, comme Chrome et Firefox le permettent)."""

    http: httpx.Client
    cookies: dict[str, str] = field(default_factory=dict)

    def _headers(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        headers = {"Origin": BASE, **(extra or {})}
        if self.cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
            csrf = next((v for k, v in self.cookies.items() if k.endswith("csrf")), "")
            headers["X-CSRF-Token"] = csrf
        return headers

    def request(
        self, method: str, path: str, body: Any = None, headers: dict[str, str] | None = None
    ) -> httpx.Response:
        response = self.http.request(method, path, json=body, headers=self._headers(headers))
        for header in response.headers.get_list("set-cookie"):
            parsed: SimpleCookie = SimpleCookie()
            parsed.load(header)
            self.cookies.update({name: morsel.value for name, morsel in parsed.items()})
        return response

    def login(self, email: str, password: str) -> None:
        credentials = {"email": email, "password": password}
        response = self.request("POST", "/api/v1/auth/login", credentials)
        assert response.status_code == 204, response.text


def _signed(secret: str, body: bytes) -> dict[str, str]:
    timestamp = str(int(time.time()))
    digest = hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256)
    return {
        "Content-Type": "application/json",
        "X-ClearSOC-Timestamp": timestamp,
        "X-ClearSOC-Signature": "v1=" + digest.hexdigest(),
    }


@pytest.fixture(scope="module")
def stack(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Stack]:
    env_file = tmp_path_factory.mktemp("stack") / "smoke.env"
    secrets = init_env.generate()
    init_env.write(env_file, secrets)
    with env_file.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(f"CLEARSOC_PORT={PORT}\nAPP_ORIGIN={BASE}\n")
    current = Stack(env_file, secrets)
    try:
        current.compose("up", "-d", "--build", "--wait", "--wait-timeout", "600", timeout=1800)
        yield current
    except AssertionError:
        print(current.compose("logs", "--tail", "60", check=False))  # noqa: T201
        raise
    finally:
        current.compose("--profile", "demo", "down", "-v", "--remove-orphans", check=False)


@pytest.fixture(scope="module")
def http() -> Iterator[httpx.Client]:
    with httpx.Client(base_url=BASE, timeout=30) as client:
        yield client


@pytest.fixture(scope="module")
def account(http: httpx.Client, stack: Stack) -> Session:
    """Un compte ordinaire créé par le front, comme un utilisateur."""
    session = Session(http)
    email, password = f"smoke-{uuid.uuid4().hex[:8]}@clearsoc.example", uuid.uuid4().hex * 2
    registered = session.request(
        "POST",
        "/api/v1/auth/register",
        {"email": email, "password": password, "name": "Fumée", "organization": "Fumée"},
    )
    assert registered.status_code == 202, registered.text
    session.login(email, password)
    return session


# --- Démarrage ---------------------------------------------------------------


def test_every_service_is_up_and_migrations_passed(stack: Stack) -> None:
    for service in RUNNING:
        state = stack.container(service)["State"]
        assert state["Running"], service
        if "Health" in state:
            assert state["Health"]["Status"] == "healthy", service
    migrate = stack.container("migrate")["State"]
    assert migrate["Status"] == "exited"
    assert migrate["ExitCode"] == 0
    logs = stack.compose("logs", "migrate")
    assert "Schéma à jour" in logs
    assert "Rôles de l'application activés" in logs


def test_each_container_holds_only_its_own_variables(stack: Stack) -> None:
    for service in DEFAULT_SERVICES:
        names = {item.split("=", 1)[0] for item in stack.container(service)["Config"]["Env"]}
        assert "DEMO_MODE" not in names, service
        for variable, recipients in VARIABLE_RECIPIENTS.items():
            assert (variable in names) == (service in recipients), (service, variable)


def test_only_the_entry_point_is_published_on_loopback(stack: Stack) -> None:
    for service in RUNNING:
        bindings = stack.container(service)["HostConfig"]["PortBindings"] or {}
        if service != "edge":
            assert bindings == {}, service
            continue
        hosts = [b["HostIp"] for entries in bindings.values() for b in entries]
        assert hosts == ["127.0.0.1"]


def test_processes_are_unprivileged(stack: Stack) -> None:
    for service in RUNNING:
        status = stack.compose("exec", "-T", service, "cat", "/proc/1/status")
        fields = dict(line.split(":", 1) for line in status.splitlines() if ":" in line)
        assert fields["Uid"].split()[0] != "0", service
        assert fields["CapEff"].strip() == "0000000000000000", service
        assert fields["NoNewPrivs"].strip() == "1", service
        assert stack.container(service)["HostConfig"]["ReadonlyRootfs"] is True, service


# --- Chemins HTTP ------------------------------------------------------------


def test_the_api_answers_through_the_front(stack: Stack, http: httpx.Client) -> None:
    page = http.get("/login")
    assert page.status_code == 200
    assert "'nonce-" in page.headers["content-security-policy"]
    assert "strict-transport-security" not in page.headers  # http local (CLEARSOC_HTTPS=0)
    anonymous = http.get("/api/v1/me")
    assert anonymous.status_code == 401
    assert anonymous.json() == {"error": "unauthorized"}


def test_the_webhook_answers_on_its_own_path(account: Session, http: httpx.Client) -> None:
    created = account.request("POST", "/api/v1/sources", {"service": "webhook", "name": "Fumée"})
    assert created.status_code == 201, created.text
    webhook = created.json()["webhook"]
    body = json.dumps({"message": "test de fumée", "ip": "203.0.113.50"}).encode()
    headers = _signed(webhook["secret"], body)
    delivered = http.post(webhook["ingestPath"], content=body, headers=headers)
    assert delivered.status_code == 202, delivered.text
    # Seul POST est servi ; toute autre écriture du chemin est refusée par le point d'entrée.
    assert http.get(webhook["ingestPath"]).status_code == 403
    for path in ("/api/v1/INGEST/webhook/x", "/api/v1/ingest", "/api/v1/ingest/other"):
        assert http.post(path, content=body).status_code == 404, path


def test_the_real_client_address_is_seen_on_both_paths(
    stack: Stack, account: Session, http: httpx.Client
) -> None:
    created = account.request("POST", "/api/v1/sources", {"service": "webhook", "name": "IP"})
    webhook = created.json()["webhook"]
    body = b"{}"
    headers = {**_signed(webhook["secret"], body), "X-Forwarded-For": FORGED[0]}
    assert http.post(webhook["ingestPath"], content=body, headers=headers).status_code == 202
    refused = http.post(
        "/api/v1/auth/login",
        json={"email": "ip-probe@clearsoc.example", "password": "wrong-password-123456"},
        headers={"Origin": BASE, "X-Forwarded-For": FORGED[1]},
    )
    assert refused.status_code == 401

    webhook_ips = {k.rsplit(":", 1)[1] for k in stack.redis_keys("ratelimit:webhook:ip:*")}
    lockout_ips = {k.rsplit(":", 1)[1] for k in stack.redis_keys("auth:lockout:ip:*")}
    assert len(webhook_ips) == 1
    assert webhook_ips == lockout_ips, "même adresse sur les deux chemins"
    real = webhook_ips.pop()
    assert real not in FORGED
    internal = {
        network["IPAddress"]
        for service in ("edge", "web")
        for network in stack.container(service)["NetworkSettings"]["Networks"].values()
    }
    assert real not in internal, "l'adresse d'un proxy, pas celle du client"


# --- Démo --------------------------------------------------------------------


def test_demo_night_gives_two_critical_and_five_to_check(stack: Stack, http: httpx.Client) -> None:
    stack.compose("--profile", "demo", "run", "--rm", "simulate", timeout=1200)
    api = stack.container("api")
    assert "DEMO_MODE=1" not in api["Config"]["Env"]
    session = Session(http)
    session.login("demo@clearsoc.example", stack.secrets["CLEARSOC_DEMO_PASSWORD"])
    deadline = time.monotonic() + 120
    night: dict[str, Any] = {}
    while time.monotonic() < deadline:
        night = session.request("GET", "/api/v1/dashboard").json()["night"]
        if (night["critical"], night["warning"]) == (2, 5):
            break
        time.sleep(3)
    assert (night["critical"], night["warning"]) == (2, 5), night
    # La carte des attaques est alimentée (3.7 : elle restait vide, la source de démo n'avait pas
    # de région) : 6 attaques, dont 1 critique, depuis RU, VN et CN, vers les régions du scénario.
    attacks: list[dict[str, Any]] = []
    for _ in range(20):
        attacks = session.request("GET", "/api/v1/attacks?period=30d").json()["items"]
        if len(attacks) >= 6:
            break
        time.sleep(3)
    assert sorted((a["ip"], a["country"]["code"]) for a in attacks) == sorted(
        [("192.0.2.150", "RU")] + [("203.0.113.77", "VN")] * 3 + [("203.0.113.42", "CN")] * 2
    ), attacks
    assert {a["target"]["name"] for a in attacks} == {
        "Démo · prod-eu-west-3",
        "Démo · acme-analytics-prod",
    }
    for path in ("/", "/incidents", "/sources", "/map"):
        page = session.request("GET", path)
        assert page.status_code == 200, path


def test_memory_footprint(stack: Stack) -> None:
    ids = stack.compose("ps", "-q").split()
    out = subprocess.run(  # noqa: S603
        ["docker", "stats", "--no-stream", "--format", "{{.Name}}\t{{.MemUsage}}", *ids],  # noqa: S607
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    units = {"KiB": 1024, "MiB": 1024**2, "GiB": 1024**3, "B": 1}
    total = 0.0
    for line in out.splitlines():
        usage = line.split("\t")[1].split("/")[0].strip()
        number = usage.rstrip("KMGiB")
        total += float(number) * units[usage[len(number) :]]
        print(line)  # noqa: T201
    print(f"Total : {total / 1024**2:.0f} Mio")  # noqa: T201
    assert total < MAX_TOTAL_MEMORY


# --- En dernier : bloque les connexions de l'hôte pendant une minute ---------------


def test_a_forged_forwarded_for_bypasses_no_rate_limit(http: httpx.Client) -> None:
    statuses = []
    for i in range(35):
        response = http.post(
            "/api/v1/auth/login",
            json={"email": f"flood-{i}@clearsoc.example", "password": "wrong-password-123456"},
            headers={"Origin": BASE, "X-Forwarded-For": f"198.51.100.{i + 1}"},
        )
        statuses.append(response.status_code)
    # 30 requêtes par minute et par IP (AuthSettings.auth_ip_limit), quoi que dise l'en-tête.
    assert 429 in statuses

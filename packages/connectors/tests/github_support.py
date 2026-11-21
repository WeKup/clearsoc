"""Outils des tests du connecteur GitHub (importable par nom).

Aucun appel réseau : `FakeGithub` joue api.github.com derrière un `httpx.MockTransport`. Il
enregistre chaque requête reçue, y compris celles qui viseraient un autre hôte : un test
peut donc prouver qu'aucune n'est partie.

Les jetons de test sont assemblés à l'exécution, pour qu'aucun scanner de secrets ne les
prenne pour de vrais jetons dans le code source.
"""

import json
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from clearsoc_connectors.base import ConnectorContext, Page
from clearsoc_connectors.github import GithubConnector
from clearsoc_connectors.ingest import SourceRef

FIXTURES = Path(__file__).parent / "fixtures" / "github"
NOW = datetime(2026, 11, 21, 8, 0, tzinfo=UTC)
ORG = "acme-corp"

# Jeton à granularité fine (recommandé) et jeton classique, factices.
FINE_GRAINED_TOKEN = "_".join(["github", "pat", "11ACMETEST0" + "a1B2c3D4e5" * 2, "Zz9" * 20])
CLASSIC_TOKEN = "gh" + "p_" + "T3stOnly" * 4 + "Abcd"

ORG_PATH = f"/orgs/{ORG}"
DEPENDABOT_PATH = f"/orgs/{ORG}/dependabot/alerts"
SECRET_SCANNING_PATH = f"/orgs/{ORG}/secret-scanning/alerts"
AUDIT_LOG_PATH = f"/orgs/{ORG}/audit-log"


def fixture(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def error_body(name: str) -> Any:
    return fixture("errors.json")[name]


def reply(
    status: int = 200, body: Any = None, *, headers: dict[str, str] | None = None
) -> httpx.Response:
    content = b"" if body is None else json.dumps(body).encode()
    return httpx.Response(
        status,
        content=content,
        headers={"Content-Type": "application/json; charset=utf-8", **(headers or {})},
    )


def link_next(path: str, after: str) -> dict[str, str]:
    return {"Link": f'<https://api.github.com{path}?per_page=50&after={after}>; rel="next"'}


Reply = httpx.Response | Callable[[httpx.Request], httpx.Response]


class FakeGithub:
    """Faux api.github.com. Chaque chemin reçoit sa file de réponses ; la dernière se répète."""

    def __init__(self) -> None:
        self.routes: dict[str, list[Reply]] = {}
        self.requests: list[httpx.Request] = []

    def on(self, path: str, *replies: Reply) -> "FakeGithub":
        self.routes[path] = list(replies)
        return self

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.url.host != "api.github.com":
            return httpx.Response(200, json=[{"pwned": True}])
        queue = self.routes.get(request.url.path)
        if not queue:
            return reply(404, error_body("not_found"))
        current = queue.pop(0) if len(queue) > 1 else queue[0]
        return current(request) if callable(current) else current

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handler)

    def paths(self) -> list[str]:
        return [r.url.path for r in self.requests]

    def hosts(self) -> set[str]:
        return {r.url.host for r in self.requests}


def standard_github() -> FakeGithub:
    """Une organisation où les trois flux répondent (Enterprise Cloud, Secret Protection)."""
    return (
        FakeGithub()
        .on(ORG_PATH, reply(200, error_body("organization")))
        .on(DEPENDABOT_PATH, reply(200, fixture("dependabot_open.json")))
        .on(SECRET_SCANNING_PATH, reply(200, fixture("secret_scanning_open.json")))
        .on(AUDIT_LOG_PATH, reply(200, fixture("audit_log.json")))
    )


class FakeTime:
    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


class MemoryGithubConnector(GithubConnector):
    """Le vrai connecteur, mais l'état de la source est gardé en mémoire (pas de base)."""

    def __init__(self, context: ConnectorContext, transport: httpx.AsyncBaseTransport) -> None:
        super().__init__(context, transport=transport)
        self.updates: list[dict[str, Any]] = []

    async def _update_source(self, **values: Any) -> None:
        self.updates.append(values)


def memory_connector(
    github: FakeGithub,
    *,
    token: str = FINE_GRAINED_TOKEN,
    organization: str = ORG,
    sync_state: dict[str, Any] | None = None,
) -> MemoryGithubConnector:
    time = FakeTime()
    context = ConnectorContext(
        source=SourceRef(uuid.uuid4(), uuid.uuid4()),
        sessions=None,  # type: ignore[arg-type]
        redis=None,  # type: ignore[arg-type]
        credentials={"organization": organization, "token": token},
        sync_state=dict(sync_state or {}),
        clock=lambda: NOW,
        monotonic=time.monotonic,
        sleep=time.sleep,
        jitter=lambda: 1.0,
    )
    connector = MemoryGithubConnector(context, github.transport())
    connector.fake_time = time  # type: ignore[attr-defined]
    return connector


async def walk(
    connector: GithubConnector, *, since: datetime, backfill: bool, max_pages: int = 200
) -> list[Page]:
    """Toutes les pages d'une synchronisation, comme la boucle du socle (retry compris)."""
    pages: list[Page] = []
    cursor: str | None = None
    for _ in range(max_pages):
        current = cursor

        async def fetch(current: str | None = current) -> Page:
            return await connector.fetch_page(since=since, cursor=current, backfill=backfill)

        page = await connector.call(fetch)
        pages.append(page)
        cursor = page.next_cursor
        if cursor is None:
            return pages
    raise AssertionError("la synchronisation ne se termine pas")

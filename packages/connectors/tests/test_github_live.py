"""Connecteur GitHub contre la VRAIE API (facultatif, désélectionné par défaut).

    GITHUB_TOKEN=github_pat_… GITHUB_ORG=mon-org uv run pytest -m live_github \
        packages/connectors/tests/test_github_live.py

Lecture seule : un appel par flux (`per_page=1`) et une page de chaque. Rien n'est écrit en
base : l'état de la source est gardé en mémoire. Utile pour vérifier ce que les fixtures ne
peuvent pas prouver : les permissions qu'accepte réellement GitHub et la forme des réponses.
"""

import os
from datetime import UTC, datetime, timedelta

import pytest

from clearsoc_connectors.base import ConnectorContext
from clearsoc_connectors.github import Feed
from clearsoc_connectors.ingest import SourceRef
from github_support import MemoryGithubConnector, walk

pytestmark = pytest.mark.live_github


@pytest.fixture
def credentials() -> dict[str, str]:
    token, org = os.environ.get("GITHUB_TOKEN"), os.environ.get("GITHUB_ORG")
    if not token or not org:
        pytest.fail("GITHUB_TOKEN et GITHUB_ORG sont requis pour -m live_github", pytrace=False)
    return {"organization": org, "token": token}


async def test_live_permissions_and_one_sync(credentials: dict[str, str]) -> None:
    import uuid

    import httpx

    context = ConnectorContext(
        source=SourceRef(uuid.uuid4(), uuid.uuid4()),
        sessions=None,  # type: ignore[arg-type]
        redis=None,  # type: ignore[arg-type]
        credentials=credentials,
    )
    connector = MemoryGithubConnector(context, httpx.AsyncHTTPTransport(retries=0))
    await connector.connect()
    try:
        report = await connector.validate_permissions()
        assert report.excessive == ()
        assert report.ok, report.message
        pages = await walk(connector, since=datetime.now(UTC) - timedelta(days=7), backfill=False)
        for record in (r for page in pages for r in page.records):
            connector.normalize(record)
        features = connector.context.sync_state.get("features") or {}
        assert features[Feed.DEPENDABOT]["available"] is True
    finally:
        await connector.disconnect()

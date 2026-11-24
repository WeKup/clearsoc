"""Connecteur AWS contre les VRAIES API (facultatif, désélectionné par défaut).

    AWS_TEST_ACCESS_KEY_ID=… AWS_TEST_SECRET_ACCESS_KEY=… AWS_TEST_REGION=eu-west-3 \
        uv run pytest -m live_aws packages/connectors/tests/test_aws_live.py

Lecture seule, avec la politique de `docs/aws-iam-policy.json` : identité, une page de chaque
flux sur les 24 dernières heures. Rien n'est écrit en base. Variables dédiées (`AWS_TEST_*`)
pour ne jamais prendre par erreur les identifiants du poste.
"""

import os
import uuid
from datetime import UTC, datetime, timedelta

import pytest

from aws_support import MemoryAwsConnector
from clearsoc_connectors.base import ConnectorContext
from clearsoc_connectors.ingest import SourceRef
from github_support import walk

pytestmark = pytest.mark.live_aws


@pytest.fixture
def credentials() -> dict[str, str]:
    names = ("AWS_TEST_ACCESS_KEY_ID", "AWS_TEST_SECRET_ACCESS_KEY", "AWS_TEST_REGION")
    values = [os.environ.get(n) for n in names]
    if not all(values):
        pytest.fail(f"{', '.join(names)} sont requis pour -m live_aws", pytrace=False)
    key, secret, region = values
    return {"access_key_id": str(key), "secret_access_key": str(secret), "region": str(region)}


async def test_live_identity_and_one_sync(credentials: dict[str, str]) -> None:
    context = ConnectorContext(
        source=SourceRef(uuid.uuid4(), uuid.uuid4()),
        sessions=None,  # type: ignore[arg-type]
        redis=None,  # type: ignore[arg-type]
        credentials=credentials,
        entity_salt="live-test-salt",
    )
    connector = MemoryAwsConnector(context, None)  # type: ignore[arg-type]
    await connector.connect()
    try:
        report = await connector.validate_permissions()
        assert report.ok, report.message
        pages = await walk(connector, since=datetime.now(UTC) - timedelta(days=1), backfill=False)
        for record in (r for page in pages for r in page.records):
            connector.normalize(record)
    finally:
        await connector.disconnect()

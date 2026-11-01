"""Migrations : aller-retour complet, et modèles Python identiques au schéma migré."""

import asyncio
import uuid
from collections.abc import Iterator
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import asyncpg
import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy.engine import Connection

from clearsoc_db import migrate
from clearsoc_db.models import Base
from clearsoc_db.session import create_engine

pytestmark = pytest.mark.docker


def _with_database(url: str, name: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, f"/{name}", parts.query, parts.fragment))


@pytest.fixture
def scratch_db(postgres_url: str) -> Iterator[str]:
    """Base vide et jetable, sur le même serveur que la base des tests."""
    name = f"migrations_{uuid.uuid4().hex[:8]}"

    async def _run(sql: str) -> None:
        conn = await asyncpg.connect(postgres_url)
        try:
            await conn.execute(sql)
        finally:
            await conn.close()

    asyncio.run(_run(f'CREATE DATABASE "{name}"'))
    yield _with_database(postgres_url, name)
    asyncio.run(_run(f'DROP DATABASE "{name}" WITH (FORCE)'))


def _schema_diff(url: str) -> list[Any]:
    async def _diff() -> list[Any]:
        engine = create_engine(url)

        def _compare(conn: Connection) -> list[Any]:
            return list(compare_metadata(MigrationContext.configure(conn), Base.metadata))

        try:
            async with engine.connect() as conn:
                return await conn.run_sync(_compare)
        finally:
            await engine.dispose()

    return asyncio.run(_diff())


def test_upgrade_downgrade_upgrade(scratch_db: str) -> None:
    migrate.upgrade(scratch_db)
    migrate.downgrade(scratch_db, "base")
    migrate.upgrade(scratch_db)


def test_models_match_the_migrated_schema(scratch_db: str) -> None:
    migrate.upgrade(scratch_db)
    assert _schema_diff(scratch_db) == []

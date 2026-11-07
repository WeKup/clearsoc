"""Les conteneurs de test démarrent et ressemblent à la production.

Ce sont les briques des tests d'isolation (2.3) et de la file (2.4) : on vérifie
ici une fois pour toutes que pgvector est disponible et que Redis exige un mot de passe.
"""

import asyncpg
import pytest
import redis.asyncio as aioredis
from redis.exceptions import AuthenticationError, ResponseError

from infra_types import RedisTarget

pytestmark = pytest.mark.docker


async def test_postgres_has_pgvector(postgres_url: str) -> None:
    conn = await asyncpg.connect(postgres_url)
    try:
        await conn.execute("CREATE EXTENSION IF NOT EXISTS vector")
        version = await conn.fetchval(
            "SELECT extversion FROM pg_extension WHERE extname = 'vector'"
        )
        server = await conn.fetchval("SHOW server_version")
    finally:
        await conn.close()
    assert version
    assert server.startswith("16.")


async def test_redis_requires_password(redis_target: RedisTarget) -> None:
    anonymous = aioredis.Redis(host=redis_target.host, port=redis_target.port)
    with pytest.raises((AuthenticationError, ResponseError)):
        await anonymous.ping()
    await anonymous.aclose()

    client = aioredis.Redis(
        host=redis_target.host, port=redis_target.port, password=redis_target.password
    )
    assert await client.ping() is True
    await client.aclose()

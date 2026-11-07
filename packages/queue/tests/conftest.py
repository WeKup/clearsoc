"""Redis jetable (avec mot de passe), vidé avant et après chaque test."""

from collections.abc import AsyncIterator

import pytest
import redis.asyncio as aioredis

from infra_types import RedisTarget


@pytest.fixture
async def redis(redis_target: RedisTarget) -> AsyncIterator[aioredis.Redis]:
    client = aioredis.Redis(
        host=redis_target.host,
        port=redis_target.port,
        password=redis_target.password,
        decode_responses=True,
    )
    await client.flushall()
    yield client
    await client.flushall()
    await client.aclose()

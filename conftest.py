"""Fixtures partagées par toutes les suites de tests du workspace.

Les tests marqués `docker` utilisent de vrais conteneurs (testcontainers) : la RLS,
les triggers et les Redis Streams ne se testent pas avec des mocks. Si Docker ne
tourne pas, ces tests ÉCHOUENT avec un message clair au lieu d'être ignorés en
silence : un test d'isolation sauté ne doit jamais passer pour un test réussi.
Pour lancer le reste sans Docker : `uv run pytest -m "not docker"`.
"""

from collections.abc import Iterator
from dataclasses import dataclass

import pytest

POSTGRES_IMAGE = "pgvector/pgvector:pg16"
REDIS_IMAGE = "redis:7-alpine"
# Identifiants jetables, propres à un conteneur de test qui n'écoute que sur la machine.
TEST_PASSWORD = "test-only-password"  # noqa: S105


def _require_docker() -> None:
    import docker  # dépendance de testcontainers

    try:
        docker.from_env().ping()
    except Exception as exc:  # noqa: BLE001 - n'importe quelle erreur veut dire « pas de Docker »
        pytest.fail(
            "Docker ne répond pas : démarrez Docker Desktop, ou excluez ces tests "
            f'avec -m "not docker". Détail : {exc}',
            pytrace=False,
        )


@pytest.fixture(scope="session")
def postgres_url() -> Iterator[str]:
    """URL d'un Postgres 16 + pgvector jetable, partagé par la session de tests."""
    _require_docker()
    from testcontainers.community.postgres import PostgresContainer

    with PostgresContainer(
        POSTGRES_IMAGE,
        username="clearsoc",
        password=TEST_PASSWORD,
        dbname="clearsoc_test",
        driver=None,
    ) as pg:
        yield pg.get_connection_url()


@dataclass(frozen=True)
class RedisTarget:
    host: str
    port: int
    password: str


@pytest.fixture(scope="session")
def redis_target() -> Iterator[RedisTarget]:
    """Redis 7 jetable, avec mot de passe obligatoire (comme en production)."""
    _require_docker()
    from testcontainers.community.redis import RedisContainer

    with RedisContainer(REDIS_IMAGE, password=TEST_PASSWORD) as redis:
        yield RedisTarget(
            host=redis.get_container_host_ip(),
            port=int(redis.get_exposed_port(6379)),
            password=TEST_PASSWORD,
        )

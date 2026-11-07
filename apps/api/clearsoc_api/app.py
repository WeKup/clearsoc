"""Application FastAPI : construction à partir de ses dépendances.

`create_app(deps)` ne lit rien dans l'environnement : les tests lui donnent leurs propres
dépendances (Postgres et Redis jetables). `create_app_from_env()` est le point d'entrée de
production, qui lit et valide la configuration au démarrage :

    uv run uvicorn clearsoc_api.app:create_app_from_env --factory --host 127.0.0.1 --port 8000

Phase 1, étape 2.5 : seul le webhook est exposé. L'authentification des utilisateurs et les
autres routes arrivent en 2.8.
"""

import os
import time
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field

import redis.asyncio as aioredis
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from clearsoc_db.session import create_engine, create_sessionmaker
from clearsoc_shared.crypto import CredentialCipher

from .routers import webhook
from .routers.webhook import WebhookReceiver, WebhookSettings

API_PREFIX = "/api/v1"


@dataclass(frozen=True)
class ApiDeps:
    sessions: async_sessionmaker[AsyncSession]
    redis: aioredis.Redis
    cipher: CredentialCipher
    webhook: WebhookSettings = field(default_factory=WebhookSettings)
    # Secondes depuis l'epoch (UTC). Fixée par les tests pour la fenêtre de ±5 minutes.
    clock: Callable[[], float] = time.time


def create_app(deps: ApiDeps, *, lifespan: Callable[[FastAPI], object] | None = None) -> FastAPI:
    app = FastAPI(
        title="ClearSOC API",
        # Pas de documentation publiée tant que l'API n'est pas complète (2.8 : en dev seulement).
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,  # type: ignore[arg-type]
    )
    app.state.deps = deps
    app.state.webhook_receiver = WebhookReceiver(deps)
    app.include_router(webhook.router, prefix=API_PREFIX)
    return app


def _required(name: str) -> str:
    value = os.environ.get(name, "")
    if not value or value == "change-me":
        raise RuntimeError(f"Variable d'environnement manquante : {name}")
    return value


def create_app_from_env() -> FastAPI:
    engine = create_engine(_required("DATABASE_URL"))
    redis = aioredis.Redis.from_url(_required("REDIS_URL"), decode_responses=True)
    deps = ApiDeps(
        sessions=create_sessionmaker(engine),
        redis=redis,
        cipher=CredentialCipher.from_setting(_required("ENCRYPTION_KEY")),
    )

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        yield
        await redis.aclose()
        await engine.dispose()

    return create_app(deps, lifespan=lifespan)

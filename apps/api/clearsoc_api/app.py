"""Application FastAPI : construction à partir de ses dépendances.

`create_app(deps)` ne lit rien dans l'environnement : les tests lui donnent leurs propres
dépendances (Postgres et Redis jetables). `create_app_from_env()` est le point d'entrée de
production, qui lit et valide la configuration au démarrage :

    uv run uvicorn clearsoc_api.app:create_app_from_env --factory --host 127.0.0.1 --port 8000

Couches, de l'extérieur vers l'intérieur : CORS (liste blanche d'UNE origine, jamais de
joker), en-têtes de sécurité et `no-store`, contrôle d'Origin sur toute méthode qui modifie,
taille des corps bornée, puis les routes (débit par utilisateur, paramètres en liste
blanche, corps Pydantic stricts). L'organisation d'une requête vient toujours du jeton
d'accès vérifié (`deps.current_principal`), jamais d'un paramètre.
"""

import logging
import os
import time
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field

import redis.asyncio as aioredis
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from starlette.middleware.cors import CORSMiddleware

from clearsoc_db.roles import API_ROLE, require_role
from clearsoc_db.session import create_engine, create_sessionmaker
from clearsoc_shared.crypto import CredentialCipher

from .deps import AuthServices
from .errors import install_error_handlers
from .routers import auth, dashboard, incidents, me, overview, sources, webhook
from .routers.webhook import WebhookReceiver, WebhookSettings
from .security import passwords
from .security.csrf import HEADER as CSRF_HEADER
from .security.middleware import BodySizeLimit, OriginCheck, SecurityHeaders, UnexpectedErrors
from .security.settings import ApiLimits, AuthSettings, StreamSettings
from .security.tokens import derive_key
from .services.cursor import CursorCodec

API_PREFIX = "/api/v1"
log = logging.getLogger("clearsoc.api")


@dataclass(frozen=True)
class ApiDeps:
    sessions: async_sessionmaker[AsyncSession]
    redis: aioredis.Redis
    cipher: CredentialCipher
    auth: AuthSettings
    webhook: WebhookSettings = field(default_factory=WebhookSettings)
    limits: ApiLimits = field(default_factory=ApiLimits)
    stream: StreamSettings = field(default_factory=StreamSettings)
    # Mode démo (`DEMO_MODE`) : `POST /sources` accepte `demo: true` (3.4). Jamais en
    # production.
    demo_mode: bool = False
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
    if deps.demo_mode:
        log.warning(
            "DEMO_MODE actif : tout utilisateur connecté peut créer des sources de démonstration"
            " (is_demo). Réservé aux environnements de démo : ne jamais l'activer en production."
        )
    app.state.auth = AuthServices.build(deps)
    app.state.webhook_receiver = WebhookReceiver(deps)
    app.state.cursors = CursorCodec(derive_key(deps.auth.jwt_secret, "pagination-cursor"))
    passwords.warm_up()
    install_error_handlers(app)
    for router in (
        auth.router,
        me.router,
        dashboard.router,
        incidents.router,
        sources.router,
        overview.router,
        webhook.router,
    ):
        app.include_router(router, prefix=API_PREFIX)

    webhook_prefix = (f"{API_PREFIX}/ingest/webhook/",)
    # add_middleware empile : le dernier ajouté est le plus extérieur.
    app.add_middleware(UnexpectedErrors)
    app.add_middleware(BodySizeLimit, limit=deps.limits.max_body_bytes, exempt=webhook_prefix)
    app.add_middleware(
        OriginCheck,
        origin=deps.auth.app_origin,
        prefix=API_PREFIX,
        # Appel de serveur à serveur, authentifié par sa signature HMAC.
        exempt=webhook_prefix,
    )
    app.add_middleware(SecurityHeaders)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[deps.auth.app_origin],
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT"],
        allow_headers=["Content-Type", CSRF_HEADER, "Last-Event-ID"],
        max_age=600,
    )
    return app


def _required(name: str) -> str:
    value = os.environ.get(name, "")
    if not value or value == "change-me":
        raise RuntimeError(f"Variable d'environnement manquante : {name}")
    return value


def _flag(name: str) -> bool:
    """Un réglage booléen : absent ou vide = faux ; seuls `1` et `true` activent."""
    value = os.environ.get(name, "").strip().lower()
    if value in ("", "0", "false"):
        return False
    if value in ("1", "true"):
        return True
    raise RuntimeError(f"{name} doit valoir 1, true, 0 ou false")


def create_app_from_env() -> FastAPI:
    database_url = _required("DATABASE_API_URL")
    engine = create_engine(database_url)
    redis = aioredis.Redis.from_url(_required("REDIS_URL"), decode_responses=True)
    deps = ApiDeps(
        sessions=create_sessionmaker(engine),
        redis=redis,
        cipher=CredentialCipher.from_setting(_required("ENCRYPTION_KEY")),
        auth=AuthSettings.from_env(),
        demo_mode=_flag("DEMO_MODE"),
    )

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        # Jamais les droits des agents : une URL interchangée arrête le démarrage.
        await require_role(database_url, API_ROLE)
        yield
        await redis.aclose()
        await engine.dispose()

    return create_app(deps, lifespan=lifespan)

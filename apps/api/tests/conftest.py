"""Pile HTTP réelle pour les tests de l'API : application FastAPI complète, appelée par un
client ASGI (httpx), avec le vrai Postgres migré (rôle applicatif, RLS) et le vrai Redis.

Rien n'est simulé dans la chaîne de vérification : la signature, la base, l'anti-rejeu et
la limite de débit sont ceux de production. Seule l'horloge du webhook est fixée, pour que
la fenêtre de ±5 minutes se teste à la seconde près.
"""

import dataclasses
import uuid
from collections.abc import AsyncIterator, Callable

import httpx
import pytest
import redis.asyncio as aioredis
from cryptography.fernet import Fernet
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from api_support import CLIENT_IP, NOW, ClientFactory, SourceFactory, WebhookSource
from clearsoc_api.app import ApiDeps, create_app
from clearsoc_api.routers.webhook import WebhookSettings
from clearsoc_api.security.ratelimit import RateLimitRule
from clearsoc_connectors.webhook import create_webhook_source
from clearsoc_shared.crypto import CredentialCipher
from connectors_support import create_organization

pytestmark = pytest.mark.docker


@pytest.fixture(scope="session")
def cipher() -> CredentialCipher:
    return CredentialCipher.from_keys([Fernet.generate_key().decode()])


@pytest.fixture
def webhook_settings() -> WebhookSettings:
    # Limites de débit larges par défaut : seuls les tests de débit les resserrent.
    return WebhookSettings(
        ip_limit=RateLimitRule(limit=10_000, window_seconds=60),
        source_limit=RateLimitRule(limit=10_000, window_seconds=60),
    )


AppFactory = Callable[..., FastAPI]


@pytest.fixture
def make_app(
    app_sessions: async_sessionmaker[AsyncSession],
    redis: aioredis.Redis,
    cipher: CredentialCipher,
    webhook_settings: WebhookSettings,
) -> AppFactory:
    def factory(**overrides: object) -> FastAPI:
        settings = dataclasses.replace(webhook_settings, **overrides)  # type: ignore[arg-type]
        deps = ApiDeps(
            sessions=app_sessions,
            redis=redis,
            cipher=cipher,
            webhook=settings,
            clock=lambda: float(NOW),
        )
        return create_app(deps)

    return factory


@pytest.fixture
async def make_client(make_app: AppFactory) -> AsyncIterator[ClientFactory]:
    """Client ASGI, avec une IP cliente choisie (la limite de débit par IP en dépend)."""
    clients: list[httpx.AsyncClient] = []

    async def factory(ip: str = CLIENT_IP, app: FastAPI | None = None) -> httpx.AsyncClient:
        transport = httpx.ASGITransport(app=app or make_app(), client=(ip, 51000))
        client = httpx.AsyncClient(transport=transport, base_url="http://testserver")
        clients.append(client)
        return client

    yield factory
    for client in clients:
        await client.aclose()


@pytest.fixture
async def client(make_client: ClientFactory) -> httpx.AsyncClient:
    return await make_client()


@pytest.fixture
def make_source(
    app_sessions: async_sessionmaker[AsyncSession], cipher: CredentialCipher
) -> SourceFactory:
    async def factory(
        organization_id: uuid.UUID | None = None,
        field_mapping: dict[str, str] | None = None,
    ) -> WebhookSource:
        org_id = organization_id or await create_organization(app_sessions)
        created = await create_webhook_source(
            app_sessions,
            cipher,
            org_id,
            name="Alertes Grafana",
            field_mapping=field_mapping or {},
        )
        return WebhookSource(org_id, created.source_id, created.secret.reveal())

    return factory


@pytest.fixture
async def source(make_source: SourceFactory) -> WebhookSource:
    return await make_source()

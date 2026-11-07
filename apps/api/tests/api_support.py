"""Constantes et types partagés par les tests de l'API (importable par nom)."""

import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

import httpx

# Horloge du serveur pendant les tests (2027-01-15T08:00:00Z).
NOW = 1_800_000_000
CLIENT_IP = "203.0.113.7"

ClientFactory = Callable[..., Awaitable[httpx.AsyncClient]]


@dataclass(frozen=True)
class WebhookSource:
    organization_id: uuid.UUID
    source_id: uuid.UUID
    secret: str

    @property
    def url(self) -> str:
        return f"/api/v1/ingest/webhook/{self.source_id}"


SourceFactory = Callable[..., Awaitable[WebhookSource]]

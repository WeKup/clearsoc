"""Constantes et types partagés par les tests de l'API (importable par nom)."""

import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

import httpx

# Horloge du serveur pendant les tests (2027-01-15T08:00:00Z).
NOW = 1_800_000_000
CLIENT_IP = "203.0.113.7"
BASE_URL = "https://testserver"
APP_ORIGIN = "https://app.clearsoc.test"
# Secret propre aux tests (48 octets).
JWT_SECRET = "test-only-jwt-secret-0123456789abcdefghijklmnopqrstuv"


class MutableClock:
    """Horloge injectée dans l'application : `clock()` renvoie `now`, que le test avance."""

    def __init__(self, now: float) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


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

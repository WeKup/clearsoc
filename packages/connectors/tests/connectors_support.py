"""Outils communs aux tests des connecteurs et du webhook (importable par nom).

La signature est recalculée ici à la main, avec `hmac` : les tests ne réutilisent jamais
le code de vérification qu'ils contrôlent. Si l'implémentation se trompait de format,
elle se tromperait seule et les tests le verraient.
"""

import hashlib
import hmac
import json
import uuid
from typing import Any

from sqlalchemy import insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from clearsoc_db.models import Organization
from clearsoc_db.tenancy import tenant_session

SIGNATURE_HEADER = "X-ClearSOC-Signature"
TIMESTAMP_HEADER = "X-ClearSOC-Timestamp"


async def create_organization(
    sessions: async_sessionmaker[AsyncSession], name: str = "Acme"
) -> uuid.UUID:
    """Une organisation vide. En 2.5 il n'y a pas encore d'inscription : fixture directe."""
    org_id = uuid.uuid4()
    async with tenant_session(sessions, org_id) as session:
        await session.execute(insert(Organization).values(id=org_id, name=name))
    return org_id


def sign(secret: str, timestamp: str, body: bytes) -> str:
    """En-tête de signature attendu : `v1=` + HMAC-SHA256 hexadécimal de `timestamp.body`."""
    digest = hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256)
    return "v1=" + digest.hexdigest()


def encode(payload: Any) -> bytes:
    return json.dumps(payload, separators=(",", ":")).encode()


def signed_headers(
    secret: str,
    body: bytes,
    timestamp: int | str,
    *,
    content_type: str = "application/json",
) -> dict[str, str]:
    ts = str(timestamp)
    return {
        "Content-Type": content_type,
        TIMESTAMP_HEADER: ts,
        SIGNATURE_HEADER: sign(secret, ts, body),
    }

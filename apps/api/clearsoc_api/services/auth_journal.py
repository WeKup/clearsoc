"""Écriture du journal d'authentification (`auth_events`) : la seule fonction qui y écrit.

Jamais de secret : ni mot de passe, ni jeton, ni cookie, ni hachage. L'e-mail SAISI (qui peut
ne correspondre à aucun compte) n'est noté qu'en empreinte HMAC, tronquée.
"""

import ipaddress
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import insert
from sqlalchemy.ext.asyncio import AsyncSession

from clearsoc_db.models import AuthEvent, AuthEventType

# Clés autorisées dans `metadata` : tout le reste est refusé (pas de fuite par négligence).
_METADATA_KEYS = frozenset({"email_fingerprint", "scope", "sessions_revoked", "reason"})


def _ip(value: str | None) -> str | None:
    if value is None:
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


async def record_auth_event(
    session: AsyncSession,
    event: AuthEventType,
    *,
    at: float,
    user_id: uuid.UUID | None = None,
    ip: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> None:
    """Ajoute l'événement dans la transaction de `session` (avec l'action qu'il décrit)."""
    values = metadata or {}
    unknown = set(values) - _METADATA_KEYS
    if unknown:
        raise ValueError(f"clés de journal non autorisées : {sorted(unknown)}")
    await session.execute(
        insert(AuthEvent).values(
            {
                AuthEvent.at: datetime.fromtimestamp(at, tz=UTC),
                AuthEvent.event: event.value,
                AuthEvent.user_id: user_id,
                AuthEvent.ip: _ip(ip),
                AuthEvent.metadata_: values,
            }
        )
    )

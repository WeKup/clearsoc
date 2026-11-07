"""Sources connectées."""

import uuid
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import column, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from clearsoc_db.models import Source
from clearsoc_db.tenancy import tenant_session


@dataclass(frozen=True)
class WebhookSourceLookup:
    organization_id: uuid.UUID
    # Jamais affiché : `repr` le masque pour qu'un log maladroit ne le recopie pas.
    credentials_encrypted: bytes = field(repr=False)


async def find_webhook_source(
    session: AsyncSession, source_id: uuid.UUID
) -> WebhookSourceLookup | None:
    """La source webhook ACTIVE qui porte cet identifiant, sans connaître son organisation.

    Passe par la fonction SECURITY DEFINER `webhook_find_source` (migration 0004) : c'est la
    seule lecture d'une source possible sans organisation fixée. Elle ne renvoie que
    l'organisation et les credentials chiffrées. Une source inconnue, désactivée, sans
    secret ou d'un autre type donne `None`, sans distinction.
    """
    found = func.webhook_find_source(source_id).table_valued(
        column("organization_id"), column("credentials_encrypted")
    )
    row = (await session.execute(select(found))).first()
    if row is None:
        return None
    return WebhookSourceLookup(
        organization_id=row.organization_id, credentials_encrypted=row.credentials_encrypted
    )


@dataclass(frozen=True)
class PollableSource:
    organization_id: uuid.UUID
    source_id: uuid.UUID


async def list_pollable_sources(session: AsyncSession) -> list[PollableSource]:
    """Les sources actives et réelles de TOUTES les organisations, sans autre information.

    Passe par la fonction SECURITY DEFINER `poller_list_sources` (migration 0006) : la RLS
    interdit au rôle applicatif de lister plusieurs organisations. Seuls les identifiants
    sortent ; tout le reste se relit ensuite sous la RLS de l'organisation de la source.
    """
    listed = func.poller_list_sources().table_valued(column("organization_id"), column("source_id"))
    rows = await session.execute(select(listed))
    return [PollableSource(r.organization_id, r.source_id) for r in rows]


async def set_source_enabled(
    sessions: async_sessionmaker[AsyncSession],
    organization_id: uuid.UUID,
    source_id: uuid.UUID,
    enabled: bool,
) -> None:
    async with tenant_session(sessions, organization_id) as session:
        result = await session.execute(
            update(Source).where(Source.id == source_id).values(enabled=enabled)
        )
        if _rowcount(result) != 1:
            raise LookupError("source introuvable dans cette organisation")


def _rowcount(result: Any) -> int:
    count: int = result.rowcount
    return count

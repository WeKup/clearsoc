"""Vérification d'intégrité du journal d'activité (chaîne de hachage, migration 0002).

Le trigger append-only empêche l'application et la maintenance de réécrire le journal.
Il n'empêche pas un superuser qui le désactive : c'est cette vérification qui rend
toute altération détectable et localisable. Limite : la suppression des dernières
lignes d'une chaîne ne laisse aucune rupture (ancrage externe prévu en phase 2).
"""

import uuid
from dataclasses import dataclass
from typing import Literal

from sqlalchemy import column, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .tenancy import current_org_id

Problem = Literal["content", "link"]


@dataclass(frozen=True)
class ChainBreak:
    """Une rupture de chaîne.

    `content` : la ligne a été modifiée. `link` : le maillon qui la précède n'est plus
    celui attendu (ligne supprimée ou insérée hors trigger juste avant elle).
    """

    seq: int
    is_demo: bool
    incident_id: uuid.UUID
    problem: Problem


async def verify_activity_journal(session: AsyncSession) -> list[ChainBreak]:
    """Vérifie les deux chaînes (réelle et démo) de l'organisation courante.

    Liste vide = journal intact. La session doit venir de `tenant_session`.
    """
    journal = func.verify_activity_journal(current_org_id()).table_valued(
        column("seq"), column("is_demo"), column("incident_id"), column("problem")
    )
    rows = await session.execute(select(journal))
    return [
        ChainBreak(seq=int(r.seq), is_demo=r.is_demo, incident_id=r.incident_id, problem=r.problem)
        for r in rows
    ]

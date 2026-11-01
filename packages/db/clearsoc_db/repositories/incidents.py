"""Incidents."""

from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

from clearsoc_db.models import Organization
from clearsoc_db.tenancy import current_org_id


async def allocate_incident_number(session: AsyncSession) -> int:
    """Prochain numéro d'incident de l'organisation courante (1000, 1001…).

    Un UPDATE … RETURNING verrouille la ligne de l'organisation : deux créations
    simultanées attendent l'une l'autre et obtiennent des numéros différents.
    Jamais de max(number) + 1, qui donnerait le même numéro aux deux.
    """
    result = await session.execute(
        update(Organization)
        .where(Organization.id == current_org_id())
        .values(next_incident_number=Organization.next_incident_number + 1)
        .returning(Organization.next_incident_number - 1)
    )
    number = result.scalar_one_or_none()
    if number is None:
        raise LookupError("Aucune organisation fixée pour cette transaction.")
    return int(number)

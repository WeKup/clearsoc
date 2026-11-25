"""Une attaque peut ne pas avoir de position de cible (3.7), mais jamais la moitié d'une."""

from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from clearsoc_db.models import Attack
from db_factories import OrgGraph, insert_row, row_values, seed_org

pytestmark = pytest.mark.docker

Sessions = async_sessionmaker[AsyncSession]


async def _insert(sessions: Sessions, g: OrgGraph, **changes: Any) -> None:
    async with sessions() as session, session.begin():
        await insert_row(session, "attacks", {**row_values("attacks", g), **changes})


async def test_an_attack_without_a_target_position_is_stored(seed_sessions: Sessions) -> None:
    g = await seed_org(seed_sessions, "attack-no-target")
    await _insert(seed_sessions, g, target_lon=None, target_lat=None, ip="198.51.100.77")
    async with seed_sessions() as session:
        rows = (
            await session.execute(
                select(Attack).where(
                    Attack.organization_id == g.org_id, Attack.ip == "198.51.100.77"
                )
            )
        ).scalars()
        [attack] = list(rows)
    assert (attack.target_lon, attack.target_lat) == (None, None)


@pytest.mark.parametrize("changes", [{"target_lon": None}, {"target_lat": None}])
async def test_half_a_target_position_is_refused(
    seed_sessions: Sessions, changes: dict[str, Any]
) -> None:
    g = await seed_org(seed_sessions, "attack-half-target")
    with pytest.raises(IntegrityError, match="target_coordinates_together"):
        await _insert(seed_sessions, g, **changes)


async def test_out_of_range_target_coordinates_are_still_refused(seed_sessions: Sessions) -> None:
    g = await seed_org(seed_sessions, "attack-bad-target")
    with pytest.raises(IntegrityError, match="coordinates_valid"):
        await _insert(seed_sessions, g, target_lon=181.0)

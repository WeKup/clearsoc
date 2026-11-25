"""Préférences, équipe, carte des attaques, tableau de bord (partie fonctionnelle).

L'horloge des tests est fixée au 2027-01-15T08:00:00Z, soit 9h à Paris : la dernière nuit
écoulée court du 14 janvier 23h au 15 janvier 8h (heure de Paris), soit 22:00Z → 07:00Z.
Les incidents de `world` sont détectés 1 h, 2 h, 3 h… avant l'horloge.
"""

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import insert, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from api_support import ClientFactory
from auth_support import PREFIX, csrf
from clearsoc_db.models import Attack
from world import T0, World, build_world

pytestmark = pytest.mark.docker
Sessions = async_sessionmaker[AsyncSession]

PREFS = f"{PREFIX}/me/notification-preferences"


@pytest.fixture
async def world(make_client: ClientFactory, seed_sessions: Sessions) -> World:
    return await build_world(make_client, seed_sessions)


# --- Préférences ---------------------------------------------------------------------------


async def test_preferences_round_trip_and_are_journaled(
    world: World, seed_sessions: Sessions
) -> None:
    client = world.a.client
    assert (await client.get(PREFS)).json() == {"email": True, "slack": False, "criticalOnly": True}
    body = {"email": False, "slack": True, "criticalOnly": False}
    response = await client.put(PREFS, json=body, headers=csrf(client))
    assert response.status_code == 200
    assert response.json() == body
    assert (await client.get(PREFS)).json() == body
    async with seed_sessions() as session:
        rows = list(
            await session.execute(
                text(
                    "SELECT action, actor_id, metadata FROM organization_activity"
                    " WHERE organization_id = :o"
                ),
                {"o": world.a.org_id},
            )
        )
    assert [(r.action, r.actor_id) for r in rows] == [
        ("notification_preferences_updated", str(world.a.user_id))
    ]
    assert rows[0].metadata == body


# --- Équipe --------------------------------------------------------------------------------


async def test_team_lists_the_members_read_only(world: World) -> None:
    team = (await world.a.client.get(f"{PREFIX}/team")).json()
    assert team == {
        "items": [
            {
                "id": str(world.a.user_id),
                "name": "Camille Martin",
                "email": world.a.email,
                "avatar": None,
                "role": "owner",
            }
        ]
    }
    client = world.a.client
    invite = await client.post(
        f"{PREFIX}/team/invitations",
        json={"email": "x@example.com", "role": "member"},
        headers=csrf(client),
    )
    assert invite.status_code in (404, 405)  # hors périmètre de la Phase 1


# --- Attaques ------------------------------------------------------------------------------


async def _add_attacks(seed: Sessions, world: World) -> None:
    source = world.a.sources[0]
    base = {
        "organization_id": world.a.org_id,
        "source_id": source,
        "country_name": "Brésil",
        "country_code": "BR",
        "origin_lon": -46.63,
        "origin_lat": -23.55,
        "target_name": "Production",
        "target_lon": 2.35,
        "target_lat": 48.86,
        "label": "Scan de ports",
    }
    async with seed() as session, session.begin():
        await session.execute(
            insert(Attack).values(
                [
                    {
                        **base,
                        "ip": "198.51.100.5",
                        "attack_type": "scan",
                        "severity": "warning",
                        "at": T0 - timedelta(days=3),
                    },
                    {
                        **base,
                        "ip": "198.51.100.6",
                        "attack_type": "ddos",
                        "severity": "critical",
                        "at": T0 - timedelta(days=20),
                    },
                    {
                        **base,
                        "ip": "198.51.100.7",
                        "attack_type": "scan",
                        "severity": "warning",
                        "at": T0 - timedelta(days=40),
                    },
                ]
            )
        )


async def test_attacks_are_filtered_by_period_type_and_severity(
    world: World, seed_sessions: Sessions
) -> None:
    await _add_attacks(seed_sessions, world)
    client = world.a.client

    async def ips(**params: Any) -> list[str]:
        payload = (await client.get(f"{PREFIX}/attacks", params=params)).json()
        assert payload["now"] == "2027-01-15T08:00:00Z"
        return [a["ip"] for a in payload["items"]]

    assert await ips() == ["203.0.113.42"]  # 24 h par défaut
    assert await ips(period="7d") == ["203.0.113.42", "198.51.100.5"]
    assert await ips(period="30d") == ["203.0.113.42", "198.51.100.5", "198.51.100.6"]
    assert await ips(period="30d", type="scan") == ["198.51.100.5"]
    assert await ips(period="30d", severity="critical") == ["203.0.113.42", "198.51.100.6"]
    attack = (await client.get(f"{PREFIX}/attacks")).json()["items"][0]
    assert attack["origin"] == [4.90, 52.37]
    assert attack["target"] == {"name": attack["target"]["name"], "coords": [2.35, 48.86]}
    assert attack["country"] == {"name": "Pays-Bas", "code": "NL"}


async def test_an_attack_without_a_target_position_is_listed_with_null_coordinates(
    world: World, seed_sessions: Sessions
) -> None:
    """Source sans région (GitHub, webhook réel) : l'attaquant est listé, sans position de cible."""
    async with seed_sessions() as session, session.begin():
        await session.execute(
            insert(Attack).values(
                organization_id=world.a.org_id,
                source_id=world.a.sources[0],
                ip="198.51.100.9",
                country_name="Brésil",
                country_code="BR",
                origin_lon=-46.63,
                origin_lat=-23.55,
                target_name="acme-corp",
                target_lon=None,
                target_lat=None,
                attack_type="scan",
                label="Scan de ports",
                severity="warning",
                at=T0 - timedelta(hours=2),
            )
        )
    payload = (await world.a.client.get(f"{PREFIX}/attacks")).json()
    [attack] = [a for a in payload["items"] if a["ip"] == "198.51.100.9"]
    assert attack["origin"] == [-46.63, -23.55]
    assert attack["target"] == {"name": "acme-corp", "coords": None}


# --- Tableau de bord -----------------------------------------------------------------------


async def test_night_widget_counts_the_last_night(world: World) -> None:
    dashboard = (await world.a.client.get(f"{PREFIX}/dashboard")).json()
    night = dashboard["night"]
    assert night["start"] == "2027-01-14T22:00:00Z"
    assert night["end"] == "2027-01-15T07:00:00Z"
    assert night["period"] == "23h → 8h"
    assert night["timezone"] == "Europe/Paris"
    # A : inc-1000 à 07:00Z (fin exclue), inc-1001 warning 06:00Z, inc-1002 info 05:00Z,
    # inc-1003 warning 04:00Z.
    assert (night["critical"], night["warning"]) == (0, 2)
    assert [i["id"] for i in night["incidents"]] == ["inc-1001", "inc-1003"]
    # Sources : l'AWS est en erreur, le webhook est en ligne et sans incident.
    assert night["safeSources"] == 1


async def test_night_counts_an_incident_by_event_time_or_by_reception_time(
    world: World, seed_sessions: Sessions
) -> None:
    """Le briefing inclut un incident si l'heure de l'événement OU celle de la réception tombe
    dans la nuit, sans double comptage. L'heure de l'événement vient de l'expéditeur : la dater
    dans le passé ne doit pas cacher un incident reçu cette nuit."""
    ids = world.a.incident_ids
    async with seed_sessions() as session, session.begin():
        # inc-1001 : événement à 06:00Z (dans la nuit), traité à 08:00Z (hors fenêtre).
        await session.execute(
            text("UPDATE incidents SET created_at = :t WHERE id = :id"),
            {"t": T0, "id": ids["inc-1001"]},
        )
        # inc-1003 : reçu dans la nuit, mais daté de 3 jours par l'expéditeur.
        await session.execute(
            text("UPDATE incidents SET first_seen = :t WHERE id = :id"),
            {"t": T0 - timedelta(days=3), "id": ids["inc-1003"]},
        )
    night = (await world.a.client.get(f"{PREFIX}/dashboard")).json()["night"]
    # Les deux comptent, chacun une fois (inc-1000 à 07:00Z est hors fenêtre, inc-1002 est info).
    assert (night["critical"], night["warning"]) == (0, 2)
    assert sorted(i["id"] for i in night["incidents"]) == ["inc-1001", "inc-1003"]


async def test_an_incident_outside_both_times_is_not_in_the_night(
    world: World, seed_sessions: Sessions
) -> None:
    ids = world.a.incident_ids
    async with seed_sessions() as session, session.begin():
        await session.execute(
            text("UPDATE incidents SET first_seen = :t, created_at = :t WHERE id = :id"),
            {"t": T0 - timedelta(days=3), "id": ids["inc-1003"]},
        )
    night = (await world.a.client.get(f"{PREFIX}/dashboard")).json()["night"]
    assert [i["id"] for i in night["incidents"]] == ["inc-1001"]


async def test_metrics_are_raw_numbers(world: World) -> None:
    metrics = (await world.a.client.get(f"{PREFIX}/dashboard")).json()["metrics"]
    assert metrics["activeIncidents"]["value"] == 4
    assert metrics["sources"] == {"connected": 1, "total": 3}
    assert metrics["lastCritical"] == {
        "at": (T0 - timedelta(hours=1)).astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    }
    assert datetime.fromisoformat(metrics["lastCritical"]["at"]) <= T0

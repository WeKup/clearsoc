"""Incidents : transitions de statut, playbook partagé (D-17), journal d'activité.

Transitions autorisées (decisions.md, 2.8 B) :

    open         → acknowledged, escalated, resolved
    acknowledged → escalated, resolved
    escalated    → resolved
    resolved     → (aucune : D-28, un incident résolu n'est jamais rouvert)

Toute autre demande, y compris redemander le statut actuel, donne 409
`invalid_transition` sans rien écrire. La transition et sa ligne de journal sont écrites dans
la même transaction, par un UPDATE conditionnel : deux demandes simultanées ne passent pas
toutes les deux.
"""

import asyncio
from typing import Any

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from api_support import ClientFactory
from auth_support import PREFIX, csrf
from world import World, build_world

pytestmark = pytest.mark.docker
Sessions = async_sessionmaker[AsyncSession]

INVALID_TRANSITION = {"error": "invalid_transition"}

ALLOWED = {
    "open": {"acknowledged", "escalated", "resolved"},
    "acknowledged": {"escalated", "resolved"},
    "escalated": {"resolved"},
    "resolved": set(),
}
ENDPOINT = {"acknowledged": "acknowledge", "escalated": "escalate", "resolved": "resolve"}


@pytest.fixture
async def world(make_client: ClientFactory, seed_sessions: Sessions) -> World:
    return await build_world(make_client, seed_sessions)


async def _move(client: httpx.AsyncClient, incident: str, target: str) -> httpx.Response:
    return await client.post(
        f"{PREFIX}/incidents/{incident}/{ENDPOINT[target]}", headers=csrf(client)
    )


async def _set_status(seed: Sessions, world: World, incident: str, status: str) -> None:
    async with seed() as session, session.begin():
        await session.execute(
            text("UPDATE incidents SET status = :s WHERE id = :i"),
            {"s": status, "i": world.a.incident_ids[incident]},
        )


async def _journal(seed: Sessions, world: World, incident: str) -> list[Any]:
    async with seed() as session:
        rows = await session.execute(
            text(
                "SELECT action, actor_type, actor_id, metadata FROM incident_activity"
                " WHERE incident_id = :i AND actor_type = 'user' ORDER BY seq"
            ),
            {"i": world.a.incident_ids[incident]},
        )
        return list(rows)


@pytest.mark.parametrize("start", sorted(ALLOWED))
@pytest.mark.parametrize("target", sorted(ENDPOINT))
async def test_only_the_planned_transitions_are_allowed(
    start: str, target: str, world: World, seed_sessions: Sessions
) -> None:
    incident = world.a.incidents[0]
    await _set_status(seed_sessions, world, incident, start)
    response = await _move(world.a.client, incident, target)
    journal = await _journal(seed_sessions, world, incident)
    if target in ALLOWED[start]:
        assert response.status_code == 200, response.text
        assert response.json() == {"id": incident, "status": target}
        assert [(r.action, r.metadata) for r in journal] == [
            (target, {"from": start, "to": target})
        ]
        assert journal[0].actor_id == str(world.a.user_id)
    else:
        assert response.status_code == 409, response.text
        assert response.json() == INVALID_TRANSITION
        assert journal == []
    detail = (await world.a.client.get(f"{PREFIX}/incidents/{incident}")).json()
    assert detail["status"] == (target if target in ALLOWED[start] else start)


async def test_a_resolved_incident_is_never_reopened(world: World) -> None:
    client = world.a.client
    incident = world.a.incidents[1]
    assert (await _move(client, incident, "resolved")).status_code == 200
    for target in ("acknowledged", "escalated", "resolved"):
        response = await _move(client, incident, target)
        assert response.json() == INVALID_TRANSITION
    # Aucune route de réouverture.
    response = await client.post(f"{PREFIX}/incidents/{incident}/reopen", headers=csrf(client))
    assert response.status_code in (404, 405)


async def test_concurrent_transitions_apply_once(world: World, seed_sessions: Sessions) -> None:
    incident = world.a.incidents[2]
    responses = await asyncio.gather(
        *(_move(world.a.client, incident, "resolved") for _ in range(5))
    )
    assert sorted(r.status_code for r in responses) == [200, 409, 409, 409, 409]
    assert len(await _journal(seed_sessions, world, incident)) == 1


# --- Playbook ------------------------------------------------------------------------------


async def test_playbook_progress_is_shared_and_journaled(
    world: World, seed_sessions: Sessions
) -> None:
    client = world.a.client
    incident = world.a.incidents[0]
    url = f"{PREFIX}/incidents/{incident}/playbook-progress"
    assert (await client.get(url)).json() == {"done": []}

    response = await client.put(url, json={"done": ["rotate", "revoke-key"]}, headers=csrf(client))
    assert response.status_code == 200
    # Ordre du playbook, pas celui de la requête.
    assert response.json() == {"done": ["revoke-key", "rotate"]}
    response = await client.put(url, json={"done": ["revoke-key"]}, headers=csrf(client))
    assert response.json() == {"done": ["revoke-key"]}
    assert (await client.get(url)).json() == {"done": ["revoke-key"]}

    journal = [(r.action, r.metadata) for r in await _journal(seed_sessions, world, incident)]
    assert journal == [
        ("playbook_step_checked", {"stepId": "revoke-key"}),
        ("playbook_step_checked", {"stepId": "rotate"}),
        ("playbook_step_unchecked", {"stepId": "rotate"}),
    ]


@pytest.mark.parametrize(
    "done",
    [
        ["unknown-step"],
        ["revoke-key", "nope"],
        ["x" * 65],
        ["revoke-key"] * 51,
        [1],
        "revoke-key",
    ],
)
async def test_playbook_only_accepts_steps_of_this_incident(
    done: Any, world: World, seed_sessions: Sessions
) -> None:
    client = world.a.client
    url = f"{PREFIX}/incidents/{world.a.incidents[0]}/playbook-progress"
    response = await client.put(url, json={"done": done}, headers=csrf(client))
    assert response.status_code == 422, response.text
    assert (await client.get(url)).json() == {"done": []}
    assert await _journal(seed_sessions, world, world.a.incidents[0]) == []


async def test_same_playbook_twice_writes_nothing_new(
    world: World, seed_sessions: Sessions
) -> None:
    client = world.a.client
    incident = world.a.incidents[0]
    url = f"{PREFIX}/incidents/{incident}/playbook-progress"
    for _ in range(2):
        await client.put(url, json={"done": ["revoke-key", "revoke-key"]}, headers=csrf(client))
    assert len(await _journal(seed_sessions, world, incident)) == 1


# --- Journal d'activité --------------------------------------------------------------------


async def test_activity_lists_agent_and_user_actions_newest_first(world: World) -> None:
    client = world.a.client
    incident = world.a.incidents[0]
    await _move(client, incident, "acknowledged")
    page = (await client.get(f"{PREFIX}/incidents/{incident}/activity")).json()
    assert [a["action"] for a in page["items"]] == ["acknowledged", "created"]
    assert page["total"] == 2
    acknowledged, created = page["items"]
    assert acknowledged["actor"] == {"type": "user", "name": "Camille Martin"}
    assert acknowledged["details"] == {"from": "open", "to": "acknowledged"}
    assert created["actor"] == {"type": "agent", "name": "analyst"}
    # Les métadonnées internes de l'agent (alerte, règles) ne sortent pas.
    assert "details" not in created


async def test_activity_is_paginated(world: World) -> None:
    client = world.a.client
    incident = world.a.incidents[0]
    url = f"{PREFIX}/incidents/{incident}/playbook-progress"
    for done in (["revoke-key"], [], ["revoke-key"], []):
        await client.put(url, json={"done": done}, headers=csrf(client))
    seen: list[str] = []
    cursor = None
    while True:
        params = {"limit": "2", **({"cursor": cursor} if cursor else {})}
        page = (await client.get(f"{PREFIX}/incidents/{incident}/activity", params=params)).json()
        assert page["total"] == 5
        seen += [a["id"] for a in page["items"]]
        cursor = page["nextCursor"]
        if cursor is None:
            break
    assert len(seen) == len(set(seen)) == 5
    assert seen == sorted(seen, key=int, reverse=True)


# --- CVE du feed : la colonne dédiée, jamais le titre (3.1) ---------------------------------


async def test_feed_reads_the_cve_column_never_the_title(
    world: World, seed_sessions: Sessions
) -> None:
    first, second = world.a.incidents[0], world.a.incidents[1]
    async with seed_sessions() as session, session.begin():
        await session.execute(
            text(
                "UPDATE incidents SET title = 'CVE-2099-0001 citée dans un titre', cve = NULL"
                " WHERE organization_id = :o AND number = :n"
            ),
            {"o": world.a.org_id, "n": int(first.removeprefix("inc-"))},
        )
        await session.execute(
            text(
                "UPDATE incidents SET cve = 'CVE-2023-4863'"
                " WHERE organization_id = :o AND number = :n"
            ),
            {"o": world.a.org_id, "n": int(second.removeprefix("inc-"))},
        )
    items = {i["id"]: i for i in (await world.a.client.get(f"{PREFIX}/incidents")).json()["items"]}
    assert "cve" not in items[first]
    assert items[second]["cve"] == "CVE-2023-4863"


@pytest.mark.parametrize("bad", ["CVE-23-4863", "cve-2023-4863", "CVE-2023-486", "CVE-2023-4863 x"])
async def test_the_database_refuses_a_malformed_cve(
    bad: str, world: World, seed_sessions: Sessions
) -> None:
    from sqlalchemy.exc import IntegrityError

    with pytest.raises(IntegrityError):
        async with seed_sessions() as session, session.begin():
            await session.execute(
                text("UPDATE incidents SET cve = :c WHERE organization_id = :o"),
                {"c": bad, "o": world.a.org_id},
            )

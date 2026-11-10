"""Métriques du tableau de bord calculées depuis le journal, à deux organisations (2.8 C).

Horloge de l'application : T0 = 2027-01-15T08:00:00Z. Les lignes de journal sont DATÉES
(journal_support.dated_activity) et la chaîne reste vérifiable. Les incidents de `world`
ont leur ligne `created` à l'heure réelle de la base (avant T0 - 14 j) et aucune réponse :
ils comptent comme actifs, jamais dans le temps de réponse.

Définitions (decisions.md, 2.8 C) :
- actif à l'instant t = ligne `created` à t ou avant, et aucune ligne `resolved` à t ou avant ;
- temps de réponse = de la ligne `created` à la PREMIÈRE décision d'un utilisateur
  (`acknowledged`, `escalated` ou `resolved`), pour les incidents créés dans la fenêtre ;
- `viewed`, les lignes d'agents et les actions préparées ne sont jamais une réponse.

Organisation A (en plus des 4 incidents de `world`) :
    X1  créé T0-2h,  vu T0-1h55,  acquitté T0-1h30           réponse 30 min
    X2  créé T0-30h, escaladé T0-29h, résolu T0-10h          réponse 60 min
    X3  créé T0-8j,  acquitté +20 min, résolu T0-12h         semaine précédente : 20 min
    X4  créé T0-3j,  texte (agent) +5, vu +10, acquitté +90  réponse 90 min
    X5  créé T0-1h,  seulement vu                            pas de réponse
    X6  créé T0-20j, résolu T0-20h                           hors des deux semaines
Actifs maintenant : 4 + X1, X4, X5 = 7. Il y a 24 h : 4 + X2, X3, X4, X6 = 8 → écart -1.
Temps de réponse : (30 + 60 + 90) / 3 = 60 ; semaine précédente 20 → +200 %.

Organisation B (en plus des 8 incidents de `world`) :
    Y1  créé T0-1h, acquitté +5 min ; Y2 créé T0-9j, acquitté +2 min.
Actifs : 10, il y a 24 h : 9 → +1. Réponse 5, précédente 2 → +150 %.
Une seule ligne de B comptée chez A fausserait les chiffres de A (et inversement).
"""

import uuid
from datetime import timedelta
from typing import Any

import pytest
from journal_support import add_incident, chain_problems, dated_activity
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from api_support import ClientFactory
from auth_support import PREFIX
from world import T0, Tenant, World, build_world

pytestmark = pytest.mark.docker
Sessions = async_sessionmaker[AsyncSession]

H = timedelta(hours=1)
M = timedelta(minutes=1)
D = timedelta(days=1)


@pytest.fixture
async def world(make_client: ClientFactory, seed_sessions: Sessions) -> World:
    world = await build_world(make_client, seed_sessions)
    await _organization_a(seed_sessions, world.a)
    await _organization_b(seed_sessions, world.b)
    return world


async def _incident(
    seed: Sessions, tenant: Tenant, number: int, created: Any, rows: list[tuple[str, Any, str]]
) -> uuid.UUID:
    """Un incident et son journal : (action, heure, acteur) avec acteur `user` ou `agent`."""
    incident = await add_incident(seed, tenant.org_id, tenant.sources[1], number, T0 - created)
    await dated_activity(
        seed, incident, "created", T0 - created, actor_type="agent", actor_id="analyst"
    )
    for action, at, actor in rows:
        actor_id = str(tenant.user_id) if actor == "user" else "analyst"
        await dated_activity(seed, incident, action, at, actor_type=actor, actor_id=actor_id)
    return incident


async def _organization_a(seed: Sessions, a: Tenant) -> None:
    await _incident(
        seed,
        a,
        1004,
        2 * H,
        [("viewed", T0 - 115 * M, "user"), ("acknowledged", T0 - 90 * M, "user")],
    )
    await _incident(
        seed,
        a,
        1005,
        30 * H,
        [("escalated", T0 - 29 * H, "user"), ("resolved", T0 - 10 * H, "user")],
    )
    await _incident(
        seed,
        a,
        1006,
        8 * D,
        [("acknowledged", T0 - 8 * D + 20 * M, "user"), ("resolved", T0 - 12 * H, "user")],
    )
    await _incident(
        seed,
        a,
        1007,
        3 * D,
        [
            ("text_generated", T0 - 3 * D + 5 * M, "agent"),
            ("viewed", T0 - 3 * D + 10 * M, "user"),
            ("acknowledged", T0 - 3 * D + 90 * M, "user"),
        ],
    )
    await _incident(seed, a, 1008, 1 * H, [("viewed", T0 - 50 * M, "user")])
    await _incident(seed, a, 1009, 20 * D, [("resolved", T0 - 20 * H, "user")])
    # Consultations d'un incident de `world` : sans effet sur aucune métrique.
    for minutes in (5, 25, 45):
        await dated_activity(
            seed, a.incident_ids["inc-1000"], "viewed", T0 - minutes * M, actor_id=str(a.user_id)
        )


async def _organization_b(seed: Sessions, b: Tenant) -> None:
    await _incident(seed, b, 1008, 1 * H, [("acknowledged", T0 - 55 * M, "user")])
    await _incident(seed, b, 1009, 9 * D, [("acknowledged", T0 - 9 * D + 2 * M, "user")])


async def _metrics(tenant: Tenant) -> dict[str, Any]:
    response = await tenant.client.get(f"{PREFIX}/dashboard")
    assert response.status_code == 200, response.text
    return response.json()["metrics"]  # type: ignore[no-any-return]


async def test_dated_rows_keep_the_chain_verifiable(world: World, seed_sessions: Sessions) -> None:
    assert await chain_problems(seed_sessions, world.a.org_id) == []
    assert await chain_problems(seed_sessions, world.b.org_id) == []


async def test_metrics_come_from_the_journal_of_the_organization_only(world: World) -> None:
    a = await _metrics(world.a)
    assert a["activeIncidents"] == {"value": 7, "deltaVsYesterday": -1}
    assert a["avgResponseMinutes"] == {"value": 60, "deltaPctVsWeek": 200}

    b = await _metrics(world.b)
    assert b["activeIncidents"] == {"value": 10, "deltaVsYesterday": 1}
    assert b["avgResponseMinutes"] == {"value": 5, "deltaPctVsWeek": 150}


async def test_views_never_move_a_metric(world: World, seed_sessions: Sessions) -> None:
    before = await _metrics(world.a)
    # Une rafale de consultations, sur des incidents actifs, résolus et sans réponse.
    for public_id in ("inc-1000", "inc-1001", "inc-1002", "inc-1003"):
        incident = world.a.incident_ids[public_id]
        for minutes in (1, 30, 60 * 30, 60 * 24 * 8):
            await dated_activity(
                seed_sessions, incident, "viewed", T0 - minutes * M, actor_id=str(world.a.user_id)
            )
    assert await _metrics(world.a) == before
    assert await chain_problems(seed_sessions, world.a.org_id) == []


async def test_a_prepared_action_is_not_a_response(world: World, seed_sessions: Sessions) -> None:
    incident = await _incident(seed_sessions, world.a, 1010, 30 * M, [])
    await dated_activity(
        seed_sessions, incident, "action_prepared", T0 - 25 * M, actor_id=str(world.a.user_id)
    )
    metrics = await _metrics(world.a)
    assert metrics["activeIncidents"]["value"] == 8
    assert metrics["avgResponseMinutes"]["value"] == 60


async def test_an_organization_without_history_has_no_average(
    make_client: ClientFactory,
) -> None:
    from auth_support import signed_up

    client = await make_client(ip="198.51.100.150")
    await signed_up(client, "empty")
    metrics = (await client.get(f"{PREFIX}/dashboard")).json()["metrics"]
    assert metrics["activeIncidents"] == {"value": 0, "deltaVsYesterday": 0}
    assert metrics["avgResponseMinutes"] == {"value": None, "deltaPctVsWeek": None}
    assert metrics["lastCritical"] == {"at": None}

"""Étape 3.4 (correction) : l'empreinte d'une credential n'est JAMAIS fournie par le client.

Règle commune à toutes les sources webhook, de démo ou réelles :

- une empreinte présente dans l'événement reçu est ignorée (supprimée), jamais crue ;
- l'empreinte est calculée côté serveur, à l'ingestion, avec le sel de l'organisation, AVANT
  tout stockage (fonction de base `webhook_protect_credential` : l'API ne lit jamais le sel) ;
- la valeur complète d'un secret n'est stockée nulle part : ni `raw_events`, ni les alertes, ni
  les incidents, ni les flux Redis. Il ne reste que le masque 4 + 4 et l'empreinte.
"""

import copy
import logging
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
import redis.asyncio as aioredis
from fastapi import FastAPI
from pipeline_support import run_agents
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from api_support import NOW, ClientFactory
from auth_support import PREFIX, csrf, signed_up
from clearsoc_queue.streams import STREAM_ALERTS_CLASSIFIED, STREAM_RAW_EVENTS
from clearsoc_shared.fingerprint import credential_fingerprint
from connectors_support import encode, signed_headers
from scripts.scenarios import load_scenario
from scripts.simulate import plan

pytestmark = pytest.mark.docker
Sessions = async_sessionmaker[AsyncSession]
SOURCES = f"{PREFIX}/sources"

KEY = "AKIAIOSFODNN7EXAMPLE"
MASKED = "AKIA••••MPLE"
# Même masque que KEY, valeur différente.
OTHER_KEY = "AKIAZZZZZZZZZZZZMPLE"
# Un secret dont le format n'est reconnu par aucun motif : seule la valeur exacte le trahit.
ODD_SECRET = "corp-7f3a9c1e5b2d48a6-deploy"
FORGED = "hmac-sha256:" + "ab" * 32
TABLES = (
    "raw_events",
    "alerts",
    "incidents",
    "incident_timeline",
    "incident_entities",
    "incident_alerts",
    "attacks",
    "incident_activity",
)


def _event(key: str, **extra: Any) -> dict[str, Any]:
    event: dict[str, Any] = {
        "class_uid": 2004,
        "category_uid": 2,
        "activity_id": 1,
        "severity_id": 5,
        "time": "2027-01-15T07:50:00Z",
        "message": f"Secret scanning alert : clé {key} exposée",
        "finding": {
            "title": f"Clé {key} exposée dans un commit public",
            "types": ["secret-exposed"],
            "credential_uid": key,
            "credential_fingerprint": FORGED,
        },
        "resource": {
            "type": "repository",
            "name": "acme/api",
            "uid": "R_1",
            "visibility": "public",
        },
        "metadata": {
            "service": "github",
            "product": "Secret scanning",
            "original_event_id": uuid.uuid4().hex,
        },
    }
    event.update(extra)
    return event


@pytest.fixture
async def demo_client(
    make_client: ClientFactory, make_app: Callable[..., FastAPI]
) -> httpx.AsyncClient:
    client = await make_client(app=make_app(demo_mode=True))
    await signed_up(client, "creds")
    return client


async def _source(client: httpx.AsyncClient, *, demo: bool) -> dict[str, Any]:
    body = {"service": "webhook", "name": "Source", "demo": demo}
    response = await client.post(SOURCES, json=body, headers=csrf(client))
    assert response.status_code == 201, response.text
    return dict(response.json())


async def _send(
    client: httpx.AsyncClient, created: dict[str, Any], payload: dict[str, Any], at: int = NOW
) -> httpx.Response:
    raw = encode(payload)
    return await client.post(
        created["webhook"]["ingestPath"],
        content=raw,
        headers=signed_headers(created["webhook"]["secret"], raw, at),
    )


async def _org_of(seed: Sessions, created: dict[str, Any]) -> uuid.UUID:
    async with seed() as session:
        return (
            await session.execute(
                text("SELECT organization_id FROM sources WHERE id = :id"),
                {"id": created["source"]["id"]},
            )
        ).scalar_one()


async def _salt(seed: Sessions, org: uuid.UUID) -> str:
    async with seed() as session:
        return (
            await session.execute(
                text("SELECT entity_salt FROM organizations WHERE id = :o"), {"o": org}
            )
        ).scalar_one()


async def _stored(seed: Sessions, created: dict[str, Any]) -> list[dict[str, Any]]:
    async with seed() as session:
        rows = await session.execute(
            text("SELECT payload, normalized FROM raw_events WHERE source_id = :id"),
            {"id": created["source"]["id"]},
        )
        return [{"payload": r.payload, "normalized": r.normalized} for r in rows]


async def _everything_stored(seed: Sessions, redis: aioredis.Redis, org: uuid.UUID) -> str:
    """Tout ce que ClearSOC a écrit pour l'organisation (base et flux), en une chaîne."""
    parts: list[str] = []
    async with seed() as session:
        for table in TABLES:
            rows = await session.execute(
                text(f"SELECT to_jsonb(t)::text FROM {table} t WHERE organization_id = :o"),
                {"o": org},
            )
            parts.extend(str(r[0]) for r in rows)
    for stream in (STREAM_RAW_EVENTS, STREAM_ALERTS_CLASSIFIED):
        parts.append(str(await redis.xrange(stream)))
    return "\n".join(parts)


# --- Une empreinte reçue est ignorée -------------------------------------------------------


@pytest.mark.parametrize("demo", [True, False])
async def test_a_forged_fingerprint_is_never_stored(
    demo: bool, demo_client: httpx.AsyncClient, seed_sessions: Sessions
) -> None:
    created = await _source(demo_client, demo=demo)
    event = _event(KEY)
    event["actor"] = {"credential_uid": KEY, "credential_fingerprint": FORGED}
    assert (await _send(demo_client, created, event)).status_code == 202
    [row] = await _stored(seed_sessions, created)
    assert FORGED not in str(row)


async def test_the_fingerprint_is_the_one_computed_with_the_organization_salt(
    demo_client: httpx.AsyncClient, seed_sessions: Sessions
) -> None:
    created = await _source(demo_client, demo=True)
    event = _event(KEY)
    event["actor"] = {"credential_uid": KEY}
    assert (await _send(demo_client, created, event)).status_code == 202
    org = await _org_of(seed_sessions, created)
    expected = credential_fingerprint(await _salt(seed_sessions, org), KEY)
    [row] = await _stored(seed_sessions, created)
    for holder in ("finding", "actor"):
        assert row["normalized"][holder]["credential_fingerprint"] == expected
        assert row["normalized"][holder]["credential_uid"] == MASKED
        assert row["payload"][holder]["credential_fingerprint"] == expected
        assert row["payload"][holder]["credential_uid"] == MASKED


async def test_a_fingerprint_without_a_credential_leaves_no_fingerprint(
    demo_client: httpx.AsyncClient, seed_sessions: Sessions
) -> None:
    created = await _source(demo_client, demo=True)
    event = _event(KEY)
    del event["finding"]["credential_uid"]
    assert (await _send(demo_client, created, event)).status_code == 202
    [row] = await _stored(seed_sessions, created)
    assert "credential_fingerprint" not in row["normalized"]["finding"]
    assert "credential_fingerprint" not in row["payload"]["finding"]


async def test_two_keys_with_the_same_mask_keep_different_fingerprints(
    demo_client: httpx.AsyncClient, seed_sessions: Sessions
) -> None:
    created = await _source(demo_client, demo=True)
    assert (await _send(demo_client, created, _event(KEY))).status_code == 202
    assert (await _send(demo_client, created, _event(OTHER_KEY), NOW + 1)).status_code == 202
    rows = await _stored(seed_sessions, created)
    findings = [r["normalized"]["finding"] for r in rows]
    assert {f["credential_uid"] for f in findings} == {MASKED}
    assert len({f["credential_fingerprint"] for f in findings}) == 2


async def test_an_already_masked_or_short_value_gets_no_fingerprint(
    demo_client: httpx.AsyncClient, seed_sessions: Sessions
) -> None:
    created = await _source(demo_client, demo=True)
    for index, value in enumerate((MASKED, "abc")):
        event = _event(KEY)
        event["finding"]["credential_uid"] = value
        assert (await _send(demo_client, created, event, NOW + index)).status_code == 202
    for row in await _stored(seed_sessions, created):
        assert "credential_fingerprint" not in row["normalized"]["finding"]


# --- Aucune valeur complète n'est stockée --------------------------------------------------


@pytest.mark.parametrize("demo", [True, False])
@pytest.mark.parametrize("secret", [KEY, ODD_SECRET])
async def test_the_full_value_is_stored_nowhere(
    demo: bool,
    secret: str,
    demo_client: httpx.AsyncClient,
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
) -> None:
    created = await _source(demo_client, demo=demo)
    event = _event(secret)
    # La valeur est aussi recopiée dans d'autres champs, et dans un champ inconnu de l'OCSF.
    event["actor"] = {"credential_uid": secret}
    payload = event if demo else {**event, "details": {"leaked": secret, "note": f"clé {secret}"}}
    assert (await _send(demo_client, created, payload)).status_code == 202
    await run_agents(agent_sessions, redis)

    everything = await _everything_stored(
        seed_sessions, redis, await _org_of(seed_sessions, created)
    )
    assert "raw_events" not in everything or secret not in everything
    assert secret not in everything
    assert everything.count("\n") >= 1
    if demo:
        assert secret[:4] + "••••" + secret[-4:] in everything


async def test_the_full_value_is_not_in_the_logs_either(
    demo_client: httpx.AsyncClient, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    created = await _source(demo_client, demo=True)
    assert (await _send(demo_client, created, _event(ODD_SECRET))).status_code == 202
    assert ODD_SECRET not in caplog.text


# --- Aucune corrélation par une empreinte forgée -------------------------------------------


async def _post_exposed_key_scenario(
    client: httpx.AsyncClient, seed: Sessions, *, second_key: str, forged: str | None
) -> uuid.UUID:
    """`exposed-key` envoyé comme un vrai expéditeur : valeurs complètes, aucune empreinte.

    La seconde clé (celle de l'utilisation, côté AWS) peut être différente, avec une empreinte
    forgée égale à celle que la première recevra du serveur.
    """
    scenario = load_scenario("exposed-key", protect=False)
    steps = plan(scenario, now=datetime.fromtimestamp(NOW, UTC), speed=1)
    created = await _source(client, demo=True)
    org = await _org_of(seed, created)
    for index, step in enumerate(steps):
        payload = copy.deepcopy(step.payload)
        actor = payload.get("actor")
        if isinstance(actor, dict) and actor.get("credential_uid"):
            actor["credential_uid"] = second_key
            if forged is not None:
                actor["credential_fingerprint"] = forged
        assert (await _send(client, created, payload, NOW + index)).status_code == 202
    return org


async def test_the_same_key_still_gives_a_single_critical_incident(
    demo_client: httpx.AsyncClient,
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
) -> None:
    org = await _post_exposed_key_scenario(
        demo_client, seed_sessions, second_key="AKIAIOSFODNN7EXAMPLE", forged=None
    )
    await run_agents(agent_sessions, redis)
    async with seed_sessions() as session:
        rows = list(
            await session.execute(
                text("SELECT severity FROM incidents WHERE organization_id = :o"), {"o": org}
            )
        )
    assert [r.severity for r in rows] == ["critical"]


async def test_a_forged_fingerprint_does_not_correlate_two_different_keys(
    demo_client: httpx.AsyncClient,
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
) -> None:
    # Même masque, valeurs différentes : l'attaquant fournit l'empreinte de la première clé
    # (en la calculant avec un sel qu'il n'a pas, ici celui de l'organisation lu par le test).
    org_probe = await _source(demo_client, demo=True)
    salt = await _salt(seed_sessions, await _org_of(seed_sessions, org_probe))
    forged = credential_fingerprint(salt, "AKIAIOSFODNN7EXAMPLE")

    org = await _post_exposed_key_scenario(
        demo_client, seed_sessions, second_key=OTHER_KEY, forged=forged
    )
    await run_agents(agent_sessions, redis)
    async with seed_sessions() as session:
        rows = list(
            await session.execute(
                text("SELECT id FROM incidents WHERE organization_id = :o"), {"o": org}
            )
        )
    assert len(rows) == 2  # deux clés, deux incidents : l'empreinte forgée n'a rien relié

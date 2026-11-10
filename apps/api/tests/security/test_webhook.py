"""Sécurité du webhook `POST /api/v1/ingest/webhook/{source_id}` (spec section 11).

Écrits AVANT le code qu'ils vérifient. Surface la plus exposée de l'API : pas de JWT, une
URL publique, des données hostiles. Chaque test passe par la vraie pile HTTP (client ASGI),
le vrai Postgres (rôle applicatif, RLS) et le vrai Redis.

Ordre de traitement attendu, du moins cher au plus cher :
limite de débit → Content-Type → taille du body (lu en streaming) → signature
(toujours un HMAC, même pour une source inconnue) → anti-rejeu → contenu JSON → ingest().
"""

import asyncio
import json
import logging
import uuid
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest
import redis.asyncio as aioredis
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from api_support import CLIENT_IP, NOW, ClientFactory, SourceFactory, WebhookSource
from clearsoc_api.security.ratelimit import RateLimitRule
from clearsoc_connectors.webhook import rotate_webhook_secret
from clearsoc_db.models import RawEvent, Source
from clearsoc_db.repositories.sources import set_source_enabled
from clearsoc_db.tenancy import tenant_session
from clearsoc_shared.crypto import CredentialCipher
from clearsoc_shared.ocsf import MAX_DEPTH, MAX_KEYS
from connectors_support import (
    SIGNATURE_HEADER,
    TIMESTAMP_HEADER,
    create_organization,
    encode,
    sign,
    signed_headers,
)

pytestmark = pytest.mark.docker

MAX_BODY = 256 * 1024
PAYLOAD = {"alert": "CPU élevé", "host": "api-prod-1", "client": {"ip": "198.51.100.23"}}
UNAUTHORIZED_BODY = {"error": "unauthorized"}


async def post(
    client: httpx.AsyncClient,
    source: WebhookSource,
    payload: Any = PAYLOAD,
    *,
    body: bytes | None = None,
    timestamp: int | str = NOW,
    secret: str | None = None,
    headers: dict[str, str] | None = None,
    url: str | None = None,
) -> httpx.Response:
    """Requête correctement signée, sauf ce que le test remplace."""
    raw = encode(payload) if body is None else body
    final = signed_headers(secret or source.secret, raw, timestamp)
    final.update(headers or {})
    return await client.post(url or source.url, content=raw, headers=final)


def assert_unauthorized(response: httpx.Response) -> None:
    assert response.status_code == 401, response.text
    assert response.json() == UNAUTHORIZED_BODY


async def raw_event_count(
    sessions: async_sessionmaker[AsyncSession], organization_id: uuid.UUID
) -> int:
    async with tenant_session(sessions, organization_id) as session:
        return (await session.execute(select(func.count()).select_from(RawEvent))).scalar_one()


class CountingBody:
    """Body envoyé en transfert chunked (sans Content-Length), qui compte ce qui a été lu."""

    def __init__(self, total: int, chunk: int = 16 * 1024) -> None:
        self.total = total
        self.chunk = chunk
        self.sent = 0

    async def __aiter__(self) -> AsyncIterator[bytes]:
        while self.sent < self.total:
            size = min(self.chunk, self.total - self.sent)
            self.sent += size
            yield b" " * size


# =============================================================================
# Succès
# =============================================================================


async def test_valid_request_is_accepted_with_a_minimal_response(
    client: httpx.AsyncClient,
    source: WebhookSource,
    agent_sessions: async_sessionmaker[AsyncSession],
    redis: aioredis.Redis,
) -> None:
    response = await post(client, source)

    assert response.status_code == 202, response.text
    body = response.json()
    assert set(body) == {"id"}
    event_id = uuid.UUID(body["id"])
    # Rien sur la source : ni nom, ni organisation, ni service.
    assert str(source.organization_id) not in response.text
    assert str(source.source_id) not in response.text
    assert not any(h.lower().startswith("x-clearsoc") for h in response.headers)

    async with tenant_session(agent_sessions, source.organization_id) as session:
        row = (await session.execute(select(RawEvent))).scalar_one()
    assert row.id == event_id
    assert row.source_id == source.source_id
    assert row.payload == PAYLOAD
    assert row.normalized["metadata"]["service"] == "webhook"
    assert row.origin == "live"

    entries = await redis.xrange("raw_events")
    assert [fields for _, fields in entries] == [
        {
            "schema_version": "1",
            "organization_id": str(source.organization_id),
            "raw_event_id": str(event_id),
        }
    ]


# =============================================================================
# Signature
# =============================================================================


async def test_missing_signature_is_rejected(
    client: httpx.AsyncClient, source: WebhookSource
) -> None:
    raw = encode(PAYLOAD)
    response = await client.post(
        source.url,
        content=raw,
        headers={"Content-Type": "application/json", TIMESTAMP_HEADER: str(NOW)},
    )
    assert_unauthorized(response)


async def test_missing_timestamp_is_rejected(
    client: httpx.AsyncClient, source: WebhookSource
) -> None:
    raw = encode(PAYLOAD)
    response = await client.post(
        source.url,
        content=raw,
        headers={
            "Content-Type": "application/json",
            SIGNATURE_HEADER: sign(source.secret, str(NOW), raw),
        },
    )
    assert_unauthorized(response)


async def test_signature_with_another_secret_is_rejected(
    client: httpx.AsyncClient, source: WebhookSource
) -> None:
    assert_unauthorized(await post(client, source, secret="whsec_not-the-right-secret"))


async def test_tampered_body_is_rejected(client: httpx.AsyncClient, source: WebhookSource) -> None:
    raw = encode(PAYLOAD)
    headers = signed_headers(source.secret, raw, NOW)
    tampered = raw.replace(b"api-prod-1", b"api-prod-2")
    assert_unauthorized(await client.post(source.url, content=tampered, headers=headers))


async def test_signature_covers_the_timestamp(
    client: httpx.AsyncClient, source: WebhookSource
) -> None:
    """Une signature valide recollée sur un autre timestamp (dans la fenêtre) est refusée."""
    raw = encode(PAYLOAD)
    headers = signed_headers(source.secret, raw, NOW - 10)
    headers[TIMESTAMP_HEADER] = str(NOW)
    assert_unauthorized(await client.post(source.url, content=raw, headers=headers))


@pytest.mark.parametrize(
    "mangle",
    [
        pytest.param(lambda s: s.upper().replace("V1=", "v1="), id="hex-majuscules"),
        pytest.param(lambda s: s[:-1], id="63-caracteres"),
        pytest.param(lambda s: s + "0", id="65-caracteres"),
        pytest.param(lambda s: s.replace("v1=", "v2="), id="version-inconnue"),
        pytest.param(lambda s: s.replace("v1=", "sha256="), id="prefixe-sha256"),
        pytest.param(lambda s: s.removeprefix("v1="), id="sans-version"),
        pytest.param(lambda s: s + "," + s, id="deux-signatures-dans-un-en-tete"),
        pytest.param(lambda s: s.replace("v1=", "v1 = "), id="espaces"),
        pytest.param(lambda s: "", id="vide"),
    ],
)
async def test_malformed_signature_header_is_rejected(
    client: httpx.AsyncClient, source: WebhookSource, mangle: Any
) -> None:
    raw = encode(PAYLOAD)
    headers = signed_headers(source.secret, raw, NOW)
    headers[SIGNATURE_HEADER] = mangle(headers[SIGNATURE_HEADER])
    assert_unauthorized(await client.post(source.url, content=raw, headers=headers))


@pytest.mark.parametrize(
    "timestamp",
    [
        pytest.param(f"+{NOW}", id="signe-plus"),
        pytest.param(f"{NOW}.0", id="decimal"),
        pytest.param("1.8e9", id="notation-scientifique"),
        pytest.param(f"0x{NOW:x}", id="hexadecimal"),
        pytest.param("".join(chr(0x0660 + int(d)) for d in str(NOW)), id="chiffres-arabes"),
        pytest.param(f"{NOW}000", id="millisecondes"),
        pytest.param("", id="vide"),
        pytest.param("-1", id="negatif"),
    ],
)
async def test_non_numeric_timestamp_is_rejected(
    client: httpx.AsyncClient, source: WebhookSource, timestamp: str
) -> None:
    """Le timestamp est signé tel quel : seul son format peut expliquer le refus."""
    raw = encode(PAYLOAD)
    response = await client.post(
        source.url,
        content=raw,
        headers={
            "Content-Type": "application/json",
            # En octets : httpx refuse un en-tête non ASCII en str, un client hostile non.
            TIMESTAMP_HEADER: timestamp.encode(),
            SIGNATURE_HEADER: sign(source.secret, timestamp, raw),
        },
    )
    assert_unauthorized(response)


@pytest.mark.parametrize("header", [SIGNATURE_HEADER, TIMESTAMP_HEADER])
async def test_duplicated_header_is_rejected(
    client: httpx.AsyncClient, source: WebhookSource, header: str
) -> None:
    """Deux exemplaires du même en-tête, même identiques et valides : refus."""
    raw = encode(PAYLOAD)
    headers = signed_headers(source.secret, raw, NOW)
    pairs = [*headers.items(), (header, headers[header])]
    assert_unauthorized(await client.post(source.url, content=raw, headers=pairs))


@pytest.mark.parametrize(
    ("offset", "accepted"),
    [(-300, True), (300, True), (-301, False), (301, False), (-86_400, False)],
)
async def test_timestamp_window_is_five_minutes_either_way(
    client: httpx.AsyncClient, source: WebhookSource, offset: int, accepted: bool
) -> None:
    response = await post(client, source, timestamp=NOW + offset)
    if accepted:
        assert response.status_code == 202, response.text
    else:
        assert_unauthorized(response)


async def test_unknown_source_is_rejected(client: httpx.AsyncClient, source: WebhookSource) -> None:
    url = f"/api/v1/ingest/webhook/{uuid.uuid4()}"
    assert_unauthorized(await post(client, source, url=url))


@pytest.mark.parametrize("source_id", ["not-a-uuid", "0", "%27%20OR%201%3D1--", "a" * 200])
async def test_malformed_source_id_is_rejected_like_an_unknown_source(
    client: httpx.AsyncClient, source: WebhookSource, source_id: str
) -> None:
    """Pas de 404 ni de 422 : un identifiant mal formé ne doit rien révéler non plus."""
    assert_unauthorized(await post(client, source, url=f"/api/v1/ingest/webhook/{source_id}"))


async def test_disabled_source_is_rejected(
    client: httpx.AsyncClient,
    source: WebhookSource,
    seed_sessions: async_sessionmaker[AsyncSession],
) -> None:
    await set_source_enabled(seed_sessions, source.organization_id, source.source_id, False)
    assert_unauthorized(await post(client, source))


async def test_non_webhook_source_is_rejected(
    client: httpx.AsyncClient,
    source: WebhookSource,
    seed_sessions: async_sessionmaker[AsyncSession],
) -> None:
    """L'id d'une source GitHub ou AWS n'ouvre pas le webhook."""
    other_id = uuid.uuid4()
    async with tenant_session(seed_sessions, source.organization_id) as session:
        session.add(
            Source(
                id=other_id,
                organization_id=source.organization_id,
                service="github",
                name="acme-corp",
                account="acme-corp",
            )
        )
    url = f"/api/v1/ingest/webhook/{other_id}"
    assert_unauthorized(await post(client, source, url=url))


async def test_every_rejection_is_byte_for_byte_identical(
    client: httpx.AsyncClient,
    source: WebhookSource,
    make_source: SourceFactory,
    seed_sessions: async_sessionmaker[AsyncSession],
) -> None:
    """Statut, en-têtes et corps : rien ne permet de savoir quelle vérification a échoué."""
    disabled = await make_source()
    await set_source_enabled(seed_sessions, disabled.organization_id, disabled.source_id, False)
    raw = encode(PAYLOAD)
    replayed = signed_headers(source.secret, raw, NOW)
    assert (await client.post(source.url, content=raw, headers=replayed)).status_code == 202

    duplicated = signed_headers(source.secret, encode({"n": 2}), NOW)
    responses = {
        "source inconnue": await post(client, source, url=f"/api/v1/ingest/webhook/{uuid.uuid4()}"),
        "id mal formé": await post(client, source, url="/api/v1/ingest/webhook/nope"),
        "source désactivée": await post(client, disabled),
        "mauvaise signature": await post(client, source, secret="whsec_wrong"),
        "timestamp périmé": await post(client, source, timestamp=NOW - 3600),
        "timestamp dans le futur": await post(client, source, timestamp=NOW + 3600),
        "timestamp mal formé": await post(client, source, timestamp="abc"),
        "signature absente": await client.post(
            source.url,
            content=raw,
            headers={"Content-Type": "application/json", TIMESTAMP_HEADER: str(NOW)},
        ),
        "en-tête dupliqué": await client.post(
            source.url,
            content=encode({"n": 2}),
            headers=[*duplicated.items(), (SIGNATURE_HEADER, duplicated[SIGNATURE_HEADER])],
        ),
        "rejeu": await client.post(source.url, content=raw, headers=replayed),
    }

    reference = responses["mauvaise signature"]
    assert_unauthorized(reference)
    for case, response in responses.items():
        assert response.status_code == reference.status_code, case
        assert response.content == reference.content, case
        assert sorted(response.headers.multi_items()) == sorted(reference.headers.multi_items()), (
            case
        )


async def test_secret_of_another_organization_does_not_open_the_source(
    client: httpx.AsyncClient, make_source: SourceFactory
) -> None:
    """Accès inter-organisations : le secret de B, valide chez B, n'ouvre pas la source de A."""
    source_a = await make_source()
    source_b = await make_source()
    assert_unauthorized(await post(client, source_a, secret=source_b.secret))


# =============================================================================
# Anti-rejeu
# =============================================================================


async def test_replayed_request_is_rejected(
    client: httpx.AsyncClient,
    source: WebhookSource,
    agent_sessions: async_sessionmaker[AsyncSession],
) -> None:
    raw = encode(PAYLOAD)
    headers = signed_headers(source.secret, raw, NOW)
    first = await client.post(source.url, content=raw, headers=headers)
    second = await client.post(source.url, content=raw, headers=headers)

    assert first.status_code == 202
    assert_unauthorized(second)
    assert await raw_event_count(agent_sessions, source.organization_id) == 1


async def test_replay_key_is_prefixed_by_source_and_has_a_ttl(
    client: httpx.AsyncClient, source: WebhookSource, redis: aioredis.Redis
) -> None:
    raw = encode(PAYLOAD)
    signature = sign(source.secret, str(NOW), raw).removeprefix("v1=")
    assert (await post(client, source)).status_code == 202

    keys = await redis.keys("webhook:replay:*")
    assert keys == [f"webhook:replay:{source.source_id}:{signature}"]
    ttl = await redis.ttl(keys[0])
    assert 0 < ttl <= 600


async def test_replay_key_is_never_written_for_an_invalid_signature(
    client: httpx.AsyncClient, source: WebhookSource, redis: aioredis.Redis
) -> None:
    """Sinon n'importe qui remplirait Redis avec des signatures bidon."""
    for n in range(5):
        response = await post(client, source, {"n": n}, secret="whsec_attacker")
        assert_unauthorized(response)
    assert_unauthorized(await post(client, source, timestamp=NOW - 3600))
    assert_unauthorized(await post(client, source, url=f"/api/v1/ingest/webhook/{uuid.uuid4()}"))

    assert await redis.keys("webhook:replay:*") == []


# =============================================================================
# Entrée : taille, Content-Type, encodage, structure JSON
# =============================================================================


async def test_body_over_256_kib_is_rejected(
    client: httpx.AsyncClient, source: WebhookSource
) -> None:
    raw = b'{"blob":"' + b"x" * MAX_BODY + b'"}'
    response = await post(client, source, body=raw)
    assert response.status_code == 413


async def test_body_of_exactly_256_kib_is_accepted(
    client: httpx.AsyncClient, source: WebhookSource
) -> None:
    prefix, suffix = b'{"blob":"', b'"}'
    raw = prefix + b"x" * (MAX_BODY - len(prefix) - len(suffix)) + suffix
    assert len(raw) == MAX_BODY
    response = await post(client, source, body=raw)
    assert response.status_code == 202, response.text


async def test_chunked_body_without_content_length_is_cut_while_streaming(
    client: httpx.AsyncClient, source: WebhookSource
) -> None:
    """Pas de Content-Length : la limite est appliquée pendant la lecture, sans tout lire."""
    body = CountingBody(total=10 * 1024 * 1024)
    response = await client.post(
        source.url,
        content=body,
        headers={
            "Content-Type": "application/json",
            TIMESTAMP_HEADER: str(NOW),
            SIGNATURE_HEADER: "v1=" + "0" * 64,
        },
    )
    assert response.status_code == 413
    assert "content-length" not in {k.lower() for k in response.request.headers}
    assert body.sent <= MAX_BODY + 2 * body.chunk


async def test_declared_oversized_content_length_is_rejected_before_reading(
    client: httpx.AsyncClient, source: WebhookSource
) -> None:
    body = CountingBody(total=MAX_BODY + 1)
    response = await client.post(
        source.url,
        content=body,
        headers={
            "Content-Type": "application/json",
            "Content-Length": str(MAX_BODY + 1),
            TIMESTAMP_HEADER: str(NOW),
            SIGNATURE_HEADER: "v1=" + "0" * 64,
        },
    )
    assert response.status_code == 413
    assert body.sent == 0


@pytest.mark.parametrize(
    "content_type",
    [
        "application/json",
        "application/json; charset=utf-8",
        "Application/JSON; Charset=UTF-8",
        "application/json;charset=utf-8",
    ],
)
async def test_json_content_types_are_accepted(
    client: httpx.AsyncClient, source: WebhookSource, content_type: str
) -> None:
    response = await post(client, source, headers={"Content-Type": content_type})
    assert response.status_code == 202, response.text


@pytest.mark.parametrize(
    "content_type",
    [
        None,
        "",
        "text/plain",
        "application/x-www-form-urlencoded",
        "multipart/form-data; boundary=x",
        "application/jsonp",
        "application/json-patch+json",
        "application/json; charset=iso-8859-1",
        "application/json; charset=utf-16",
        "application/json; charset=utf-8; boundary=x",
        "application/json, text/plain",
        "text/json",
    ],
)
async def test_other_content_types_are_rejected(
    client: httpx.AsyncClient, source: WebhookSource, content_type: str | None
) -> None:
    raw = encode(PAYLOAD)
    headers = signed_headers(source.secret, raw, NOW)
    if content_type is None:
        del headers["Content-Type"]
    else:
        headers["Content-Type"] = content_type
    response = await client.post(source.url, content=raw, headers=headers)
    assert response.status_code == 415


async def test_duplicated_content_type_is_rejected(
    client: httpx.AsyncClient, source: WebhookSource
) -> None:
    raw = encode(PAYLOAD)
    headers = signed_headers(source.secret, raw, NOW)
    pairs = [*headers.items(), ("Content-Type", "application/json")]
    response = await client.post(source.url, content=raw, headers=pairs)
    assert response.status_code == 415


@pytest.mark.parametrize(
    "raw",
    [
        pytest.param(b'{"alert":"\xff\xfe"}', id="octets-invalides"),
        pytest.param(b'{"alert":"caf\xe9"}', id="latin-1"),
        pytest.param(b'{"alert":"\xed\xa0\x80"}', id="demi-surrogate-encode"),
        pytest.param(b"\xef\xbb\xbf" + encode(PAYLOAD), id="bom-utf8"),
        pytest.param(json.dumps(PAYLOAD).encode("utf-16"), id="utf-16"),
    ],
)
async def test_body_that_is_not_strict_utf8_is_rejected(
    client: httpx.AsyncClient, source: WebhookSource, raw: bytes
) -> None:
    response = await post(client, source, body=raw)
    assert response.status_code == 400


@pytest.mark.parametrize(
    "raw",
    [
        pytest.param(b"[]", id="tableau"),
        pytest.param(b'"texte"', id="chaine"),
        pytest.param(b"42", id="nombre"),
        pytest.param(b"null", id="null"),
        pytest.param(b"true", id="booleen"),
        pytest.param(b"", id="vide"),
        pytest.param(b"{", id="json-invalide"),
        pytest.param(b'{"a":1}{"b":2}', id="deux-objets"),
        pytest.param(b'{"a":NaN}', id="nan"),
        pytest.param(b'{"a":Infinity}', id="infini"),
        pytest.param(b'{"a":1,"a":2}', id="cle-dupliquee"),
        pytest.param(b'{"a":"\\u0000"}', id="caractere-nul"),
        pytest.param(b'{"\\u0000":1}', id="cle-nul"),
        pytest.param(b'{"a":"\\ud800"}', id="surrogate-isole"),
    ],
)
async def test_body_that_is_not_a_clean_json_object_is_rejected(
    client: httpx.AsyncClient, source: WebhookSource, raw: bytes
) -> None:
    response = await post(client, source, body=raw)
    assert response.status_code == 400


async def test_json_deeper_than_ocsf_bound_is_rejected(
    client: httpx.AsyncClient, source: WebhookSource
) -> None:
    nested: dict[str, Any] = {"leaf": 1}
    for _ in range(MAX_DEPTH):
        nested = {"n": nested}
    response = await post(client, source, nested)
    assert response.status_code == 400


async def test_json_at_ocsf_depth_bound_is_accepted(
    client: httpx.AsyncClient, source: WebhookSource
) -> None:
    nested: dict[str, Any] = {"leaf": 1}
    for _ in range(MAX_DEPTH - 2):
        nested = {"n": nested}
    response = await post(client, source, nested)
    assert response.status_code == 202, response.text


async def test_pathologically_deep_json_is_rejected_cleanly(
    client: httpx.AsyncClient, source: WebhookSource
) -> None:
    """100 000 niveaux d'imbrication : un 400, pas une RecursionError ni un 500."""
    raw = b'{"a":' + b"[" * 100_000 + b"]" * 100_000 + b"}"
    response = await post(client, source, body=raw)
    assert response.status_code == 400


async def test_object_with_too_many_keys_is_rejected(
    client: httpx.AsyncClient, source: WebhookSource
) -> None:
    response = await post(client, source, {f"k{i}": i for i in range(MAX_KEYS + 1)})
    assert response.status_code == 400


async def test_object_at_key_bound_is_accepted(
    client: httpx.AsyncClient, source: WebhookSource
) -> None:
    response = await post(client, source, {f"k{i}": i for i in range(MAX_KEYS)})
    assert response.status_code == 202, response.text


async def test_rejected_payload_writes_nothing(
    client: httpx.AsyncClient,
    source: WebhookSource,
    agent_sessions: async_sessionmaker[AsyncSession],
    redis: aioredis.Redis,
) -> None:
    for raw in (b"[]", b'{"a":"\\u0000"}', b"{"):
        assert (await post(client, source, body=raw)).status_code == 400
    assert await raw_event_count(agent_sessions, source.organization_id) == 0
    assert await redis.xlen("raw_events") == 0


# =============================================================================
# Limite de débit (par IP et par source), avant tout calcul
# =============================================================================


async def test_rate_limit_per_ip(
    make_client: ClientFactory, make_app: Any, make_source: SourceFactory
) -> None:
    app = make_app(ip_limit=_rule(3))
    attacker = await make_client("198.51.100.66", app)
    other = await make_client("192.0.2.10", app)
    sources = [await make_source() for _ in range(4)]

    statuses = [(await post(attacker, s, {"i": i})).status_code for i, s in enumerate(sources)]
    assert statuses == [202, 202, 202, 429]
    # Une autre IP n'est pas pénalisée.
    assert (await post(other, sources[0], {"i": 99})).status_code == 202


async def test_rate_limit_per_source(
    make_client: ClientFactory, make_app: Any, source: WebhookSource
) -> None:
    app = make_app(source_limit=_rule(3))
    clients = [await make_client(f"192.0.2.{n}", app) for n in range(1, 5)]

    statuses = [(await post(c, source, {"i": i})).status_code for i, c in enumerate(clients)]
    assert statuses == [202, 202, 202, 429]


async def test_rate_limited_response_says_when_to_retry(
    make_client: ClientFactory, make_app: Any, source: WebhookSource
) -> None:
    attacker = await make_client(app=make_app(ip_limit=_rule(1)))
    await post(attacker, source, {"i": 1})
    response = await post(attacker, source, {"i": 2})
    assert response.status_code == 429
    assert response.json() == {"error": "rate_limited"}
    assert 1 <= int(response.headers["Retry-After"]) <= 60


async def test_rate_limit_applies_before_reading_the_body(
    make_client: ClientFactory, make_app: Any, source: WebhookSource
) -> None:
    """Rien n'est lu, donc aucun HMAC calculé : un flot de requêtes ne coûte pas de CPU."""
    attacker = await make_client(app=make_app(ip_limit=_rule(1)))
    await post(attacker, source, {"i": 1})

    body = CountingBody(total=64 * 1024)
    response = await attacker.post(
        source.url,
        content=body,
        headers={
            "Content-Type": "application/json",
            TIMESTAMP_HEADER: str(NOW),
            SIGNATURE_HEADER: "v1=" + "0" * 64,
        },
    )
    assert response.status_code == 429
    assert body.sent == 0


async def test_rate_limit_counts_unknown_sources_like_known_ones(
    make_client: ClientFactory, make_app: Any, source: WebhookSource
) -> None:
    """La limite par source ne révèle pas qu'une source existe : même 429 pour un id inventé."""
    app = make_app(source_limit=_rule(1))
    known = await make_client("192.0.2.1", app)
    unknown = await make_client("192.0.2.2", app)
    ghost = f"/api/v1/ingest/webhook/{uuid.uuid4()}"

    await post(known, source, {"i": 1})
    await post(unknown, source, {"i": 1}, url=ghost)
    limited_known = await post(known, source, {"i": 2})
    limited_ghost = await post(unknown, source, {"i": 2}, url=ghost)

    assert limited_known.status_code == limited_ghost.status_code == 429
    assert limited_known.content == limited_ghost.content


async def test_rate_limit_does_not_depend_on_the_signature(
    make_client: ClientFactory, make_app: Any, source: WebhookSource
) -> None:
    """Les requêtes refusées comptent aussi : sinon deviner un secret serait gratuit."""
    attacker = await make_client(app=make_app(ip_limit=_rule(3)))
    for n in range(3):
        assert_unauthorized(await post(attacker, source, {"n": n}, secret="whsec_guess"))
    assert (await post(attacker, source, {"n": 9})).status_code == 429


async def test_rate_limit_is_identical_for_every_kind_of_source_id(
    make_client: ClientFactory,
    make_app: Any,
    make_source: SourceFactory,
    seed_sessions: async_sessionmaker[AsyncSession],
) -> None:
    """Connue, inventée, désactivée, mal formée : le 429 tombe à la même requête, et il est
    identique octet pour octet (statut, en-têtes dont Retry-After, corps). Rien dans la limite
    par source ne dit si la source existe."""
    app = make_app(source_limit=_rule(3))
    known = await make_source()
    disabled = await make_source()
    await set_source_enabled(seed_sessions, disabled.organization_id, disabled.source_id, False)
    urls = {
        "connue": known.url,
        "inventée": f"/api/v1/ingest/webhook/{uuid.uuid4()}",
        "désactivée": disabled.url,
        "mal formée": "/api/v1/ingest/webhook/pas-un-uuid",
    }

    limited: dict[str, httpx.Response] = {}
    for n, (kind, url) in enumerate(urls.items()):
        # Une IP par cible : seule la limite par source joue.
        client = await make_client(f"192.0.2.{n + 1}", app)
        statuses = []
        for i in range(4):
            response = await post(client, known, {"i": i}, url=url)
            statuses.append(response.status_code)
        assert statuses[3] == 429, (kind, statuses)
        assert 429 not in statuses[:3], (kind, statuses)
        limited[kind] = response

    reference = limited["connue"]
    for kind, response in limited.items():
        assert response.status_code == reference.status_code, kind
        assert response.headers.multi_items() == reference.headers.multi_items(), kind
        assert response.content == reference.content, kind


async def test_rate_limit_keys_always_expire(
    make_client: ClientFactory, make_app: Any, source: WebhookSource, redis: aioredis.Redis
) -> None:
    """Un flot d'identifiants inventés ne crée que des clés qui expirent d'elles-mêmes, au plus
    tard à la fin de la fenêtre : impossible de gonfler la mémoire de Redis durablement."""
    app = make_app(ip_limit=_rule(1_000), source_limit=_rule(2))
    attackers = [await make_client(f"198.51.100.{n}", app) for n in range(1, 6)]
    for n in range(200):
        attacker = attackers[n % len(attackers)]
        await post(attacker, source, {"n": n}, url=f"/api/v1/ingest/webhook/{uuid.uuid4()}")
    await post(attackers[0], source, {"n": "malformé"}, url="/api/v1/ingest/webhook/xyz")
    for n in range(3):  # source réelle, jusqu'au 429
        await post(attackers[1], source, {"n": f"réel-{n}"})

    keys = [key async for key in redis.scan_iter("*")]
    rate_keys = [k for k in keys if k.startswith("ratelimit:")]
    assert len(rate_keys) == 200 + 1 + 1 + len(attackers)
    for key in keys:
        if key == "raw_events":
            continue  # le flux, borné par MAXLEN, pas par une expiration
        ttl = await redis.pttl(key)
        assert 0 < ttl <= 600_000, (key, ttl)  # anti-rejeu : 10 min ; débit : la fenêtre
        if key.startswith("ratelimit:"):
            assert ttl <= 60_000, (key, ttl)


async def test_rate_limit_keys_disappear_after_the_window(
    make_client: ClientFactory, make_app: Any, source: WebhookSource, redis: aioredis.Redis
) -> None:
    window = RateLimitRule(limit=100, window_seconds=1)
    attacker = await make_client(app=make_app(ip_limit=window, source_limit=window))
    for n in range(20):
        await post(attacker, source, {"n": n}, url=f"/api/v1/ingest/webhook/{uuid.uuid4()}")
    assert [k async for k in redis.scan_iter("ratelimit:*")]

    await asyncio.sleep(1.3)
    assert [k async for k in redis.scan_iter("ratelimit:*")] == []


async def test_refused_request_creates_no_rate_limit_key(
    make_client: ClientFactory, make_app: Any, source: WebhookSource, redis: aioredis.Redis
) -> None:
    """Une IP déjà bloquée n'ajoute plus rien : ni compteur pour l'id inventé, ni entrée."""
    attacker = await make_client(app=make_app(ip_limit=_rule(1)))
    await post(attacker, source, {"n": 1})
    ghost = uuid.uuid4()
    response = await post(attacker, source, {"n": 2}, url=f"/api/v1/ingest/webhook/{ghost}")

    assert response.status_code == 429
    assert not await redis.exists(f"ratelimit:webhook:source:{ghost}")
    assert await redis.zcard(f"ratelimit:webhook:ip:{CLIENT_IP}") == 1


def _rule(limit: int) -> Any:
    return RateLimitRule(limit=limit, window_seconds=60)


# =============================================================================
# Isolation : l'organisation vient de la source, jamais du corps
# =============================================================================


async def test_organization_in_the_body_is_ignored(
    client: httpx.AsyncClient,
    make_source: SourceFactory,
    api_sessions: async_sessionmaker[AsyncSession],
    agent_sessions: async_sessionmaker[AsyncSession],
    redis: aioredis.Redis,
) -> None:
    source_a = await make_source()
    org_b = await create_organization(api_sessions, "Victime")
    hostile = {
        "organization_id": str(org_b),
        "organizationId": str(org_b),
        "source_id": str(uuid.uuid4()),
        "metadata": {"organization_id": str(org_b)},
    }

    response = await post(client, source_a, hostile)

    assert response.status_code == 202, response.text
    assert await raw_event_count(agent_sessions, org_b) == 0
    async with tenant_session(agent_sessions, source_a.organization_id) as session:
        row = (await session.execute(select(RawEvent))).scalar_one()
    assert row.organization_id == source_a.organization_id
    assert row.source_id == source_a.source_id
    # Le brut est gardé tel quel, mais rien n'en est interprété comme une organisation.
    assert row.payload == hostile
    [(_, fields)] = await redis.xrange("raw_events")
    assert fields["organization_id"] == str(source_a.organization_id)


# =============================================================================
# Secret : génération, stockage chiffré, rotation
# =============================================================================


async def test_secret_has_at_least_32_random_bytes(make_source: SourceFactory) -> None:
    import base64

    secrets = {(await make_source()).secret for _ in range(3)}
    assert len(secrets) == 3
    for secret in secrets:
        assert secret.startswith("whsec_")
        encoded = secret.removeprefix("whsec_")
        decoded = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        assert len(decoded) >= 32


async def test_secret_is_stored_encrypted_in_a_versioned_object(
    source: WebhookSource,
    agent_sessions: async_sessionmaker[AsyncSession],
    cipher: CredentialCipher,
) -> None:
    async with tenant_session(agent_sessions, source.organization_id) as session:
        row = await session.get(Source, source.source_id)
    assert row is not None
    assert row.service == "webhook"
    assert row.credentials_encrypted is not None
    assert source.secret.encode() not in row.credentials_encrypted
    assert source.secret.removeprefix("whsec_").encode() not in row.credentials_encrypted
    assert cipher.decrypt_credentials(row.credentials_encrypted) == {
        "v": 1,
        "read": {"hmac_secret": source.secret},
    }


async def test_revealed_secret_does_not_leak_through_repr_or_str(
    api_sessions: async_sessionmaker[AsyncSession], cipher: CredentialCipher
) -> None:
    from clearsoc_connectors.webhook import create_webhook_source

    org = await create_organization(api_sessions)
    created = await create_webhook_source(api_sessions, cipher, org, name="Grafana")
    value = created.secret.reveal()
    for text in (repr(created), str(created), repr(created.secret), str(created.secret)):
        assert value not in text
        assert value.removeprefix("whsec_") not in text


async def test_rotation_refuses_the_old_secret_immediately(
    client: httpx.AsyncClient,
    source: WebhookSource,
    api_sessions: async_sessionmaker[AsyncSession],
    cipher: CredentialCipher,
) -> None:
    assert (await post(client, source, {"n": 1})).status_code == 202

    new_secret = (
        await rotate_webhook_secret(api_sessions, cipher, source.organization_id, source.source_id)
    ).reveal()

    assert new_secret != source.secret
    assert_unauthorized(await post(client, source, {"n": 2}))
    assert (await post(client, source, {"n": 3}, secret=new_secret)).status_code == 202


async def test_rotation_is_confined_to_the_organization(
    make_source: SourceFactory,
    api_sessions: async_sessionmaker[AsyncSession],
    cipher: CredentialCipher,
) -> None:
    """Faire tourner le secret d'une source de B depuis A est impossible (RLS)."""
    source_a = await make_source()
    source_b = await make_source()
    with pytest.raises(LookupError):
        await rotate_webhook_secret(
            api_sessions, cipher, source_a.organization_id, source_b.source_id
        )


# =============================================================================
# Aucun secret, signature ni corps dans les logs ou les erreurs
# =============================================================================


async def test_no_secret_signature_or_body_in_logs_or_errors(
    client: httpx.AsyncClient,
    source: WebhookSource,
    caplog: pytest.LogCaptureFixture,
    api_sessions: async_sessionmaker[AsyncSession],
    cipher: CredentialCipher,
) -> None:
    caplog.set_level(logging.DEBUG)
    marker = "MARQUEUR-CORPS-7f3a9c"
    good = encode({"msg": marker})
    good_headers = signed_headers(source.secret, good, NOW)
    bad_body = ('{"' + marker + '":' + "[" * 50 + "]" * 50 + "}").encode()

    responses = [
        await client.post(source.url, content=good, headers=good_headers),
        await client.post(source.url, content=good, headers=good_headers),  # rejeu
        await post(client, source, {"msg": marker}, secret="whsec_" + marker),
        await post(client, source, body=bad_body),
        await post(client, source, body=b'{"' + marker.encode() + b'":"\xff"}'),
        await post(client, source, {f"{marker}{i}": i for i in range(MAX_KEYS + 1)}),
        await post(client, source, body=b'{"x":"' + marker.encode() * 20_000 + b'"}'),
        await post(client, source, {"msg": marker}, headers={"Content-Type": "text/plain"}),
    ]
    rotated = await rotate_webhook_secret(
        api_sessions, cipher, source.organization_id, source.source_id
    )
    responses.append(await post(client, source, {"msg": marker}, secret=rotated.reveal()))

    forbidden = {
        "secret": source.secret,
        "secret (partie aléatoire)": source.secret.removeprefix("whsec_"),
        "secret après rotation": rotated.reveal(),
        "signature": good_headers[SIGNATURE_HEADER].removeprefix("v1="),
        "corps": marker,
    }
    logged = "\n".join(
        f"{r.name} {r.getMessage()} {r.args!r} {r.exc_text or ''} {r.__dict__!r}"
        for r in caplog.records
    )
    for label, value in forbidden.items():
        assert value not in logged, f"{label} présent dans les logs"
        for response in responses:
            assert value not in response.text, f"{label} présent dans une réponse"
            assert value not in str(response.headers), f"{label} présent dans un en-tête"


async def test_webhook_runs_as_the_api_role_and_reads_secrets_only_through_the_lookup(
    make_app: Any, client: httpx.AsyncClient, source: WebhookSource
) -> None:
    """Contrôle de 2.8 B : l'application testée ici se connecte avec `clearsoc_api` (pas le
    superuser de test). Ce rôle ne peut pas lire `sources.credentials_encrypted` ; le secret
    n'arrive que par `webhook_find_source` (SECURITY DEFINER, propriétaire `clearsoc_ingest`)."""
    from sqlalchemy import text
    from sqlalchemy.exc import DBAPIError

    sessions = make_app().state.deps.sessions
    async with sessions() as session:
        assert (await session.execute(text("SELECT current_user"))).scalar_one() == "clearsoc_api"
    async with tenant_session(sessions, source.organization_id) as session:
        with pytest.raises(DBAPIError, match="permission denied"):
            await session.execute(text("SELECT credentials_encrypted FROM sources"))
    async with sessions() as session, session.begin():
        found = (
            await session.execute(
                text("SELECT organization_id FROM webhook_find_source(:id)"),
                {"id": source.source_id},
            )
        ).scalar_one()
    assert found == source.organization_id
    assert (await post(client, source)).status_code == 202

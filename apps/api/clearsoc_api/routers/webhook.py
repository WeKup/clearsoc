"""`POST /api/v1/ingest/webhook/{source_id}` : la surface la plus exposée de l'API.

Pas de JWT : l'appel est authentifié par une signature HMAC-SHA256 propre à la source.
Tout ce qui arrive est hostile. Les étapes vont de la moins chère à la plus chère, pour
qu'un flot de requêtes coûte le moins possible :

1. **Limite de débit** par IP et par source (Redis), avant de lire le body : une requête
   refusée ici ne déclenche ni lecture, ni requête SQL, ni HMAC. → 429
2. **Content-Type** : exactement `application/json`, seul paramètre admis `charset=utf-8`,
   en-tête unique. → 415
3. **Taille** : 256 Ko au plus, appliqué pendant la lecture en streaming. Un Content-Length
   annoncé trop grand est refusé sans rien lire ; un transfert chunked (sans Content-Length)
   est coupé dès que la limite est franchie. → 413
4. **Signature** : `X-ClearSOC-Signature: v1=<64 hex>` = HMAC-SHA256(secret,
   `<X-ClearSOC-Timestamp>.<body>`), comparée par `hmac.compare_digest`. Timestamp en
   secondes, chiffres ASCII uniquement, à ±5 minutes. Chaque en-tête doit être présent une
   seule fois et bien formé. Le chemin est le même quoi qu'il arrive : la source est
   cherchée, un secret est déchiffré (un secret factice si elle n'existe pas) et un HMAC
   est calculé. Source inconnue, désactivée, d'un autre type, mauvaise signature, en-tête
   absent, dupliqué ou mal formé, timestamp hors fenêtre et rejeu donnent la MÊME réponse
   401 (statut, en-têtes, corps). → 401
5. **Anti-rejeu** : la signature est mémorisée 10 minutes (`SET NX`) sous une clé préfixée
   par la source, et SEULEMENT après une signature valide : des signatures bidon ne
   peuvent pas remplir Redis. Une signature déjà vue → 401.
6. **Contenu** : UTF-8 strict, un objet JSON, sans clé dupliquée ni NaN/Infinity, avec les
   bornes de profondeur et de nombre de clés de l'OCSF, et stockable en JSONB. → 400
7. **`ingest()`** : l'organisation est celle de la source en base, jamais celle du corps.
   → 202 `{"id": "<raw_event_id>"}`, rien d'autre.

Ni le secret, ni la signature, ni le corps ne sont jamais logués ou renvoyés : les logs ne
contiennent que l'identifiant de source (s'il est bien formé), l'IP et la raison du refus.
"""

import hashlib
import hmac
import json
import logging
import re
import secrets
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from fastapi import APIRouter, Request, Response
from sqlalchemy import select

from clearsoc_api.security.clientip import client_ip
from clearsoc_api.security.ratelimit import RateLimitRule, SlidingWindowLimiter
from clearsoc_connectors.credential_guard import protect_payload
from clearsoc_connectors.ingest import SourceRef, ingest
from clearsoc_connectors.webhook import (
    SECRET_PREFIX,
    WEBHOOK_EVENT_TYPE,
    FieldMapping,
    normalize_webhook,
    webhook_secret,
)
from clearsoc_db.models import Source
from clearsoc_db.repositories.sources import find_webhook_source
from clearsoc_db.tenancy import tenant_session
from clearsoc_shared.crypto import CredentialsError
from clearsoc_shared.ocsf import OcsfValidationError, check_raw_payload, parse_ocsf

if TYPE_CHECKING:
    from clearsoc_api.app import ApiDeps

log = logging.getLogger("clearsoc.webhook")
router = APIRouter()

SIGNATURE_HEADER = "x-clearsoc-signature"
TIMESTAMP_HEADER = "x-clearsoc-timestamp"
SIGNATURE_VERSION = "v1"
# Événement d'une source de démo : déjà normalisé en OCSF par le simulateur (3.4).
DEMO_EVENT_TYPE = "demo.event"

# ASCII uniquement : `str.isdigit()` accepterait « ١٨٠٠ » ou « ² ». fullmatch : pas de « \n » final.
_SIGNATURE = re.compile(r"v1=([0-9a-f]{64})", re.ASCII)
_TIMESTAMP = re.compile(r"[0-9]{1,10}", re.ASCII)
_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


@dataclass(frozen=True)
class WebhookSettings:
    max_body_bytes: int = 256 * 1024
    tolerance_seconds: int = 300
    replay_ttl_seconds: int = 600
    # Un émetteur légitime envoie quelques événements par minute ; une IP peut servir plusieurs
    # sources (un Grafana partagé), d'où une limite par IP plus large que par source.
    ip_limit: RateLimitRule = field(default_factory=lambda: RateLimitRule(300, 60))
    source_limit: RateLimitRule = field(default_factory=lambda: RateLimitRule(120, 60))


# --- Réponses ----------------------------------------------------------------


def _json(status: int, body: dict[str, str], headers: dict[str, str] | None = None) -> Response:
    return Response(
        content=json.dumps(body, separators=(",", ":")),
        status_code=status,
        media_type="application/json",
        headers={"Cache-Control": "no-store", **(headers or {})},
    )


def _unauthorized() -> Response:
    # Une seule fabrique pour TOUS les refus d'authentification : rien ne peut les distinguer.
    return _json(401, {"error": "unauthorized"})


# --- Service -----------------------------------------------------------------


class WebhookReceiver:
    def __init__(self, deps: "ApiDeps") -> None:
        self.deps = deps
        self.settings = deps.webhook
        self.limiter = SlidingWindowLimiter(deps.redis)
        # Remplaçants pour une source inconnue : même déchiffrement, même HMAC, même coût.
        self._dummy_token = deps.cipher.encrypt_credentials(
            {"hmac_secret": SECRET_PREFIX + secrets.token_urlsafe(32)}
        )

    async def handle(self, raw_source_id: str, request: Request) -> Response:
        source_id = _parse_uuid(raw_source_id)
        # Derrière N proxys de confiance (TRUSTED_PROXY_HOPS), X-Forwarded-For lu par la droite.
        ip = client_ip(request, self.deps.auth.trusted_proxy_hops)
        now = self.deps.clock()
        context = {"source_id": str(source_id) if source_id else None, "client_ip": ip}

        # 1. Débit. Les identifiants mal formés partagent un seau commun : ils ne valent rien.
        decision = await self.limiter.hit(
            [
                (f"ratelimit:webhook:ip:{ip}", self.settings.ip_limit),
                (f"ratelimit:webhook:source:{source_id or 'invalid'}", self.settings.source_limit),
            ],
            now=now,
        )
        if not decision.allowed:
            log.info("Webhook refusé : limite de débit", extra=context)
            return _json(
                429, {"error": "rate_limited"}, {"Retry-After": str(decision.retry_after_seconds)}
            )

        # 2. Content-Type.
        if not _is_json_content_type(request.headers.getlist("content-type")):
            log.info("Webhook refusé : Content-Type", extra=context)
            return _json(415, {"error": "unsupported_media_type"})

        # 3. Taille, en streaming.
        body = await _read_limited(request, self.settings.max_body_bytes)
        if body is None:
            log.info("Webhook refusé : body trop volumineux", extra=context)
            return _json(413, {"error": "payload_too_large"})

        # 4. Signature (chemin constant) puis 5. anti-rejeu.
        source, reason = await self._authenticate(source_id, request, body, now)
        if source is None:
            log.info("Webhook refusé : authentification (%s)", reason, extra=context)
            return _unauthorized()

        # 6. Contenu.
        payload = _decode_json_object(body)
        if payload is None:
            log.info("Webhook refusé : contenu JSON invalide", extra=context)
            return _json(400, {"error": "invalid_payload"})

        # 7. Pipeline.
        try:
            raw_event_id = await self._ingest(source, payload, now)
        except OcsfValidationError:
            # Source de démo seulement : l'événement OCSF du scénario est invalide. Le
            # message de l'erreur ne recopie pas la valeur, et n'est pas renvoyé.
            log.info("Webhook refusé : événement de démo invalide", extra=context)
            return _json(400, {"error": "invalid_payload"})
        except Exception as exc:  # noqa: BLE001 - le texte d'une erreur SQL peut citer le corps
            log.error("Webhook : ingestion impossible (%s)", type(exc).__name__, extra=context)
            return _json(503, {"error": "unavailable"})
        log.info("Webhook accepté", extra={**context, "raw_event_id": str(raw_event_id)})
        return _json(202, {"id": str(raw_event_id)})

    async def _authenticate(
        self, source_id: uuid.UUID | None, request: Request, body: bytes, now: float
    ) -> tuple[SourceRef | None, str]:
        """Toutes les vérifications sont faites, dans tous les cas : seul le résultat diffère."""
        signature = _parse_signature(request.headers.getlist(SIGNATURE_HEADER))
        timestamp = _parse_timestamp(request.headers.getlist(TIMESTAMP_HEADER))

        # Un id mal formé est cherché comme un id inventé : même requête SQL, aucun résultat.
        lookup_id = source_id or uuid.uuid4()
        async with self.deps.sessions() as session, session.begin():
            found = await find_webhook_source(session, lookup_id)
        token = found.credentials_encrypted if found is not None else self._dummy_token
        try:
            key = webhook_secret(self.deps.cipher, token)
            key_ok = found is not None
        except (CredentialsError, ValueError):
            key = webhook_secret(self.deps.cipher, self._dummy_token)
            key_ok = False

        message = (timestamp or "0").encode() + b"." + body
        expected = hmac.new(key, message, hashlib.sha256).hexdigest().encode()
        signature_ok = hmac.compare_digest(expected, signature or b"0" * 64)
        in_window = (
            timestamp is not None and abs(now - int(timestamp)) <= self.settings.tolerance_seconds
        )

        # `&` et non `and` : aucun court-circuit, l'ordre des tests ne se lit pas dans le temps.
        if not (key_ok & signature_ok & in_window & (signature is not None)):
            reason = (
                "en-tête absent, dupliqué ou mal formé"
                if signature is None or timestamp is None
                else "source inconnue ou désactivée"
                if not key_ok
                else "timestamp hors fenêtre"
                if not in_window
                else "signature invalide"
            )
            return None, reason
        if found is None or source_id is None or signature is None:  # pragma: no cover
            return None, "état incohérent"  # impossible si key_ok : garde pour le typage

        # Clé écrite seulement maintenant : la signature est valide.
        first_time = await self.deps.redis.set(
            f"webhook:replay:{source_id}:{signature.decode()}",
            "1",
            nx=True,
            ex=self.settings.replay_ttl_seconds,
        )
        if not first_time:
            return None, "rejeu"
        return SourceRef(found.organization_id, source_id), ""

    async def _ingest(self, source: SourceRef, payload: dict[str, Any], now: float) -> uuid.UUID:
        async with tenant_session(self.deps.sessions, source.organization_id) as session:
            stored, is_demo = (
                await session.execute(
                    select(Source.field_mapping, Source.is_demo).where(
                        Source.id == source.source_id
                    )
                )
            ).one()
            # AVANT tout stockage : empreintes reçues supprimées, valeurs complètes remplacées
            # par leur masque et leur empreinte (calculée par la base, avec le sel de
            # l'organisation que l'API ne lit jamais).
            payload = await protect_payload(session, payload)
        if is_demo:
            # Source de démo (fixée à sa création, 0013) : le corps EST l'événement OCSF d'un
            # scénario, validé par les mêmes bornes que tout événement. Une source réelle n'a
            # jamais ce chemin : son corps reste un JSON quelconque, lu par son mapping, et rien
            # de ce qu'il porte n'est repris tel quel.
            return await ingest(
                self.deps.sessions,
                self.deps.redis,
                source,
                payload=payload,
                event=parse_ocsf(payload),
                event_type=DEMO_EVENT_TYPE,
                received_at=datetime.fromtimestamp(now, UTC),
            )
        event = normalize_webhook(
            payload, FieldMapping.parse(stored), datetime.fromtimestamp(now, UTC)
        )
        return await ingest(
            self.deps.sessions,
            self.deps.redis,
            source,
            payload=payload,
            event=event,
            event_type=WEBHOOK_EVENT_TYPE,
            received_at=datetime.fromtimestamp(now, UTC),
        )


# --- Analyse de la requête ---------------------------------------------------


def _parse_uuid(raw: str) -> uuid.UUID | None:
    return uuid.UUID(raw) if _UUID.fullmatch(raw) else None


def _parse_signature(values: list[str]) -> bytes | None:
    if len(values) != 1:
        return None
    match = _SIGNATURE.fullmatch(values[0])
    return match.group(1).encode() if match else None


def _parse_timestamp(values: list[str]) -> str | None:
    if len(values) != 1 or not _TIMESTAMP.fullmatch(values[0]):
        return None
    return values[0]


def _is_json_content_type(values: list[str]) -> bool:
    if len(values) != 1:
        return False
    media_type, _, params = values[0].partition(";")
    if media_type.strip().lower() != "application/json":
        return False
    params = params.strip()
    if not params:
        return True
    name, equals, value = params.partition("=")
    return (
        bool(equals)
        and name.strip().lower() == "charset"
        and value.strip().strip('"').lower() == "utf-8"
    )


async def _read_limited(request: Request, limit: int) -> bytes | None:
    """Le body, ou None s'il dépasse `limit`. Ne lit jamais plus que `limit` + un morceau."""
    declared = request.headers.getlist("content-length")
    if declared:
        if len(declared) != 1 or not re.fullmatch(r"[0-9]{1,12}", declared[0], re.ASCII):
            return None
        if int(declared[0]) > limit:
            return None
    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            return None
        chunks.append(chunk)
    return b"".join(chunks)


def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    # Deux valeurs pour une même clé : chaque outil en retiendrait une différente.
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("clé dupliquée")
    return result


def _reject_constant(_: str) -> Any:
    raise ValueError("NaN et Infinity ne sont pas du JSON")


def _decode_json_object(body: bytes) -> dict[str, Any] | None:
    try:
        # UTF-8 strict : octets invalides, surrogates encodés et BOM sont refusés.
        data = json.loads(
            body.decode("utf-8"),
            object_pairs_hook=_reject_duplicates,
            parse_constant=_reject_constant,
        )
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    try:
        check_raw_payload(data)
    except OcsfValidationError:
        return None
    return data


# --- Route -------------------------------------------------------------------


@router.post("/ingest/webhook/{source_id}", include_in_schema=False)
async def receive_webhook(source_id: str, request: Request) -> Response:
    receiver: WebhookReceiver = request.app.state.webhook_receiver
    return await receiver.handle(source_id, request)

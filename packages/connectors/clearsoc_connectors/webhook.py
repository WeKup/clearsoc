"""Connecteur webhook générique : secret de signature, mapping des champs, normalisation.

Le webhook reçoit des événements JSON de n'importe quel outil (Grafana, Sentry, script
maison…). Il sert aussi de solution de repli pour les sources qui n'ont pas encore de
connecteur dédié. La vérification HTTP (signature, anti-rejeu, limites) est dans l'API
(`clearsoc_api.routers.webhook`) ; ce module fournit ce qui ne dépend pas de HTTP.

Secret
------
- 32 octets aléatoires (`secrets`), présentés sous la forme `whsec_<base64url>`. Le préfixe
  rend le secret reconnaissable par les scanners (gitleaks, GitHub secret scanning).
- Stocké chiffré (MultiFernet) dans l'objet versionné `{"v": 1, "read": {"hmac_secret": …}}`.
- Renvoyé UNE seule fois, à la création ou à la rotation, dans un `RevealedSecret` dont
  `repr` et `str` sont masqués : un log maladroit ne le recopie pas.
- Rotation : le nouveau secret remplace l'ancien dans la même transaction. Le webhook
  déchiffre le secret à chaque requête (aucun cache) : l'ancien est refusé aussitôt.

Mapping
-------
L'utilisateur indique, en notation pointée (`event.created_at`), où trouver 4 champs
facultatifs : `time`, `severity`, `ip`, `message`. Aucun `eval`, aucun template : un chemin
est une suite de clés (ou d'indices de liste) lue pas à pas. Chemin absent ou valeur
inutilisable = valeur nulle, jamais une erreur. Les valeurs retenues sont bornées et
tronquées. Le reste du payload est conservé tel quel dans `raw_events.payload`, sans être
interprété.
"""

import ipaddress
import re
import secrets
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any, ClassVar

from sqlalchemy import insert, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from clearsoc_db.models import Source
from clearsoc_db.tenancy import tenant_session
from clearsoc_shared.crypto import CredentialCipher
from clearsoc_shared.enums import Service, SourceStatus
from clearsoc_shared.ocsf import (
    MAX_DEPTH,
    MAX_IP_LENGTH,
    MAX_MESSAGE_LENGTH,
    OcsfEvent,
    parse_ocsf,
)

from .base import BaseConnector, ConnectorMode, Page, Permission, PermissionReport, RawRecord

SECRET_PREFIX = "whsec_"  # noqa: S105 - préfixe public, pas un secret
SECRET_BYTES = 32
WEBHOOK_EVENT_TYPE = "webhook.event"
DEFAULT_MESSAGE = "Événement reçu par webhook"
MAX_SOURCE_NAME_LENGTH = 100

_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
_MESSAGE_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


# --- Secret ------------------------------------------------------------------


class RevealedSecret:
    """Un secret montré une seule fois. Seul `reveal()` donne la valeur."""

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        self._value = value

    def reveal(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return "RevealedSecret('whsec_…')"

    __str__ = __repr__


def generate_webhook_secret() -> RevealedSecret:
    return RevealedSecret(SECRET_PREFIX + secrets.token_urlsafe(SECRET_BYTES))


@dataclass(frozen=True)
class CreatedWebhookSource:
    source_id: uuid.UUID
    secret: RevealedSecret


# --- Mapping -----------------------------------------------------------------

MAPPABLE_FIELDS = ("time", "severity", "ip", "message")
# Un segment : une clé simple ou un indice de liste. Pas de point, d'espace ni de crochet :
# une clé JSON qui en contient n'est pas adressable (limite documentée).
_SEGMENT = re.compile(r"[A-Za-z0-9_-]{1,64}")
_INDEX = re.compile(r"0|[1-9][0-9]{0,3}")
MAX_PATH_LENGTH = 256


class InvalidFieldMapping(ValueError):  # noqa: N818 - lu comme un état
    """Mapping refusé à la création de la source. Le message ne recopie pas la valeur."""


@dataclass(frozen=True)
class FieldMapping:
    time: tuple[str, ...] | None = None
    severity: tuple[str, ...] | None = None
    ip: tuple[str, ...] | None = None
    message: tuple[str, ...] | None = None

    @classmethod
    def parse(cls, raw: Mapping[str, object] | None) -> "FieldMapping":
        if not raw:
            return cls()
        if not isinstance(raw, Mapping):
            raise InvalidFieldMapping("le mapping doit être un objet")
        unknown = set(raw) - set(MAPPABLE_FIELDS)
        if unknown:
            raise InvalidFieldMapping(f"champs mappables : {', '.join(MAPPABLE_FIELDS)}")
        paths: dict[str, tuple[str, ...]] = {}
        for name, value in raw.items():
            if value is None or value == "":
                continue
            paths[name] = _parse_path(name, value)
        return cls(**paths)

    def to_json(self) -> dict[str, str]:
        """Forme stockée dans `sources.field_mapping`."""
        return {
            name: ".".join(path)
            for name in MAPPABLE_FIELDS
            if (path := getattr(self, name)) is not None
        }


def _parse_path(name: str, value: object) -> tuple[str, ...]:
    if not isinstance(value, str) or len(value) > MAX_PATH_LENGTH:
        raise InvalidFieldMapping(f"{name} : chemin en notation pointée attendu")
    segments = tuple(value.split("."))
    if len(segments) > MAX_DEPTH or not all(_SEGMENT.fullmatch(s) for s in segments):
        raise InvalidFieldMapping(
            f"{name} : chemin invalide (segments de 1 à 64 caractères parmi A-Z a-z 0-9 _ -,"
            f" séparés par des points, {MAX_DEPTH} au plus)"
        )
    return segments


def resolve(payload: object, path: tuple[str, ...] | None) -> object | None:
    """Valeur au bout du chemin, ou None si un maillon manque. Ne lève jamais."""
    if path is None:
        return None
    current = payload
    for segment in path:
        if isinstance(current, Mapping):
            current = current.get(segment)
        elif isinstance(current, list) and _INDEX.fullmatch(segment):
            index = int(segment)
            current = current[index] if index < len(current) else None
        else:
            return None
        if current is None:
            return None
    return current


# --- Normalisation -----------------------------------------------------------

# OCSF severity_id : 0 inconnu, 1 info, 2 faible, 3 moyen, 4 élevé, 5 critique, 6 fatal.
_SEVERITY_NAMES: dict[str, int] = {
    "unknown": 0,
    "debug": 1,
    "info": 1,
    "information": 1,
    "informational": 1,
    "notice": 1,
    "low": 2,
    "faible": 2,
    "medium": 3,
    "moderate": 3,
    "warn": 3,
    "warning": 3,
    "moyen": 3,
    "moyenne": 3,
    "high": 4,
    "error": 4,
    "élevé": 4,
    "élevée": 4,
    "haute": 4,
    "critical": 5,
    "crit": 5,
    "critique": 5,
    "fatal": 6,
    "emergency": 6,
}

# OCSF : « Base Event » (classe 0), activité « Other » (99). Un webhook générique ne dit pas
# ce qu'il transporte ; les règles de 2.6 s'appuient sur la sévérité, l'IP et le message.
_BASE_EVENT_CLASS = 0
_UNCATEGORIZED = 0
_ACTIVITY_OTHER = 99


def _severity(value: object) -> int:
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return value if 0 <= value <= 6 else 0
    if isinstance(value, str) and len(value) <= 32:
        return _SEVERITY_NAMES.get(value.strip().lower(), 0)
    return 0


def _ip(value: object) -> str | None:
    if not isinstance(value, str) or len(value) > MAX_IP_LENGTH:
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def _time(value: object, received_at: datetime) -> datetime:
    """Date ISO 8601 avec fuseau. Sinon (absente, epoch, sans fuseau) : l'heure de réception."""
    if not isinstance(value, str) or len(value) > 64:
        return received_at
    try:
        parsed = datetime.fromisoformat(value.strip())
    except ValueError:
        return received_at
    return parsed if parsed.tzinfo is not None else received_at


def truncate(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def _message(value: object) -> str:
    if isinstance(value, bool) or not isinstance(value, str | int | float):
        return DEFAULT_MESSAGE
    text = _MESSAGE_CONTROL_CHARS.sub("", str(value)).strip()
    return truncate(text, MAX_MESSAGE_LENGTH) if text else DEFAULT_MESSAGE


def normalize_webhook(
    payload: Mapping[str, Any], mapping: FieldMapping, received_at: datetime
) -> OcsfEvent:
    """Payload webhook → OCSF, selon le mapping de la source. Ne lève pas sur un champ absent."""
    event: dict[str, Any] = {
        "class_uid": _BASE_EVENT_CLASS,
        "category_uid": _UNCATEGORIZED,
        "activity_id": _ACTIVITY_OTHER,
        "severity_id": _severity(resolve(payload, mapping.severity)),
        "time": _time(resolve(payload, mapping.time), received_at),
        "message": _message(resolve(payload, mapping.message)),
        "metadata": {"service": Service.WEBHOOK.value, "product": "webhook"},
    }
    ip = _ip(resolve(payload, mapping.ip))
    if ip is not None:
        event["src_endpoint"] = {"ip": ip}
    return parse_ocsf(event)


# --- Création et rotation ----------------------------------------------------


def _source_name(name: str) -> str:
    cleaned = name.strip()
    if not cleaned or len(cleaned) > MAX_SOURCE_NAME_LENGTH or _CONTROL_CHARS.search(cleaned):
        raise ValueError(f"nom de source : 1 à {MAX_SOURCE_NAME_LENGTH} caractères imprimables")
    return cleaned


async def insert_webhook_source(
    session: AsyncSession,
    cipher: CredentialCipher,
    organization_id: uuid.UUID,
    *,
    name: str,
    field_mapping: Mapping[str, object] | None = None,
    created_by: uuid.UUID | None = None,
    is_demo: bool = False,
    region: str | None = None,
) -> CreatedWebhookSource:
    """Écrit la source dans la transaction de l'appelant (qui y écrit aussi son journal).

    `is_demo` n'est fixé qu'ici : aucune route ni aucun rôle ne le change ensuite (0013).
    """
    mapping = FieldMapping.parse(field_mapping)
    secret = generate_webhook_secret()
    source_id = uuid.uuid4()
    # Colonnes explicites, sans RETURNING : l'API n'a le droit d'écrire que celles-ci (0008).
    await session.execute(
        insert(Source).values(
            id=source_id,
            organization_id=organization_id,
            created_by=created_by,
            service=Service.WEBHOOK.value,
            name=_source_name(name),
            account="webhook",
            credentials_encrypted=cipher.encrypt_credentials({"hmac_secret": secret.reveal()}),
            # Rien à synchroniser : la source est prête à recevoir dès sa création.
            status=SourceStatus.ONLINE.value,
            field_mapping=mapping.to_json(),
            is_demo=is_demo,
            region=region,
        )
    )
    return CreatedWebhookSource(source_id=source_id, secret=secret)


async def create_webhook_source(
    sessions: async_sessionmaker[AsyncSession],
    cipher: CredentialCipher,
    organization_id: uuid.UUID,
    *,
    name: str,
    field_mapping: Mapping[str, object] | None = None,
    created_by: uuid.UUID | None = None,
) -> CreatedWebhookSource:
    """Crée la source et renvoie son secret, en clair pour la seule et unique fois."""
    async with tenant_session(sessions, organization_id) as session:
        return await insert_webhook_source(
            session,
            cipher,
            organization_id,
            name=name,
            field_mapping=field_mapping,
            created_by=created_by,
        )


async def replace_webhook_secret(
    session: AsyncSession, cipher: CredentialCipher, source_id: uuid.UUID
) -> RevealedSecret | None:
    """Nouveau secret dans la transaction de l'appelant ; None si ce n'est pas une source
    webhook ACTIVE de l'organisation de la session."""
    secret = generate_webhook_secret()
    # Jamais `select(Source)` : l'API ne peut pas relire les credentials (0008).
    found = (
        await session.execute(
            update(Source)
            .where(
                Source.id == source_id,
                Source.service == Service.WEBHOOK.value,
                Source.enabled.is_(True),
            )
            .values(
                credentials_encrypted=cipher.encrypt_credentials({"hmac_secret": secret.reveal()})
            )
            .returning(Source.id)
        )
    ).scalar_one_or_none()
    return secret if found is not None else None


async def rotate_webhook_secret(
    sessions: async_sessionmaker[AsyncSession],
    cipher: CredentialCipher,
    organization_id: uuid.UUID,
    source_id: uuid.UUID,
) -> RevealedSecret:
    """Remplace le secret. L'ancien est refusé dès la fin de la transaction."""
    async with tenant_session(sessions, organization_id) as session:
        secret = await replace_webhook_secret(session, cipher, source_id)
        if secret is None:
            raise LookupError("source webhook introuvable dans cette organisation")
    return secret


def webhook_secret(cipher: CredentialCipher, credentials_encrypted: bytes) -> bytes:
    """Clé HMAC d'une source, déchiffrée à chaque appel (aucun cache : rotation immédiate)."""
    value = cipher.read_credentials(credentials_encrypted).get("hmac_secret")
    if not isinstance(value, str) or not value.startswith(SECRET_PREFIX):
        raise ValueError("secret de webhook absent")
    return value.encode()


# --- Connecteur --------------------------------------------------------------


class WebhookConnector(BaseConnector):
    """Connecteur en push : rien à interroger chez le client, les événements arrivent seuls."""

    SERVICE: ClassVar[Service] = Service.WEBHOOK
    DISPLAY_NAME: ClassVar[str] = "Webhook générique"
    MODE: ClassVar[ConnectorMode] = ConnectorMode.PUSH
    # Aucun accès chez le client : c'est lui qui nous envoie ses événements, signés.
    REQUIRED_PERMISSIONS: ClassVar[tuple[Permission, ...]] = ()

    async def connect(self) -> None:
        return None

    async def validate_permissions(self) -> PermissionReport:
        return PermissionReport(ok=True)

    async def fetch_page(
        self, *, since: datetime, cursor: str | None, backfill: bool
    ) -> Page:  # pragma: no cover - jamais appelé pour un connecteur en push
        raise NotImplementedError("le webhook reçoit ses événements, il ne les interroge pas")

    def normalize(self, record: RawRecord) -> OcsfEvent:
        mapping = FieldMapping.parse(self.context.field_mapping)
        return normalize_webhook(record.payload, mapping, self.context.clock())

    async def disconnect(self) -> None:
        return None

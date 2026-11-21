"""Connecteur GitHub (D-12) : alertes Dependabot, secret scanning et journal d'audit d'une
organisation, lus par l'API REST avec un jeton personnel en lecture seule.

Ce qui est garanti selon l'offre GitHub (vérifié le 2026-11-01, decisions.md D-12) :
- **Dependabot** : toutes les offres. C'est le socle : s'il est refusé, la source est en erreur ;
- **secret scanning** : dépôts publics, ou privés avec GitHub Secret Protection (payant) ;
- **journal d'audit** : GitHub Enterprise Cloud seulement.

Les deux derniers sont facultatifs : s'ils sont refusés (403, 404, 422 hors limite de débit),
la fonctionnalité est marquée indisponible avec un message actionnable (`report_feature`),
la source reste en ligne et les autres flux continuent.

Déroulé d'une synchronisation, une requête par page (le socle applique à chacune la limite de
débit et les reprises) :
1. `GET /orgs/{org}` : le jeton est-il accepté, l'organisation visible, et (jeton classique)
   ses portées sont-elles en lecture seule ?
2. Dependabot, puis secret scanning, puis journal d'audit, page par page.
Le curseur (`{"feed", "after" | "page", "pages"}`) dit où reprendre ; il est sauvegardé par le
socle après chaque page.

Sécurité :
- **un seul hôte**, `https://api.github.com` : chaque URL est vérifiée avant l'envoi, aucune
  redirection n'est suivie, et une URL lue dans une réponse (`Link`, `html_url`…) n'est jamais
  appelée. Du `Link` de pagination, on ne garde que le curseur, et l'URL est reconstruite ;
- délais (`REQUEST_TIMEOUT`), taille de réponse (`MAX_RESPONSE_BYTES`, vérifiée en lecture)
  et pagination (`MAX_PAGES_PER_FEED` par flux) bornés, JSON strict ;
- le jeton n'est envoyé qu'après la vérification de l'hôte, n'est jamais logué et n'apparaît
  dans aucun message (les messages sont des constantes) ;
- tout ce qui vient de GitHub est hostile : un élément est réduit aux champs utilisés
  (`raw_record`), ses textes sont nettoyés (caractères de contrôle et invisibles retirés,
  secrets reconnus masqués, longueur bornée), et **le secret détecté n'est jamais conservé**
  : seule sa forme masquée (4 premiers et 4 derniers caractères) entre dans le payload ;
- textes en français, construits à partir des champs structurés : aucun titre anglais de
  GitHub (résumé d'un avis GHSA, nom d'un type de secret) n'est repris ;
- la CVE vient du champ `cve_id` de l'avis et va dans `vulnerabilities[].cve.uid` (et
  `finding.cve_uids`), jamais d'un titre ;
- une alerte fermée (corrigée, ignorée, résolue) ne porte ni score CVSS ni type
  `secret-exposed` : elle reste une information, sans déclencher de règle grave.
"""

import ipaddress
import json
import logging
import math
import re
import unicodedata
import uuid
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any, ClassVar
from urllib.parse import parse_qs, quote, urlsplit

import httpx
from sqlalchemy import insert
from sqlalchemy.ext.asyncio import AsyncSession

from clearsoc_db.models import Source
from clearsoc_shared.credentials import credential_kind
from clearsoc_shared.crypto import CredentialCipher
from clearsoc_shared.enums import Service, SourceStatus
from clearsoc_shared.fingerprint import FINGERPRINT_PATTERN, protect_credential
from clearsoc_shared.ocsf import (
    MAX_MESSAGE_LENGTH,
    MAX_NAME_LENGTH,
    FindingType,
    OcsfCategory,
    OcsfClass,
    OcsfEvent,
    OcsfSeverity,
    parse_ocsf,
)
from clearsoc_shared.redact import MASK, scrub_secrets

from .base import (
    BaseConnector,
    ConnectorContext,
    Page,
    PermanentError,
    Permission,
    PermissionReport,
    RateLimit,
    RawRecord,
    TransientError,
)

log = logging.getLogger("clearsoc.connectors.github")

API_HOST = "api.github.com"
API_BASE = f"https://{API_HOST}"
API_VERSION = "2022-11-28"
USER_AGENT = "ClearSOC-connector/1.0"

REQUEST_TIMEOUT = httpx.Timeout(20.0, connect=5.0, pool=5.0)
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
PER_PAGE = 50
MAX_ITEMS_PER_PAGE = 100  # le maximum de GitHub : au-delà, la réponse est anormale
MAX_PAGES_PER_FEED = 40  # 2 000 alertes par flux et par synchronisation
DEFAULT_RATE_LIMIT_WAIT = 60.0
MAX_RATE_LIMIT_WAIT = 3600.0
MAX_PAYLOAD_STRING = 1_024

# --- Messages montrés à l'utilisateur (sources.error ou notice) : jamais de donnée reçue ----

CREDENTIALS_UNREADABLE = (
    "Les identifiants GitHub de cette source sont incomplets ou illisibles. Indiquez"
    " l'identifiant de l'organisation et un jeton personnel valide (à granularité fine, il"
    " commence par github_pat_)."
)
TOKEN_REJECTED = (
    "GitHub refuse le jeton : il a expiré ou a été révoqué. Créez un nouveau jeton à"  # noqa: S105 - message affiché
    " granularité fine en lecture seule pour l'organisation, puis remplacez-le dans la source."
)
ORGANIZATION_UNREACHABLE = (
    "L'organisation GitHub est introuvable avec ce jeton. Vérifiez son identifiant, que le"
    " jeton a l'organisation pour propriétaire de ressources et, si l'organisation impose le"
    " SSO SAML, que le jeton y est autorisé."
)
DEPENDABOT_FORBIDDEN = (
    "Le jeton ne peut pas lire les alertes Dependabot. Donnez-lui la permission « Dependabot"
    " alerts » en lecture sur tous les dépôts ; le compte qui l'a créé doit être propriétaire"
    " ou security manager de l'organisation."
)
DEPENDABOT_DISABLED = (
    "Les alertes Dependabot sont désactivées pour cette organisation. Activez le graphe des"
    " dépendances et les alertes Dependabot dans Settings, Code security de l'organisation."
)
SECRET_SCANNING_UNAVAILABLE = (
    "Secret scanning indisponible avec votre offre GitHub ou ce jeton : sur les dépôts"  # noqa: S105 - message affiché
    " privés, il demande GitHub Secret Protection (option payante), et le jeton doit avoir"
    " la permission « Secret scanning alerts » en lecture. Les alertes Dependabot restent"
    " suivies."
)
AUDIT_LOG_UNAVAILABLE = (
    "Journal d'audit indisponible avec votre offre GitHub : son API est réservée à GitHub"
    " Enterprise Cloud, et le jeton doit avoir la permission « Administration » de"
    " l'organisation en lecture. Les autres flux restent suivis."
)
TOKEN_TOO_BROAD = (
    "Ce jeton GitHub classique a des droits que ClearSOC ne demande pas ({scopes}). ClearSOC"  # noqa: S105 - message affiché
    " ne fait que lire : créez un jeton à granularité fine en lecture seule, puis remplacez-le"
    " dans la source."
)
RATE_LIMITED = (
    "GitHub limite temporairement le nombre d'appels pour ce jeton. La synchronisation"
    " reprendra automatiquement."
)
UNREACHABLE = "GitHub ne répond pas pour le moment. La synchronisation reprendra automatiquement."
MALFORMED_RESPONSE = (
    "GitHub a renvoyé une réponse inattendue. La synchronisation reprendra au prochain cycle ;"
    " si l'erreur persiste, contactez le support."
)
RESPONSE_TOO_LARGE = (
    "GitHub a renvoyé une réponse anormalement volumineuse. La synchronisation reprendra au"
    " prochain cycle ; si l'erreur persiste, contactez le support."
)
_FORBIDDEN_URL = "Appel refusé : seule l'API de GitHub (api.github.com) peut être appelée."

_FINE_GRAINED_NOTE = (
    "Jeton à granularité fine : GitHub ne permet pas de lire ses droits. Vérifiez qu'il est en"
    " lecture seule (aucune permission en écriture) : ClearSOC ne peut pas le contrôler."
)
_CLASSIC_NOTE = (
    "Jeton classique : ses portées sont vérifiées. La portée security_events, exigée par"
    " GitHub pour lire les alertes, permet aussi de modifier les alertes de code scanning :"
    " préférez un jeton à granularité fine en lecture seule."
)


class Feed(StrEnum):
    DEPENDABOT = "dependabot"
    SECRET_SCANNING = "secret_scanning"  # noqa: S105 - nom de flux
    AUDIT_LOG = "audit_log"


FEEDS: tuple[Feed, ...] = (Feed.DEPENDABOT, Feed.SECRET_SCANNING, Feed.AUDIT_LOG)

PERMISSION_DEPENDABOT = Permission(
    "Dependabot alerts : lecture",
    "Permission de dépôt, sur tous les dépôts : lire les alertes Dependabot (dépendance"
    " vulnérable, CVE, version qui corrige), sans pouvoir les fermer ni les modifier.",
)
PERMISSION_SECRET_SCANNING = Permission(
    "Secret scanning alerts : lecture",
    "Permission de dépôt : lire les alertes de secrets exposés, sans pouvoir les fermer."
    " ClearSOC ne conserve qu'une forme masquée du secret (4 premiers et 4 derniers"
    " caractères).",
)
PERMISSION_METADATA = Permission(
    "Metadata : lecture",
    "Permission de dépôt imposée par GitHub à tout jeton : nom et visibilité des dépôts, pour"
    " dire si une fuite touche un dépôt public.",
)
PERMISSION_ADMINISTRATION = Permission(
    "Administration (organisation) : lecture",
    "Facultative : lire le journal d'audit (GitHub Enterprise Cloud uniquement), par exemple"
    " un dépôt rendu public ou un membre ajouté. Elle donne aussi la lecture des réglages de"
    " l'organisation, sans pouvoir les modifier.",
)
_FEED_PERMISSION = {
    Feed.DEPENDABOT: PERMISSION_DEPENDABOT,
    Feed.SECRET_SCANNING: PERMISSION_SECRET_SCANNING,
    Feed.AUDIT_LOG: PERMISSION_ADMINISTRATION,
}
_UNAVAILABLE = {
    Feed.SECRET_SCANNING: SECRET_SCANNING_UNAVAILABLE,
    Feed.AUDIT_LOG: AUDIT_LOG_UNAVAILABLE,
}
# Jeton classique : les seules portées admises. `security_events` est exigée par GitHub pour
# lire les alertes ; elle permet aussi d'écrire (code scanning), ce qui est dit à l'utilisateur.
ALLOWED_CLASSIC_SCOPES = frozenset({"security_events", "read:org", "read:audit_log"})

MALFORMED_EVENT_TYPE = "github.malformed"


# --- Credentials --------------------------------------------------------------------------

_ORGANIZATION = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}")
_FINE_GRAINED_TOKEN = re.compile(r"github_pat_[A-Za-z0-9_]{22,255}")
_CLASSIC_TOKEN = re.compile(r"ghp_[A-Za-z0-9]{36}")


class InvalidGithubCredentials(ValueError):  # noqa: N818 - comme InvalidFieldMapping
    """Credentials refusées. Le message nomme le champ, jamais la valeur."""

    def __init__(self, field_name: str) -> None:
        super().__init__(f"{field_name} invalide")
        self.field = field_name


@dataclass(frozen=True)
class GithubCredentials:
    """Organisation suivie et jeton personnel (à granularité fine de préférence, ou classique).

    Un jeton d'application GitHub (`ghs_`) expire au bout d'une heure : il n'est pas accepté.
    """

    organization: str
    token: str = field(repr=False)

    @classmethod
    def parse(cls, raw: Mapping[str, object]) -> "GithubCredentials":
        organization, token = raw.get("organization"), raw.get("token")
        if not isinstance(organization, str) or not _ORGANIZATION.fullmatch(organization):
            raise InvalidGithubCredentials("organization")
        if not isinstance(token, str) or not (
            _FINE_GRAINED_TOKEN.fullmatch(token) or _CLASSIC_TOKEN.fullmatch(token)
        ):
            raise InvalidGithubCredentials("token")
        return cls(organization, token)

    @property
    def is_classic(self) -> bool:
        return self.token.startswith("ghp_")

    def to_json(self) -> dict[str, str]:
        return {"organization": self.organization, "token": self.token}


async def insert_github_source(
    session: AsyncSession,
    cipher: CredentialCipher,
    organization_id: uuid.UUID,
    *,
    name: str,
    credentials: GithubCredentials,
    created_by: uuid.UUID | None = None,
) -> uuid.UUID:
    """Écrit la source dans la transaction de l'appelant (qui y écrit aussi son journal).

    Le jeton n'est stocké que chiffré. La source naît `syncing` : le poller des agents fera
    le premier backfill (l'API n'appelle jamais GitHub).
    """
    source_id = uuid.uuid4()
    # Colonnes explicites, sans RETURNING : l'API n'a le droit d'écrire que celles-ci (0008).
    await session.execute(
        insert(Source).values(
            id=source_id,
            organization_id=organization_id,
            created_by=created_by,
            service=Service.GITHUB.value,
            name=name,
            account=credentials.organization,
            credentials_encrypted=cipher.encrypt_credentials(credentials.to_json()),
            status=SourceStatus.SYNCING.value,
            field_mapping={},
        )
    )
    return source_id


# --- Textes reçus : nettoyés, sans secret, bornés -----------------------------------------

# Contrôle, format (dont les inversions de sens, « Trojan Source »), demi-surrogates, usage
# privé, non attribués, séparateurs de ligne et de paragraphe.
_HIDDEN_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})
_WHITESPACE = "\t\n\r"


def _clean(text: str) -> str:
    return "".join(
        " " if char in _WHITESPACE else char
        for char in text
        if char in _WHITESPACE or unicodedata.category(char) not in _HIDDEN_CATEGORIES
    )


def _truncate(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def _safe_text(value: str, limit: int) -> str:
    """Nettoyé, puis secrets masqués sur le texte ENTIER, puis tronqué (jamais l'inverse :
    un secret coupé en deux échapperait au masquage)."""
    return _truncate(scrub_secrets(_clean(value)), limit)


def _text(value: object, limit: int = MAX_NAME_LENGTH) -> str | None:
    if not isinstance(value, str):
        return None
    text = " ".join(_safe_text(value, MAX_PAYLOAD_STRING * 4).split())
    return _truncate(text, limit) if text else None


# --- Ce qui est conservé d'un élément de l'API (raw_events.payload) -----------------------

Spec = Mapping[str, "Spec | None"]

_REPOSITORY: Spec = {
    "id": None,
    "name": None,
    "full_name": None,
    "private": None,
    "visibility": None,
}
_SPECS: dict[Feed, Spec] = {
    Feed.DEPENDABOT: {
        "number": None,
        "state": None,
        "created_at": None,
        "updated_at": None,
        "fixed_at": None,
        "dismissed_at": None,
        "auto_dismissed_at": None,
        "dismissed_reason": None,
        "html_url": None,
        "dependency": {
            "package": {"ecosystem": None, "name": None},
            "manifest_path": None,
            "scope": None,
        },
        "security_advisory": {
            "ghsa_id": None,
            "cve_id": None,
            "severity": None,
            "cvss": {"score": None, "vector_string": None},
            "cvss_severities": {
                "cvss_v3": {"score": None, "vector_string": None},
                "cvss_v4": {"score": None, "vector_string": None},
            },
        },
        "security_vulnerability": {
            "severity": None,
            "vulnerable_version_range": None,
            "first_patched_version": {"identifier": None},
        },
        "repository": _REPOSITORY,
    },
    # `secret` n'y figure pas : il est remplacé par `secret_masked` (`raw_record`).
    Feed.SECRET_SCANNING: {
        "number": None,
        "state": None,
        "created_at": None,
        "updated_at": None,
        "resolved_at": None,
        "resolution": None,
        "secret_type": None,
        "validity": None,
        "publicly_leaked": None,
        "multi_repo": None,
        "html_url": None,
        "first_location_detected": {"path": None, "start_line": None, "commit_sha": None},
        "repository": _REPOSITORY,
    },
    Feed.AUDIT_LOG: {
        "@timestamp": None,
        "created_at": None,
        "_document_id": None,
        "action": None,
        "actor": None,
        "actor_ip": None,
        "actor_location": {"country_code": None},
        "org": None,
        "repo": None,
        "user": None,
        "visibility": None,
        "previous_visibility": None,
        "operation_type": None,
    },
}

_DROP = object()


def _scalar(value: object) -> object:
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value if abs(value) < 2**63 else _DROP
    if isinstance(value, float):
        return value if math.isfinite(value) else _DROP
    if isinstance(value, str):
        return _safe_text(value, MAX_PAYLOAD_STRING)
    return _DROP


def _trim(value: object, spec: Spec) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        return {}
    kept: dict[str, Any] = {}
    for key, sub in spec.items():
        if key not in value:
            continue
        child = value[key]
        if sub is None:
            scalar = _scalar(child)
            if scalar is not _DROP:
                kept[key] = scalar
        elif isinstance(child, Mapping):
            kept[key] = _trim(child, sub)
    return kept


_CATEGORY = re.compile(r"[a-z_]{1,40}")
_DEPENDABOT_TYPES = {
    "open": "github.dependabot_alert.open",
    "fixed": "github.dependabot_alert.fixed",
    "dismissed": "github.dependabot_alert.dismissed",
    "auto_dismissed": "github.dependabot_alert.dismissed",
}
_SECRET_TYPES = {
    "open": "github.secret_scanning_alert.open",
    "resolved": "github.secret_scanning_alert.resolved",
}


def _event_type(feed: Feed, payload: Mapping[str, Any]) -> str:
    state = payload.get("state")
    if feed is Feed.DEPENDABOT:
        return _DEPENDABOT_TYPES.get(state, "github.dependabot_alert.unknown")  # type: ignore[arg-type]
    if feed is Feed.SECRET_SCANNING:
        return _SECRET_TYPES.get(state, "github.secret_scanning_alert.unknown")  # type: ignore[arg-type]
    action = payload.get("action")
    if not isinstance(action, str):
        return "github.audit_log.other"
    if action == "repo.access" and payload.get("visibility") == "public":
        return "github.audit_log.repo_made_public"
    category = action.split(".", 1)[0]
    return f"github.audit_log.{category if _CATEGORY.fullmatch(category) else 'other'}"


def raw_record(feed: Feed, item: object, salt: str | None = None) -> RawRecord:
    """Un élément de l'API réduit aux champs utilisés, textes nettoyés, secret masqué.

    C'est ce payload qui est conservé dans `raw_events` : le secret en clair n'y entre jamais.
    Le secret détecté est lu ici une seule fois, en entier, pour en tirer le masque 4 + 4
    (affichage) et, avec le sel de l'organisation, l'empreinte salée (corrélation,
    `clearsoc_shared.fingerprint`). Sans valeur complète ou sans sel : le masque seul.
    """
    if not isinstance(item, Mapping):
        return RawRecord(MALFORMED_EVENT_TYPE, {})
    payload = _trim(item, _SPECS[feed])
    if feed is Feed.SECRET_SCANNING:
        secret = item.get("secret")
        if isinstance(secret, str):
            identity = protect_credential(secret, salt)
            payload["secret_masked"] = _clean(identity.masked)
            if identity.fingerprint is not None:
                payload["secret_fingerprint"] = identity.fingerprint
    return RawRecord(_event_type(feed, payload), payload)


# --- Normalisation vers l'OCSF ------------------------------------------------------------

_CVE = re.compile(r"CVE-\d{4}-\d{4,7}")
_GHSA = re.compile(r"GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}")
_SHA = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_ACTION = re.compile(r"[a-z][a-z0-9_]{0,39}(?:\.[a-z0-9_]{1,60}){0,3}")
_DOCUMENT_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")
_COUNTRY = re.compile(r"[A-Z]{2}")
# Horodatage du journal d'audit, en millisecondes : de la création de GitHub à 2100.
_MIN_MS, _MAX_MS = 1_199_145_600_000, 4_102_444_800_000

_ADVISORY_SEVERITY = {
    "low": OcsfSeverity.LOW,
    "medium": OcsfSeverity.MEDIUM,
    "moderate": OcsfSeverity.MEDIUM,
    "high": OcsfSeverity.HIGH,
    "critical": OcsfSeverity.CRITICAL,
}
_DISMISSED_REASONS = {
    "fix_started": "correctif en cours",
    "inaccurate": "alerte inexacte",
    "no_bandwidth": "pas le temps de la traiter",
    "not_used": "dépendance non utilisée",
    "tolerable_risk": "risque jugé acceptable",
}
_RESOLUTIONS = {
    "revoked": "secret révoqué",
    "false_positive": "faux positif",
    "wont_fix": "ne sera pas corrigé",
    "used_in_tests": "utilisé dans des tests",
    "pattern_edited": "motif de détection modifié",
    "pattern_deleted": "motif de détection supprimé",
}
# API Activity (6003) : Create 1, Read 2, Update 3, Delete 4, Other 99.
_VERBS: tuple[tuple[tuple[str, ...], int], ...] = (
    (("create", "add", "invite", "import"), 1),
    (("clone", "fetch", "download", "read", "view", "export"), 2),
    (("destroy", "delete", "remove", "revoke"), 4),
    (
        (
            "update",
            "change",
            "rename",
            "access",
            "edit",
            "transfer",
            "set",
            "enable",
            "disable",
            "archive",
            "unarchive",
            "promote",
            "demote",
        ),
        3,
    ),
)
_ACTIVITY_CREATE, _ACTIVITY_CLOSE, _ACTIVITY_OTHER = 1, 3, 99


def _mapping(value: object) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _int(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < 2**53:
        return None
    return value


def _time(value: object) -> datetime | None:
    if not isinstance(value, str) or len(value) > 40:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed.astimezone(UTC) if parsed.tzinfo is not None else None


def _epoch_ms(value: object) -> datetime | None:
    millis = _int(value)
    if millis is None or not _MIN_MS <= millis <= _MAX_MS:
        return None
    return datetime.fromtimestamp(millis / 1000, tz=UTC)


def _ip(value: object) -> str | None:
    if not isinstance(value, str) or len(value) > 45:
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _match(pattern: re.Pattern[str], value: object) -> str | None:
    return value if isinstance(value, str) and pattern.fullmatch(value) else None


def _repository(payload: Mapping[str, Any]) -> tuple[dict[str, Any], str, int]:
    """La ressource OCSF d'un dépôt, son nom affichable et son identifiant (requis)."""
    repo = payload.get("repository")
    if not isinstance(repo, Mapping):
        raise ValueError("dépôt absent")
    name = _text(repo.get("full_name")) or _text(repo.get("name"))
    uid = _int(repo.get("id"))
    if name is None or uid is None:
        raise ValueError("dépôt sans nom ni identifiant")
    resource: dict[str, Any] = {"type": "repository", "name": name, "uid": str(uid)}
    visibility = repo.get("visibility")
    if visibility in ("public", "private", "internal"):
        resource["visibility"] = visibility
    elif repo.get("private") is True:
        resource["visibility"] = "private"
    elif repo.get("private") is False:
        resource["visibility"] = "public"
    return resource, name, uid


def _cvss(advisory: Mapping[str, Any]) -> float | None:
    """Score CVSS v3, sinon l'ancien champ `cvss`, sinon v4. 0 = pas de score chez GitHub."""
    severities = _mapping(advisory.get("cvss_severities"))
    for candidate in (
        _mapping(severities.get("cvss_v3")),
        _mapping(advisory.get("cvss")),
        _mapping(severities.get("cvss_v4")),
    ):
        score = candidate.get("score")
        if (
            isinstance(score, int | float)
            and not isinstance(score, bool)
            and math.isfinite(score)
            and 0 < score <= 10
        ):
            return round(float(score), 1)
    return None


def _event(data: dict[str, Any]) -> OcsfEvent:
    data["message"] = _truncate(data["message"], MAX_MESSAGE_LENGTH)
    finding = data.get("finding")
    if finding is not None and finding.get("title"):
        finding["title"] = _truncate(finding["title"], MAX_NAME_LENGTH)
    return parse_ocsf(data)


def _dependabot(payload: Mapping[str, Any]) -> OcsfEvent:
    state = payload.get("state")
    if state not in _DEPENDABOT_TYPES:
        raise ValueError("état d'alerte Dependabot inconnu")
    resource, repo, repo_uid = _repository(payload)
    number = _int(payload.get("number"))
    dependency = _mapping(payload.get("dependency"))
    package_data = _mapping(dependency.get("package"))
    package_name = _text(package_data.get("name"))
    if number is None or package_name is None:
        raise ValueError("alerte Dependabot sans numéro ni paquet")
    ecosystem = _text(package_data.get("ecosystem"), 40)
    advisory = _mapping(payload.get("security_advisory"))
    cve = _match(_CVE, advisory.get("cve_id"))
    reference = cve or _match(_GHSA, advisory.get("ghsa_id"))
    fixed = _text(
        _mapping(_mapping(payload.get("security_vulnerability")).get("first_patched_version")).get(
            "identifier"
        ),
        64,
    )
    package: dict[str, Any] = {"name": package_name}
    if fixed:
        package["fixed_in_version"] = fixed
    in_ecosystem = f"{package_name} ({ecosystem})" if ecosystem else package_name
    ref = f" {reference}" if reference else ""

    finding: dict[str, Any] = {"types": [], "package": package}
    if cve:
        finding["cve_uids"] = [cve]
    manifest = _text(dependency.get("manifest_path"))
    if manifest:
        finding["file_path"] = manifest

    if state == "open":
        when = _time(payload.get("created_at"))
        severity = _ADVISORY_SEVERITY.get(advisory.get("severity"), OcsfSeverity.UNKNOWN)  # type: ignore[arg-type]
        activity = _ACTIVITY_CREATE
        score = _cvss(advisory)
        if score is not None:
            finding["cvss_score"] = score
        finding["title"] = f"Vulnérabilité{ref} dans {package_name}"
        named = reference or "une vulnérabilité"
        message = f"Dependabot signale {named} dans {in_ecosystem}, utilisé par le dépôt {repo}."
    else:
        when = _time(payload.get(f"{state}_at")) or _time(payload.get("updated_at"))
        # Fermée : une information. Sans score CVSS, aucune règle de vulnérabilité ne joue.
        severity, activity = OcsfSeverity.INFORMATIONAL, _ACTIVITY_CLOSE
        if state == "fixed":
            finding["title"] = f"Vulnérabilité{ref} corrigée dans {package_name}"
            named = reference or "la vulnérabilité"
            message = (
                f"Dependabot indique que {named} est corrigée dans {in_ecosystem} sur le dépôt"
                f" {repo}."
            )
        else:
            finding["title"] = f"Alerte{ref} ignorée pour {package_name}"
            how = " automatiquement" if state == "auto_dismissed" else ""
            reason = _DISMISSED_REASONS.get(payload.get("dismissed_reason"))  # type: ignore[arg-type]
            motive = f" (motif : {reason})" if reason and state == "dismissed" else ""
            message = (
                f"L'alerte Dependabot{ref} sur {in_ecosystem} a été ignorée{how} dans le dépôt"
                f" {repo}{motive}."
            )
    if when is None:
        raise ValueError("alerte Dependabot sans date")

    data: dict[str, Any] = {
        "class_uid": OcsfClass.VULNERABILITY_FINDING.value,
        "category_uid": OcsfCategory.FINDINGS.value,
        "activity_id": activity,
        "severity_id": severity.value,
        "time": when.isoformat(),
        "message": message,
        "metadata": {
            "service": Service.GITHUB.value,
            "product": "Dependabot",
            "original_event_id": f"dependabot:{repo_uid}:{number}:{state}",
        },
        "resource": resource,
        "finding": finding,
    }
    if cve:
        data["vulnerabilities"] = [{"cve": {"uid": cve}}]
    return _event(data)


def _secret(payload: Mapping[str, Any]) -> OcsfEvent:
    state = payload.get("state")
    if state not in _SECRET_TYPES:
        raise ValueError("état d'alerte de secret inconnu")
    resource, repo, repo_uid = _repository(payload)
    number = _int(payload.get("number"))
    if number is None:
        raise ValueError("alerte de secret sans numéro")
    masked = payload.get("secret_masked")
    credential = masked if isinstance(masked, str) and MASK in masked else None
    validity = payload.get("validity")
    location = _mapping(payload.get("first_location_detected"))
    path = _text(location.get("path"))
    commit = _match(_SHA, location.get("commit_sha"))

    finding: dict[str, Any] = {"types": []}
    if path:
        finding["file_path"] = path
    if commit:
        finding["commit_uid"] = commit
    if credential:
        finding["credential_uid"] = credential
    fingerprint = _match(FINGERPRINT_PATTERN, payload.get("secret_fingerprint"))
    if fingerprint:
        finding["credential_fingerprint"] = fingerprint
    if validity in ("active", "inactive"):
        finding["validity"] = validity

    if state == "open":
        when = _time(payload.get("created_at"))
        kind = credential_kind(credential, None)
        label = kind.label[:1].upper() + kind.label[1:]
        exposed, article = ("exposée", "une") if kind.feminine else ("exposé", "un")
        severity = OcsfSeverity.CRITICAL if validity == "active" else OcsfSeverity.HIGH
        activity = _ACTIVITY_CREATE
        finding["types"] = [FindingType.SECRET_EXPOSED.value]
        finding["title"] = f"{label} {exposed} dans le dépôt {repo}"
        where = f" (fichier {path})" if path else ""
        public = (
            " Il a aussi été repéré publiquement." if payload.get("publicly_leaked") is True else ""
        )
        message = (
            f"Le secret scanning de GitHub a détecté {article} {kind.label} dans le dépôt"
            f" {repo}{where}.{public}"
        )
    else:
        when = _time(payload.get("resolved_at")) or _time(payload.get("updated_at"))
        # Résolue : plus une exposition. Sans `secret-exposed`, R-SECRET-EXPOSED ne joue pas.
        severity, activity = OcsfSeverity.INFORMATIONAL, _ACTIVITY_CLOSE
        reason = _RESOLUTIONS.get(payload.get("resolution"))  # type: ignore[arg-type]
        finding["title"] = f"Alerte de secret fermée dans le dépôt {repo}" + (
            f" ({reason})" if reason else ""
        )
        message = (
            f"L'alerte de secret scanning n° {number} du dépôt {repo} a été fermée"
            + (f" : {reason}" if reason else "")
            + "."
        )
    if when is None:
        raise ValueError("alerte de secret sans date")

    return _event(
        {
            "class_uid": OcsfClass.DETECTION_FINDING.value,
            "category_uid": OcsfCategory.FINDINGS.value,
            "activity_id": activity,
            "severity_id": severity.value,
            "time": when.isoformat(),
            "message": message,
            "metadata": {
                "service": Service.GITHUB.value,
                "product": "Secret scanning",
                "original_event_id": f"secret_scanning:{repo_uid}:{number}:{state}",
            },
            "resource": resource,
            "finding": finding,
        }
    )


def _activity(action: str) -> int:
    verb = action.rsplit(".", 1)[-1]
    for prefixes, activity in _VERBS:
        if verb.startswith(prefixes):
            return activity
    return _ACTIVITY_OTHER


def _audit(payload: Mapping[str, Any]) -> OcsfEvent:
    action = _match(_ACTION, payload.get("action"))
    document = _match(_DOCUMENT_ID, payload.get("_document_id"))
    when = _epoch_ms(payload.get("@timestamp")) or _epoch_ms(payload.get("created_at"))
    if action is None or document is None or when is None:
        raise ValueError("entrée du journal d'audit sans action, identifiant ni date")
    actor_name = _text(payload.get("actor"))
    ip = _ip(payload.get("actor_ip"))
    country = _match(_COUNTRY, _mapping(payload.get("actor_location")).get("country_code"))
    repo = _text(payload.get("repo"))
    org = _text(payload.get("org"))
    user = _text(payload.get("user"))

    data: dict[str, Any] = {
        "time": when.isoformat(),
        "metadata": {
            "service": Service.GITHUB.value,
            "product": "Journal d'audit",
            "original_event_id": f"audit_log:{document}",
        },
    }
    actor = {k: v for k, v in (("user", actor_name), ("ip", ip)) if v}
    if actor:
        data["actor"] = actor
    if ip:
        data["src_endpoint"] = {"ip": ip, **({"geo": {"country_code": country}} if country else {})}
    if repo:
        data["resource"] = {"type": "repository", "name": repo}
    elif org:
        data["resource"] = {"type": "organization", "name": org}

    who = actor_name or "Un membre"
    if action == "repo.access" and payload.get("visibility") == "public" and repo:
        # Un dépôt rendu public : une exposition (R-PUBLIC-EXPOSURE), déduite du journal.
        data["resource"]["visibility"] = "public"
        data.update(
            class_uid=OcsfClass.DETECTION_FINDING.value,
            category_uid=OcsfCategory.FINDINGS.value,
            activity_id=_ACTIVITY_CREATE,
            severity_id=OcsfSeverity.MEDIUM.value,
            message=f"{who} a rendu public le dépôt {repo} (journal d'audit GitHub).",
            finding={
                "title": f"Dépôt {repo} rendu public",
                "types": [FindingType.PUBLIC_EXPOSURE.value],
            },
        )
        return _event(data)

    target = repo or org or "l'organisation"
    by = f" par {actor_name}" if actor_name else ""
    about = f" (utilisateur {user})" if user else ""
    data.update(
        class_uid=OcsfClass.API_ACTIVITY.value,
        category_uid=OcsfCategory.APPLICATION.value,
        activity_id=_activity(action),
        severity_id=OcsfSeverity.INFORMATIONAL.value,
        message=f"Journal d'audit GitHub : {action}{by} sur {target}{about}.",
    )
    return _event(data)


def normalize_record(record: RawRecord) -> OcsfEvent:
    """`RawRecord` (issu de `raw_record`) → OCSF. Fonction pure : lève `ValueError` sinon."""
    kind = record.event_type
    if kind.startswith("github.dependabot_alert."):
        return _dependabot(record.payload)
    if kind.startswith("github.secret_scanning_alert."):
        return _secret(record.payload)
    if kind.startswith("github.audit_log."):
        return _audit(record.payload)
    raise ValueError("élément GitHub inexploitable")


def _record_time(feed: Feed, payload: Mapping[str, Any]) -> datetime | None:
    if feed is Feed.AUDIT_LOG:
        return _epoch_ms(payload.get("@timestamp"))
    return _time(payload.get("updated_at")) or _time(payload.get("created_at"))


# --- Curseur et pagination ----------------------------------------------------------------

_CURSOR_VALUE = re.compile(r"[A-Za-z0-9+/=_%.-]{1,512}")
_LINK = re.compile(r'<([^<>\s]{1,2048})>\s*;\s*rel="([a-z ]{1,40})"')
_LINK_PATH = re.compile(
    r"/(?:orgs/[A-Za-z0-9-]{1,39}|organizations/\d{1,20})"
    r"/(?:dependabot/alerts|secret-scanning/alerts|audit-log)"
)
_FEED_SUFFIX = {
    Feed.DEPENDABOT: "/dependabot/alerts",
    Feed.SECRET_SCANNING: "/secret-scanning/alerts",
    Feed.AUDIT_LOG: "/audit-log",
}
_MAX_CURSOR_PAGES = 10_000


@dataclass(frozen=True)
class _Position:
    """Où reprendre dans un flux : le curseur `after` de GitHub, ou un numéro de page."""

    feed: Feed
    after: str | None = None
    page: int | None = None
    pages: int = 0

    def dump(self) -> str:
        data: dict[str, Any] = {"feed": self.feed.value, "pages": self.pages}
        if self.after is not None:
            data["after"] = self.after
        if self.page is not None:
            data["page"] = self.page
        return json.dumps(data, separators=(",", ":"))

    @classmethod
    def load(cls, raw: str | None) -> "_Position | None":
        """`None` : début de la synchronisation (contrôle du jeton). Un curseur abîmé fait
        repartir du début plutôt que d'être cru."""
        if raw is None:
            return None
        try:
            data = json.loads(raw) if len(raw) <= 4_096 else None
        except ValueError:
            data = None
        position = cls._from(data)
        if position is None:
            log.warning("Curseur GitHub illisible : la synchronisation repart du début")
        return position

    @classmethod
    def _from(cls, data: object) -> "_Position | None":
        if not isinstance(data, dict):
            return None
        raw_feed = data.get("feed")
        if raw_feed not in set(Feed):
            return None
        feed = Feed(raw_feed)
        after, page, pages = data.get("after"), data.get("page"), data.get("pages", 0)
        if after is not None and _match(_CURSOR_VALUE, after) is None:
            return None
        if page is not None and not (_int(page) and page <= _MAX_CURSOR_PAGES):
            return None
        if _int(pages) is None or pages > _MAX_CURSOR_PAGES:
            return None
        return cls(feed, after, page, pages)


def _next_feed(feed: Feed) -> str | None:
    index = FEEDS.index(feed) + 1
    return _Position(FEEDS[index]).dump() if index < len(FEEDS) else None


def _next_position(headers: httpx.Headers, feed: Feed) -> tuple[str | None, int | None] | None:
    """Le curseur de la page suivante, lu dans `Link`. L'URL n'est jamais appelée : on n'en
    garde que `after` (ou `page`), après avoir vérifié qu'elle désigne bien ce flux."""
    link = headers.get("link")
    if not link or len(link) > 4_096:
        return None
    for target, rels in _LINK.findall(link):
        if "next" not in rels.split():
            continue
        try:
            parts = urlsplit(target)
            query = parse_qs(parts.query, keep_blank_values=True, max_num_fields=10)
        except ValueError:
            return None
        if (
            parts.scheme != "https"
            or parts.netloc != API_HOST
            or not _LINK_PATH.fullmatch(parts.path)
            or not parts.path.endswith(_FEED_SUFFIX[feed])
        ):
            return None
        afters, pages = query.get("after"), query.get("page")
        if afters:
            if len(afters) != 1 or _match(_CURSOR_VALUE, afters[0]) is None:
                return None
            return afters[0], None
        if pages and len(pages) == 1 and pages[0].isdigit() and len(pages[0]) <= 5:
            return None, int(pages[0])
        return None
    return None


# --- HTTP ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class _Response:
    status: int
    headers: httpx.Headers
    body: bytes


def _allowed(url: httpx.URL) -> bool:
    return url.scheme == "https" and url.host == API_HOST and url.port is None and not url.userinfo


def _bounded_int(value: str | None) -> int | None:
    return int(value) if value is not None and re.fullmatch(r"\d{1,12}", value) else None


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("clé dupliquée")
        result[key] = value
    return result


def _reject_constant(name: str) -> object:
    raise ValueError("constante JSON interdite")


def _decode(response: _Response) -> object:
    content_type = response.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if content_type != "application/json":
        raise TransientError(MALFORMED_RESPONSE)
    try:
        return json.loads(
            response.body.decode("utf-8"),
            object_pairs_hook=_unique_keys,
            parse_constant=_reject_constant,
        )
    except (ValueError, RecursionError):
        raise TransientError(MALFORMED_RESPONSE) from None


_SCOPE = re.compile(r"[a-z_:]{1,40}")
_UNREADABLE_SCOPE = "portée illisible"


def _classic_scopes(headers: httpx.Headers) -> tuple[str, ...] | None:
    """Portées d'un jeton classique (`X-OAuth-Scopes`). `None` : jeton à granularité fine."""
    raw = headers.get("x-oauth-scopes")
    if raw is None:
        return None
    if len(raw) > 2_000:
        return (_UNREADABLE_SCOPE,)
    return tuple(s.strip() for s in raw.split(",") if s.strip())


def _excessive(scopes: tuple[str, ...]) -> tuple[str, ...]:
    """Portées au-delà de la lecture. Une valeur de forme inconnue n'est pas recopiée."""
    named = {s for s in scopes if _SCOPE.fullmatch(s) and s not in ALLOWED_CLASSIC_SCOPES}
    unreadable = any(not _SCOPE.fullmatch(s) for s in scopes)
    return tuple(sorted(named)) + ((_UNREADABLE_SCOPE,) if unreadable else ())


class GithubConnector(BaseConnector):
    SERVICE: ClassVar[Service] = Service.GITHUB
    DISPLAY_NAME: ClassVar[str] = "GitHub"
    REQUIRED_PERMISSIONS: ClassVar[tuple[Permission, ...]] = (
        PERMISSION_DEPENDABOT,
        PERMISSION_SECRET_SCANNING,
        PERMISSION_METADATA,
        PERMISSION_ADMINISTRATION,
    )
    # 1 200 appels par heure au plus : sous le quota du journal d'audit (1 750) et de l'API (5 000).
    RATE_LIMIT: ClassVar[RateLimit] = RateLimit(max_calls=20, per_seconds=60)
    POLL_INTERVAL: ClassVar[timedelta] = timedelta(minutes=5)
    BACKFILL_DAYS: ClassVar[int] = 90

    def __init__(
        self, context: ConnectorContext, *, transport: httpx.AsyncBaseTransport | None = None
    ) -> None:
        super().__init__(context)
        self._transport = transport
        self._client: httpx.AsyncClient | None = None
        self._credentials: GithubCredentials | None = None

    def use_transport(self, transport: httpx.AsyncBaseTransport) -> None:
        """Transport HTTP de remplacement (tests), avant `connect()`."""
        self._transport = transport

    async def connect(self) -> None:
        try:
            self._credentials = GithubCredentials.parse(self.context.credentials)
        except InvalidGithubCredentials:
            raise PermanentError(CREDENTIALS_UNREADABLE) from None
        self._client = httpx.AsyncClient(
            base_url=API_BASE,
            transport=self._transport,
            timeout=REQUEST_TIMEOUT,
            follow_redirects=False,
            # Ni proxy ni certificats tirés de l'environnement : un seul hôte, toujours le même.
            trust_env=False,
            limits=httpx.Limits(max_connections=4, max_keepalive_connections=2),
            headers={
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": API_VERSION,
                "User-Agent": USER_AGENT,
            },
        )

    async def disconnect(self) -> None:
        if self._client is not None:
            await self._client.aclose()
        self._client = None
        self._credentials = None

    def normalize(self, record: RawRecord) -> OcsfEvent:
        return normalize_record(record)

    # --- Synchronisation ---

    async def fetch_page(self, *, since: datetime, cursor: str | None, backfill: bool) -> Page:
        position = _Position.load(cursor)
        if position is None:
            await self._check_token()
            return Page([], _Position(FEEDS[0]).dump())
        return await self._feed_page(position, since=since, backfill=backfill)

    async def _check_token(self) -> None:
        """Jeton accepté, organisation visible, et pas de portée d'écriture détectable."""
        response = await self._get(self._org_path(), {})
        self._raise_for(response, None)
        if not isinstance(_decode(response), dict):
            raise TransientError(MALFORMED_RESPONSE)
        scopes = _classic_scopes(response.headers)
        excessive = _excessive(scopes) if scopes is not None else ()
        if excessive:
            raise PermanentError(TOKEN_TOO_BROAD.format(scopes=", ".join(excessive[:8])))

    async def _feed_page(self, position: _Position, *, since: datetime, backfill: bool) -> Page:
        feed = position.feed
        path, params = self._request(feed, since=since, backfill=backfill)
        if position.after is not None:
            params["after"] = position.after
        elif position.page is not None:
            params["page"] = str(position.page)
        response = await self._get(path, params)
        if not self._raise_for(response, feed):
            await self.report_feature(feed, available=False, message=_UNAVAILABLE[feed])
            log.info(
                "Flux GitHub %s indisponible (HTTP %d)",
                feed.value,
                response.status,
                extra={"source_id": str(self.context.source.source_id)},
            )
            return Page([], _next_feed(feed))
        items = _decode(response)
        if not isinstance(items, list) or len(items) > MAX_ITEMS_PER_PAGE:
            raise TransientError(MALFORMED_RESPONSE)
        await self.report_feature(feed, available=True)

        # Backfill des alertes : celles qui sont ouvertes, quel que soit leur âge (l'exposition
        # actuelle). Sinon, tri par mise à jour décroissante : on s'arrête à `since`.
        cutoff = None if backfill and feed is not Feed.AUDIT_LOG else since
        records: list[RawRecord] = []
        exhausted = False
        for item in items:
            record = raw_record(feed, item, self.context.entity_salt)
            when = _record_time(feed, record.payload)
            if cutoff is not None and when is not None and when < cutoff:
                exhausted = True
                continue
            records.append(record)

        following = None if exhausted else _next_position(response.headers, feed)
        pages = position.pages + 1
        if following is not None and pages >= MAX_PAGES_PER_FEED:
            log.warning(
                "Flux GitHub %s tronqué à %d pages pour cette synchronisation",
                feed.value,
                pages,
                extra={"source_id": str(self.context.source.source_id)},
            )
            following = None
        if following is None:
            return Page(records, _next_feed(feed))
        after, page = following
        return Page(records, _Position(feed, after, page, pages).dump())

    def _org_path(self) -> str:
        return f"/orgs/{quote(self._require_credentials().organization, safe='')}"

    def _request(
        self, feed: Feed, *, since: datetime, backfill: bool
    ) -> tuple[str, dict[str, str]]:
        params = {"per_page": str(PER_PAGE)}
        if feed is Feed.AUDIT_LOG:
            params |= {
                "phrase": f"created:>={since.astimezone(UTC).date().isoformat()}",
                "order": "desc",
                "include": "web",
            }
        else:
            if backfill:
                params["state"] = "open"
            params |= {"sort": "updated", "direction": "desc"}
        return self._org_path() + _FEED_SUFFIX[feed], params

    # --- Droits ---

    async def validate_permissions(self) -> PermissionReport:
        """Ce qui est vérifiable : le jeton, l'organisation, les portées d'un jeton classique,
        et chaque flux (une requête `per_page=1`). Les droits d'un jeton à granularité fine ne
        sont pas lisibles par l'API : le rapport le dit (risque R-3)."""
        credentials = self._require_credentials()
        missing: list[str] = []
        excessive: tuple[str, ...] = ()

        def probe(path: str, params: dict[str, str]) -> Callable[[], Awaitable[_Response]]:
            return lambda: self._get(path, params)

        try:
            response = await self.call(probe(self._org_path(), {}))
            self._raise_for(response, None)
            scopes = _classic_scopes(response.headers)
            excessive = _excessive(scopes) if scopes is not None else ()
            for feed in FEEDS:
                path = self._org_path() + _FEED_SUFFIX[feed]
                answer = await self.call(probe(path, {"per_page": "1"}))
                if not self._raise_for(answer, feed):
                    missing.append(_FEED_PERMISSION[feed].name)
        except PermanentError as exc:
            return PermissionReport(
                ok=False, missing=tuple(missing), excessive=excessive, message=exc.user_message
            )
        note = _CLASSIC_NOTE if credentials.is_classic else _FINE_GRAINED_NOTE
        if excessive:
            message = TOKEN_TOO_BROAD.format(scopes=", ".join(excessive[:8]))
        elif missing:
            message = f"Indisponible : {', '.join(missing)}. {note}"
        else:
            message = note
        return PermissionReport(
            ok=not excessive, missing=tuple(missing), excessive=excessive, message=message
        )

    # --- HTTP ---

    def _require_credentials(self) -> GithubCredentials:
        if self._credentials is None:
            raise RuntimeError("connect() doit être appelé avant tout appel à GitHub")
        return self._credentials

    async def _get(self, url: str, params: Mapping[str, str]) -> _Response:
        """Un GET vers api.github.com, et nulle part ailleurs, à la réponse bornée."""
        client = self._client
        credentials = self._require_credentials()
        if client is None:
            raise RuntimeError("connect() doit être appelé avant tout appel à GitHub")
        request = client.build_request("GET", url, params=dict(params))
        if not _allowed(request.url):
            raise PermanentError(_FORBIDDEN_URL)
        # Le jeton n'est ajouté qu'une fois l'hôte vérifié.
        request.headers["Authorization"] = f"Bearer {credentials.token}"
        try:
            response = await client.send(request, stream=True)
        except httpx.HTTPError:
            raise TransientError(UNREACHABLE) from None
        try:
            declared = _bounded_int(response.headers.get("content-length"))
            if declared is not None and declared > MAX_RESPONSE_BYTES:
                raise PermanentError(RESPONSE_TOO_LARGE)
            body = bytearray()
            async for chunk in response.aiter_bytes():
                body += chunk
                if len(body) > MAX_RESPONSE_BYTES:
                    raise PermanentError(RESPONSE_TOO_LARGE)
        except httpx.HTTPError:
            raise TransientError(UNREACHABLE) from None
        finally:
            await response.aclose()
        return _Response(response.status_code, response.headers, bytes(body))

    def _rate_limit_delay(self, response: _Response) -> float | None:
        retry_after = _bounded_int(response.headers.get("retry-after"))
        if retry_after is not None:
            return min(MAX_RATE_LIMIT_WAIT, max(1.0, float(retry_after)))
        if response.headers.get("x-ratelimit-remaining") == "0":
            reset = _bounded_int(response.headers.get("x-ratelimit-reset"))
            if reset is None:
                return DEFAULT_RATE_LIMIT_WAIT
            wait = reset - int(self.context.clock().timestamp())
            return min(MAX_RATE_LIMIT_WAIT, max(1.0, float(wait)))
        return None

    def _raise_for(self, response: _Response, feed: Feed | None) -> bool:
        """`True` : réponse exploitable. `False` : flux facultatif indisponible (offre, droit).
        Sinon, l'erreur adaptée. Rien de la réponse n'entre dans le message."""
        status = response.status
        if 200 <= status < 300:
            return True
        if status == 401:
            raise PermanentError(TOKEN_REJECTED)
        if status in (403, 429):
            delay = self._rate_limit_delay(response)
            if delay is not None or status == 429:
                raise TransientError(
                    RATE_LIMITED,
                    retry_after=delay if delay is not None else DEFAULT_RATE_LIMIT_WAIT,
                )
        if status >= 500:
            raise TransientError(UNREACHABLE)
        if status in (403, 404, 410, 422, 451):
            if feed is None:
                raise PermanentError(ORGANIZATION_UNREACHABLE)
            if feed is Feed.DEPENDABOT:
                raise PermanentError(
                    {404: ORGANIZATION_UNREACHABLE, 422: DEPENDABOT_DISABLED}.get(
                        status, DEPENDABOT_FORBIDDEN
                    )
                )
            return False
        # Redirection (jamais suivie), 400 et autres : réponse inattendue.
        raise TransientError(MALFORMED_RESPONSE)

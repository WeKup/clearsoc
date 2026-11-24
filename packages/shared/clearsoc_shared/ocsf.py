"""Sous-ensemble OCSF de la Phase 1, avec des bornes strictes.

Tout ce qui entre est hostile, y compris le contenu des logs. Un événement normalisé
est donc borné AVANT d'être stocké ou publié :

- taille totale (`MAX_EVENT_BYTES`), profondeur (`MAX_DEPTH`), nombre de clés par objet
  (`MAX_KEYS`) et de nœuds (`MAX_NODES`) ;
- longueur de chaque chaîne (`MAX_STRING_LENGTH` par défaut, plus court par champ) ;
- aucun champ inconnu, aucun caractère de contrôle dans les identifiants.

Un événement hors bornes lève `OcsfValidationError`. Son message dit QUOI est refusé
(chemin du champ, règle violée) mais ne recopie JAMAIS la valeur : elle peut être un
secret, et l'erreur finit dans les logs et la file des échecs.

Les agents ne lisent que ce format. Aucun nom de source n'y est utilisé comme logique.
"""

import ipaddress
import json
import re
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from enum import IntEnum, StrEnum
from typing import Annotated, Any, Literal, get_args

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    StrictInt,
    StringConstraints,
    ValidationError,
)

from clearsoc_shared.enums import Service

# --- Bornes ------------------------------------------------------------------

MAX_EVENT_BYTES = 32 * 1024
MAX_DEPTH = 6
MAX_KEYS = 64
MAX_NODES = 512
MAX_STRING_LENGTH = 2_048
MAX_MESSAGE_LENGTH = 2_000
MAX_NAME_LENGTH = 256
MAX_IP_LENGTH = 45  # IPv6 complète avec suffixe IPv4 incorporé
MAX_LIST_ITEMS = 16

_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
_CONTROL_CHARS_KEEP_NEWLINES = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


# --- Vocabulaire -------------------------------------------------------------
# Valeurs OCSF 1.x utilisées par les règles de l'Agent Triage. Un connecteur qui veut qu'une
# règle s'applique produit ces valeurs : les agents ne connaissent rien d'autre.


class OcsfCategory(IntEnum):
    FINDINGS = 2
    IDENTITY_ACCESS = 3
    NETWORK = 4
    APPLICATION = 6


class OcsfClass(IntEnum):
    BASE_EVENT = 0
    SECURITY_FINDING = 2001
    VULNERABILITY_FINDING = 2002
    COMPLIANCE_FINDING = 2003
    DETECTION_FINDING = 2004
    AUTHENTICATION = 3002
    NETWORK_ACTIVITY = 4001
    HTTP_ACTIVITY = 4002
    API_ACTIVITY = 6003


class OcsfSeverity(IntEnum):
    UNKNOWN = 0
    INFORMATIONAL = 1
    LOW = 2
    MEDIUM = 3
    HIGH = 4
    CRITICAL = 5
    FATAL = 6


class OcsfStatus(IntEnum):
    """`status_id` : issue de l'activité (une connexion réussie ou refusée)."""

    UNKNOWN = 0
    SUCCESS = 1
    FAILURE = 2


class FindingType(StrEnum):
    """Valeurs de `finding.types` reconnues par les règles.

    OCSF laisse ce champ libre : ClearSOC fixe ce petit vocabulaire, que chaque connecteur
    emploie pour décrire ses findings (une alerte de secret scanning donne `secret-exposed`).
    """

    SECRET_EXPOSED = "secret-exposed"  # noqa: S105 - un type de finding, pas un secret
    PUBLIC_EXPOSURE = "public-exposure"
    # Placent une attaque sur la carte (D-16) ; ne changent pas la sévérité.
    RECON = "recon"
    DDOS = "ddos"
    API_ABUSE = "api-abuse"
    # Lecture massive de données (copie d'un bucket…) : choisit le texte, pas la sévérité (2.7).
    EXFILTRATION = "exfiltration"


class OcsfValidationError(ValueError):
    """Événement hors bornes ou invalide. `problems` liste les chemins fautifs, sans valeurs."""

    def __init__(self, problems: Sequence[str]) -> None:
        self.problems = tuple(problems)
        shown = "; ".join(self.problems[:10])
        more = f" (+{len(self.problems) - 10} autres)" if len(self.problems) > 10 else ""
        super().__init__(f"Événement OCSF rejeté : {shown}{more}")


# --- Contrôle structurel d'une donnée brute ----------------------------------

_UNKNOWN_KEY = "<clé inconnue>"


def _safe_part(part: object) -> str:
    """Un chemin d'erreur ne nomme que les champs du schéma : une clé reçue est une donnée
    hostile (ce peut être un secret), on ne la recopie pas."""
    if isinstance(part, int):
        return str(part)
    return part if isinstance(part, str) and part in _SCHEMA_FIELDS else _UNKNOWN_KEY


def check_bounds(
    value: object,
    *,
    max_bytes: int = MAX_EVENT_BYTES,
    max_nodes: int = MAX_NODES,
    max_string_length: int = MAX_STRING_LENGTH,
    storable: bool = False,
) -> None:
    """Vérifie taille, profondeur et longueur des chaînes d'une donnée JSON, sans récursion.

    Itératif exprès : une imbrication de 100 000 niveaux ne doit pas faire planter le
    consumer avec une RecursionError. La profondeur (`MAX_DEPTH`) et le nombre de clés par
    objet (`MAX_KEYS`) sont fixes ; la taille, le nombre de valeurs et la longueur des
    chaînes peuvent être élargis pour un payload brut (`check_raw_payload`).

    `storable` : refuse aussi ce que PostgreSQL ne sait pas stocker en JSONB (caractère NUL)
    ou en UTF-8 (demi-surrogate isolé, que `json.loads` accepte pourtant).
    """
    size = 0
    nodes = 0
    stack: list[tuple[object, int, str]] = [(value, 1, "$")]
    while stack:
        item, depth, path = stack.pop()
        nodes += 1
        if nodes > max_nodes:
            raise OcsfValidationError([f"événement trop volumineux : plus de {max_nodes} valeurs"])
        if depth > MAX_DEPTH + 1:
            raise OcsfValidationError([f"{path}: profondeur supérieure à {MAX_DEPTH}"])
        if isinstance(item, str):
            if len(item) > max_string_length:
                raise OcsfValidationError(
                    [f"{path}: chaîne de plus de {max_string_length} caractères"]
                )
            if storable and not _storable(item):
                raise OcsfValidationError([f"{path}: caractère non stockable"])
            size += len(item.encode("utf-8", errors="replace"))
        elif isinstance(item, Mapping):
            if len(item) > MAX_KEYS:
                raise OcsfValidationError([f"{path}: plus de {MAX_KEYS} clés"])
            for key, child in item.items():
                if not isinstance(key, str) or len(key) > MAX_NAME_LENGTH:
                    raise OcsfValidationError([f"{path}: clé invalide ou trop longue"])
                if storable and not _storable(key):
                    raise OcsfValidationError([f"{path}: clé non stockable"])
                size += len(key)
                stack.append((child, depth + 1, f"{path}.{_safe_part(key)}"))
        elif isinstance(item, list | tuple):
            if len(item) > MAX_KEYS:
                raise OcsfValidationError([f"{path}: plus de {MAX_KEYS} éléments"])
            for index, child in enumerate(item):
                stack.append((child, depth + 1, f"{path}[{index}]"))
        else:
            size += 8
        if size > max_bytes:
            raise OcsfValidationError([f"événement de plus de {max_bytes} octets"])


def _storable(text: str) -> bool:
    if "\x00" in text:
        return False
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


# Payload brut (`raw_events.payload`) : mêmes profondeur et nombre de clés que l'OCSF, mais la
# taille suit celle du body accepté par le webhook (256 Ko) au lieu des 32 Ko d'un événement.
MAX_RAW_PAYLOAD_BYTES = 256 * 1024
MAX_RAW_PAYLOAD_NODES = 16_384


def check_raw_payload(value: object) -> None:
    """Bornes d'un payload brut avant stockage : objet JSON, profondeur et clés bornées."""
    if not isinstance(value, Mapping):
        raise OcsfValidationError(["$: un objet JSON est attendu"])
    check_bounds(
        value,
        max_bytes=MAX_RAW_PAYLOAD_BYTES,
        max_nodes=MAX_RAW_PAYLOAD_NODES,
        max_string_length=MAX_RAW_PAYLOAD_BYTES,
        storable=True,
    )


# --- Types bornés ------------------------------------------------------------


def _no_control_chars(value: str) -> str:
    if _CONTROL_CHARS.search(value):
        raise ValueError("control_characters")
    return value


def _message_chars(value: str) -> str:
    # Un message de log peut être multiligne ; les autres caractères de contrôle sont refusés.
    if _CONTROL_CHARS_KEEP_NEWLINES.search(value):
        raise ValueError("control_characters")
    return value


def _canonical_ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        raise ValueError("invalid_ip") from None


def _only_text_or_datetime(value: object) -> object:
    # Pas d'epoch numérique : une date ambiguë (secondes ou millisecondes) est refusée.
    if not isinstance(value, str | datetime):
        raise ValueError("time_must_be_iso_string")
    return value


def _to_utc(value: datetime) -> datetime:
    return value.astimezone(UTC)


ShortText = Annotated[
    str,
    StringConstraints(min_length=1, max_length=MAX_NAME_LENGTH),
    AfterValidator(_no_control_chars),
]
Message = Annotated[
    str,
    StringConstraints(max_length=MAX_MESSAGE_LENGTH),
    AfterValidator(_message_chars),
]
IpAddress = Annotated[
    str,
    StringConstraints(min_length=2, max_length=MAX_IP_LENGTH),
    AfterValidator(_canonical_ip),
]
UtcDatetime = Annotated[
    AwareDatetime,
    BeforeValidator(_only_text_or_datetime),
    AfterValidator(_to_utc),
]


class _OcsfModel(BaseModel):
    """Aucun champ inconnu : un champ non prévu est une erreur, pas un passager clandestin."""

    model_config = ConfigDict(extra="forbid", frozen=True)


# --- Schéma ------------------------------------------------------------------


# Empreinte salée d'une credential (`clearsoc_shared.fingerprint`), calculée par le connecteur
# sur la valeur complète avant le masquage. Seule clé de corrélation sur une credential.
Fingerprint = Annotated[str, StringConstraints(pattern=r"^hmac-sha256:[0-9a-f]{64}$")]


class Actor(_OcsfModel):
    user: ShortText | None = None
    ip: IpAddress | None = None
    # Credential utilisée par l'acteur (OCSF `actor.user.credential_uid`, par exemple l'ID d'une
    # clé d'accès), MASQUÉE par le connecteur : affichage seulement, ne corrèle jamais.
    credential_uid: ShortText | None = None
    credential_fingerprint: Fingerprint | None = None


class GeoLocation(_OcsfModel):
    country_code: Annotated[str, StringConstraints(pattern=r"^[A-Z]{2}$")] | None = None
    country_name: ShortText | None = None
    lat: Annotated[float, Field(ge=-90, le=90, allow_inf_nan=False)] | None = None
    lon: Annotated[float, Field(ge=-180, le=180, allow_inf_nan=False)] | None = None


class Endpoint(_OcsfModel):
    ip: IpAddress | None = None
    geo: GeoLocation | None = None


class Resource(_OcsfModel):
    type: ShortText | None = None
    name: ShortText | None = None
    uid: ShortText | None = None
    # Visibilité déclarée par la source (dépôt public ou privé…). Absente = inconnue.
    visibility: Literal["public", "private", "internal"] | None = None


# Identifiant CVE (MITRE) : année sur 4 chiffres, numéro de 4 chiffres ou plus.
CveUid = Annotated[str, StringConstraints(pattern=r"^CVE-\d{4}-\d{4,19}$")]


class Package(_OcsfModel):
    """Composant vulnérable (OCSF `vulnerabilities[].affected_packages[]`)."""

    name: ShortText
    version: ShortText | None = None
    fixed_in_version: ShortText | None = None


class Finding(_OcsfModel):
    """Détail d'un finding (vulnérabilité, secret exposé, configuration)."""

    title: ShortText | None = None
    # Identité du finding chez la source, stable d'une mise à jour à l'autre (OCSF
    # `finding_info.uid`) : une réémission du même finding est reconnue sans logique de source.
    uid: ShortText | None = None
    types: Annotated[list[ShortText], Field(max_length=MAX_LIST_ITEMS)] = Field(
        default_factory=list
    )
    cvss_score: Annotated[float, Field(ge=0, le=10, allow_inf_nan=False)] | None = None
    cve_uids: Annotated[list[CveUid], Field(max_length=MAX_LIST_ITEMS)] = Field(
        default_factory=list
    )
    # Vulnérabilité : le composant touché et la version qui corrige.
    package: Package | None = None
    # Où le finding a été constaté : fichier (manifeste, fichier qui contient un secret) et commit.
    file_path: ShortText | None = None
    commit_uid: ShortText | None = None
    # Secret exposé : son identifiant (masqué par le connecteur) et sa validité si la source la
    # vérifie. Absente = inconnue : un template n'affirme jamais qu'un secret est actif sans elle.
    credential_uid: ShortText | None = None
    credential_fingerprint: Fingerprint | None = None
    validity: Literal["active", "inactive"] | None = None


class Cve(_OcsfModel):
    uid: CveUid


class Vulnerability(_OcsfModel):
    """OCSF `vulnerabilities[]` : la CVE d'une vulnérabilité, dans son champ dédié.

    Le connecteur la fournit explicitement (décision 2.8) : l'API la lit ici, jamais dans un
    titre. `finding.cve_uids` reste rempli avec les mêmes valeurs pour les templates (2.7).
    """

    cve: Cve


class Metadata(_OcsfModel):
    service: Service
    product: ShortText | None = None
    original_event_id: ShortText | None = None


class OcsfEvent(_OcsfModel):
    class_uid: Annotated[StrictInt, Field(ge=0, le=9_999)]
    category_uid: Annotated[StrictInt, Field(ge=0, le=99)]
    activity_id: Annotated[StrictInt, Field(ge=0, le=99)]
    severity_id: Annotated[StrictInt, Field(ge=0, le=6)]
    status_id: Annotated[StrictInt, Field(ge=0, le=99)] | None = None
    time: UtcDatetime
    # Événement agrégé par la source (OCSF `count`, `start_time`, `end_time`) : un finding qui
    # résume 214 lectures entre deux instants. Absents = un événement unique, à `time`.
    count: Annotated[StrictInt, Field(ge=1, le=1_000_000_000)] | None = None
    start_time: UtcDatetime | None = None
    end_time: UtcDatetime | None = None
    message: Message
    metadata: Metadata
    actor: Actor | None = None
    src_endpoint: Endpoint | None = None
    resource: Resource | None = None
    finding: Finding | None = None
    # Absent (et non vide) quand il n'y a pas de vulnérabilité : la forme stockée ne change pas.
    vulnerabilities: Annotated[list[Vulnerability], Field(max_length=MAX_LIST_ITEMS)] | None = None

    def to_json_dict(self) -> dict[str, Any]:
        """Forme stockée dans `raw_events.normalized` (dates ISO « Z », champs vides omis)."""
        data: dict[str, Any] = self.model_dump(mode="json", exclude_none=True)
        return data


# --- Points d'entrée ---------------------------------------------------------


def _problem(error: Mapping[str, Any]) -> str:
    path = ".".join(_safe_part(part) for part in error["loc"]) or "$"
    ctx = error.get("ctx") or {}
    limits = ", ".join(f"{k}={v}" for k, v in ctx.items() if isinstance(v, int | float | str))
    code = str(error["type"])
    if code == "value_error":
        # Nos validateurs lèvent ValueError("<code>") : on garde le code, jamais la valeur.
        code = str(error.get("msg", code)).removeprefix("Value error, ")
    return f"{path}: {code}" + (f" ({limits})" if limits and code != "literal_error" else "")


def parse_ocsf(data: object) -> OcsfEvent:
    """Valide une donnée déjà décodée. Lève `OcsfValidationError` si elle est hors bornes."""
    check_bounds(data)
    try:
        return OcsfEvent.model_validate(data)
    except ValidationError as exc:
        errors = exc.errors(include_input=False, include_url=False, include_context=True)
        raise OcsfValidationError([_problem(e) for e in errors]) from None


def _reject_constant(name: str) -> object:
    raise ValueError(f"constante JSON interdite : {name}")


def parse_ocsf_json(raw: str | bytes) -> OcsfEvent:
    """Valide un texte JSON : la taille est contrôlée AVANT le décodage."""
    if len(raw) > MAX_EVENT_BYTES:
        raise OcsfValidationError([f"événement de plus de {MAX_EVENT_BYTES} octets"])
    try:
        data = json.loads(raw, parse_constant=_reject_constant)
    except RecursionError:
        raise OcsfValidationError([f"profondeur supérieure à {MAX_DEPTH}"]) from None
    except (ValueError, UnicodeDecodeError):
        raise OcsfValidationError(["JSON invalide"]) from None
    return parse_ocsf(data)


def _schema_fields(model: type[BaseModel], seen: set[type[BaseModel]]) -> set[str]:
    names: set[str] = set()
    if model in seen:
        return names
    seen.add(model)
    for name, field in model.model_fields.items():
        names.add(name)
        for sub in _model_types(field.annotation):
            names |= _schema_fields(sub, seen)
    return names


def _model_types(annotation: object) -> list[type[BaseModel]]:
    found: list[type[BaseModel]] = []
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        found.append(annotation)
    for arg in get_args(annotation):
        found += _model_types(arg)
    return found


_SCHEMA_FIELDS = frozenset(_schema_fields(OcsfEvent, set()))

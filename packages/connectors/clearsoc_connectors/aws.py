"""Connecteur AWS (D-11) : findings GuardDuty et événements de gestion CloudTrail d'une région,
lus avec la clé d'accès d'un utilisateur IAM dédié en lecture seule.

Ce qui est lu, et ce qui ne l'est pas :
- **GuardDuty** (socle) : les findings non archivés, triés par mise à jour décroissante. La
  lecture massive d'objets S3 vient d'ici (`Exfiltration:S3/*`, protection S3 de GuardDuty) :
  CloudTrail LookupEvents ne voit pas les lectures d'objets. GuardDuty non activé dans la
  région (aucun détecteur) : la fonctionnalité est marquée indisponible
  (`GUARDDUTY_DISABLED`), la source reste en ligne et CloudTrail continue. Accès refusé :
  erreur de source, avec les permissions à ajouter.
- **CloudTrail** (complément) : `LookupEvents` sur les événements de gestion EN ÉCRITURE
  (`ReadOnly=false`) des 90 derniers jours au plus, ce que l'API permet. Ce sont eux qui
  portent `userIdentity.accessKeyId` (corrélation avec une clé exposée) et `ConsoleLogin`
  (brute force sur la console). Accès refusé : fonctionnalité indisponible, GuardDuty continue.
- **Événements de services globaux** (IAM, STS par son endpoint global, CloudFront, et les
  connexions à la console par l'endpoint global) : AWS les enregistre en **us-east-1**, quelle
  que soit la région de la source. La même source les y lit, automatiquement, une lecture
  `LookupEvents` par service global (`EventSource`, le seul filtre que l'API accepte avec un
  autre), écritures seulement. Source déjà en us-east-1 : sa lecture régionale les couvre, pas de
  seconde lecture. Même politique IAM. Un événement renvoyé par les deux lectures garde le même
  `original_event_id` : la déduplication du Triage n'en fait qu'une alerte.

Déroulé, une requête (deux pour une page de findings : liste puis détail) par page :
1. STS `GetCallerIdentity` : la clé est-elle valide, et n'est-elle PAS celle du compte root ?
2. GuardDuty (détecteur, puis findings page à page), puis CloudTrail page à page.
Curseur : `{"feed", "detector", "token", "until", "pages"}`, validé à la relecture.

Sécurité :
- **aucun endpoint fourni** : l'utilisateur choisit une région dans une liste blanche
  (`AWS_REGIONS`), botocore en déduit l'endpoint officiel. Les endpoints configurés par
  l'environnement (`AWS_ENDPOINT_URL*`, fichier de config) sont ignorés, FIPS et dual-stack
  désactivés, et chaque client est vérifié à la connexion : un endpoint inattendu est refusé ;
- délais bornés, aucune reprise cachée dans botocore (`max_attempts=1`) : les reprises sont
  celles du socle, avec backoff, et la limite côté client (1 appel par seconde) reste sous celle
  de CloudTrail LookupEvents (2 par seconde) ; pages bornées par flux ;
- le secret n'est jamais journalisé ni recopié. botocore écrit en DEBUG l'en-tête
  `Authorization` de chaque requête, qui porte l'identifiant de clé complet : ses loggers sont
  fixés à WARNING ci-dessous ;
- l'identifiant de clé d'accès lu dans un finding ou un événement (`AccessKeyId`) passe par
  `protect_credential` AVANT tout masquage : masque 4 + 4 et empreinte salée par organisation
  (corrélation avec la même clé exposée sur GitHub). La valeur complète n'est conservée nulle
  part ;
- textes en français, construits à partir des champs structurés ; le `Title` et la
  `Description` (en anglais) de GuardDuty ne sont pas repris.
"""

import asyncio
import json
import logging
import math
import re
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any, ClassVar

import boto3
from botocore.client import BaseClient
from botocore.config import Config
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    NoCredentialsError,
    PartialCredentialsError,
)
from sqlalchemy import insert
from sqlalchemy.ext.asyncio import AsyncSession

from clearsoc_db.models import Source
from clearsoc_shared.crypto import CredentialCipher
from clearsoc_shared.enums import Service, SourceStatus
from clearsoc_shared.fingerprint import FINGERPRINT_PATTERN, protect_credential
from clearsoc_shared.ocsf import (
    FindingType,
    OcsfCategory,
    OcsfClass,
    OcsfEvent,
    OcsfSeverity,
    OcsfStatus,
)
from clearsoc_shared.redact import MASK, mask_secret
from clearsoc_shared.regions import AWS_REGIONS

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
from .sanitize import (
    Spec,
    as_int,
    clean,
    finish_event,
    first,
    ip,
    iso_time,
    mapping,
    match,
    strict_json,
    text,
    trim,
)

log = logging.getLogger("clearsoc.connectors.aws")

# botocore journalise en DEBUG chaque requête signée, en-tête Authorization compris : il porte
# l'identifiant de clé complet (jamais le secret, vérifié par les tests). Ces loggers restent à
# WARNING, même si la racine passe en DEBUG.
for _logger in ("botocore", "boto3", "urllib3", "s3transfer"):
    logging.getLogger(_logger).setLevel(logging.WARNING)

SERVICES = ("sts", "guardduty", "cloudtrail")
# Région où AWS enregistre les événements de services globaux, et les services concernés
# (documentation CloudTrail, « Global service events » et « AWS Management Console sign-in
# events »). Les connexions à la console du compte root ou par l'endpoint global y sont aussi
# enregistrées en partie (d'autres vont en us-east-2, us-west-2, eu-north-1, ap-southeast-2).
GLOBAL_REGION = "us-east-1"
GLOBAL_EVENT_SOURCES = (
    "iam.amazonaws.com",
    "sts.amazonaws.com",
    "signin.amazonaws.com",
    "cloudfront.amazonaws.com",
)
GLOBAL_CLIENT = "cloudtrail-global"
CLIENT_CONFIG = Config(
    connect_timeout=5,
    read_timeout=20,
    # Une seule tentative au total (`max_attempts` compterait les reprises, pas le total) : les
    # reprises (backoff, limite de débit) sont celles du socle.
    retries={"total_max_attempts": 1, "mode": "standard"},
    ignore_configured_endpoint_urls=True,
    use_fips_endpoint=False,
    use_dualstack_endpoint=False,
    max_pool_connections=4,
    user_agent_extra="ClearSOC-connector/1.0",
    # Aucun proxy tiré de l'environnement (`HTTPS_PROXY`…), comme `trust_env=False` pour GitHub ;
    # `verify=True` à la création du client écarte de même `AWS_CA_BUNDLE`. Un proxy d'entreprise
    # sera un réglage explicite, commun à tous les connecteurs.
    proxies={},
)
PAGE_SIZE = 50
MAX_PAGES_PER_FEED = 20  # 1 000 éléments par flux et par synchronisation
MAX_DETAIL_BYTES = 256 * 1024  # un événement CloudTrail fait au plus 256 Ko
THROTTLE_WAIT = 2.0  # secondes ; LookupEvents accepte 2 requêtes par seconde

# Appel → action IAM : la politique fournie (docs/aws-iam-policy.json) couvre exactement ces
# appels. STS GetCallerIdentity ne demande aucune permission (toujours autorisé par AWS).
IAM_ACTIONS = {
    "sts.get_caller_identity": "sts:GetCallerIdentity",
    "guardduty.list_detectors": "guardduty:ListDetectors",
    "guardduty.list_findings": "guardduty:ListFindings",
    "guardduty.get_findings": "guardduty:GetFindings",
    "cloudtrail.lookup_events": "cloudtrail:LookupEvents",
}

# --- Messages montrés à l'utilisateur : jamais une donnée reçue d'AWS -------------------------

CREDENTIALS_UNREADABLE = (
    "Les identifiants AWS de cette source sont incomplets ou illisibles. Indiquez l'identifiant"
    " de clé d'accès (AKIA…), son secret et une région AWS valide."
)
CREDENTIALS_REJECTED = (
    "AWS refuse la clé d'accès : elle est invalide, désactivée ou supprimée. Créez une nouvelle"
    " clé pour l'utilisateur IAM en lecture seule, puis remplacez-la dans la source."
)
ROOT_KEY_REFUSED = (
    "Cette clé d'accès appartient au compte root AWS : ClearSOC la refuse. Supprimez-la, créez"
    " un utilisateur IAM dédié avec la politique en lecture seule fournie, puis renseignez sa"
    " clé d'accès."
)
REGION_NOT_ENABLED = (
    "Cette région AWS n'est pas activée pour le compte. Activez-la dans les réglages du compte,"
    " ou choisissez la région où tournent vos ressources."
)
GUARDDUTY_DISABLED = (
    "GuardDuty n'est pas activé dans cette région. Activez-le depuis la console GuardDuty pour"
    " recevoir ses findings (dont la protection S3) ; CloudTrail reste suivi."
)
GUARDDUTY_FORBIDDEN = (
    "La clé ne peut pas lire GuardDuty. Ajoutez à l'utilisateur IAM les permissions"
    " guardduty:ListDetectors, guardduty:ListFindings et guardduty:GetFindings (politique en"
    " lecture seule fournie)."
)
GLOBAL_EVENTS_FORBIDDEN = (
    "Événements globaux (IAM, connexions à la console) illisibles : AWS les enregistre en"
    " us-east-1, où la clé n'a pas la permission cloudtrail:LookupEvents (une politique limitée"
    " à une région l'empêche). Le reste de la source est suivi."
)
CLOUDTRAIL_FORBIDDEN = (
    "Journal CloudTrail illisible : ajoutez la permission cloudtrail:LookupEvents à"
    " l'utilisateur IAM. Les findings GuardDuty restent suivis."
)
RATE_LIMITED = (
    "AWS limite temporairement le nombre d'appels (CloudTrail : 2 requêtes par seconde). La"
    " synchronisation reprendra automatiquement."
)
UNREACHABLE = "AWS ne répond pas pour le moment. La synchronisation reprendra automatiquement."
MALFORMED_RESPONSE = (
    "AWS a renvoyé une réponse inattendue. La synchronisation reprendra au prochain cycle ; si"
    " l'erreur persiste, contactez le support."
)
ENDPOINT_REFUSED = (
    "Appel refusé : seuls les endpoints officiels d'AWS, dans la région de la source, peuvent"
    " être appelés."
)
_RIGHTS_NOTE = (
    "Les droits d'une clé IAM ne sont pas lisibles sans permission supplémentaire"
    " (iam:SimulatePrincipalPolicy) : vérifiez qu'elle n'a que la politique en lecture seule"
    " fournie."
)

_CREDENTIAL_CODES = frozenset(
    {
        "InvalidClientTokenId",
        "SignatureDoesNotMatch",
        "UnrecognizedClientException",
        "InvalidSignatureException",
        "IncompleteSignature",
        "ExpiredToken",
        "ExpiredTokenException",
        "InvalidAccessKeyId",
        "AuthFailure",
        "MissingAuthenticationToken",
    }
)
_DENIED_CODES = frozenset(
    {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "UnauthorizedException"}
)
_THROTTLE_CODES = frozenset(
    {
        "Throttling",
        "ThrottlingException",
        "TooManyRequestsException",
        "RequestLimitExceeded",
        "RequestThrottled",
        "RequestThrottledException",
        "SlowDown",
        "ProvisionedThroughputExceededException",
    }
)
_OPT_IN_CODES = frozenset({"OptInRequired"})
_SERVER_CODES = frozenset(
    {"InternalFailure", "InternalError", "InternalServerErrorException", "ServiceUnavailable"}
)
# Détecteur supprimé entre deux appels, ou GuardDuty jamais souscrit.
_GUARDDUTY_GONE_CODES = frozenset(
    {"BadRequestException", "ResourceNotFoundException", "SubscriptionRequiredException"}
)


class Feed(StrEnum):
    GUARDDUTY = "guardduty"
    CLOUDTRAIL = "cloudtrail"
    # Événements de services globaux, lus en us-east-1 (source hors us-east-1 seulement).
    CLOUDTRAIL_GLOBAL = "cloudtrail_global"


FEEDS: tuple[Feed, ...] = (Feed.GUARDDUTY, Feed.CLOUDTRAIL, Feed.CLOUDTRAIL_GLOBAL)


def feeds_for(region: str) -> tuple[Feed, ...]:
    """Les flux d'une source : pas de lecture globale séparée pour une source en us-east-1."""
    return tuple(f for f in FEEDS if f is not Feed.CLOUDTRAIL_GLOBAL or region != GLOBAL_REGION)


PERMISSION_LIST_DETECTORS = Permission(
    "guardduty:ListDetectors",
    "Trouver le détecteur GuardDuty de la région ; sans détecteur, ClearSOC signale que"
    " GuardDuty n'est pas activé.",
)
PERMISSION_LIST_FINDINGS = Permission(
    "guardduty:ListFindings",
    "Lister les findings GuardDuty récents (non archivés), sans pouvoir les archiver ni les"
    " modifier.",
)
PERMISSION_GET_FINDINGS = Permission(
    "guardduty:GetFindings",
    "Lire le détail d'un finding : ressource visée, adresse d'origine, clé d'accès utilisée"
    " (conservée masquée et en empreinte).",
)
PERMISSION_LOOKUP_EVENTS = Permission(
    "cloudtrail:LookupEvents",
    "Lire les événements de gestion CloudTrail des 90 derniers jours (connexions à la console,"
    " appels faits avec une clé), sans accès aux données des buckets.",
)
_FEED_PERMISSIONS = {
    Feed.GUARDDUTY: (PERMISSION_LIST_DETECTORS, PERMISSION_LIST_FINDINGS, PERMISSION_GET_FINDINGS),
    Feed.CLOUDTRAIL: (PERMISSION_LOOKUP_EVENTS,),
    Feed.CLOUDTRAIL_GLOBAL: (PERMISSION_LOOKUP_EVENTS,),
}

MALFORMED_EVENT_TYPE = "aws.malformed"


# --- Credentials --------------------------------------------------------------------------------

# Clé longue durée d'un utilisateur IAM (`AKIA`). `ASIA` (temporaire) demande un jeton de
# session : pas en Phase 1 (rôle inter-comptes, phase 2).
_ACCESS_KEY_ID = re.compile(r"AKIA[A-Z0-9]{16}")
_SECRET_ACCESS_KEY = re.compile(r"[A-Za-z0-9/+]{40}")


class InvalidAwsCredentials(ValueError):  # noqa: N818 - comme InvalidGithubCredentials
    """Credentials refusées. Le message nomme le champ, jamais la valeur."""

    def __init__(self, field_name: str) -> None:
        super().__init__(f"{field_name} invalide")
        self.field = field_name


@dataclass(frozen=True)
class AwsCredentials:
    """Clé d'accès d'un utilisateur IAM en lecture seule, et la région suivie."""

    access_key_id: str = field(repr=False)
    secret_access_key: str = field(repr=False)
    region: str

    @classmethod
    def parse(cls, raw: Mapping[str, object]) -> "AwsCredentials":
        key, secret, region = (
            raw.get("access_key_id"),
            raw.get("secret_access_key"),
            raw.get("region"),
        )
        if not isinstance(key, str) or not _ACCESS_KEY_ID.fullmatch(key):
            raise InvalidAwsCredentials("access_key_id")
        if not isinstance(secret, str) or not _SECRET_ACCESS_KEY.fullmatch(secret):
            raise InvalidAwsCredentials("secret_access_key")
        if not isinstance(region, str) or region not in AWS_REGIONS:
            raise InvalidAwsCredentials("region")
        return cls(key, secret, region)

    @property
    def masked_key(self) -> str:
        return mask_secret(self.access_key_id)

    @property
    def account_label(self) -> str:
        """Ce que montre la source : la clé masquée et la région, jamais la clé entière."""
        return f"{self.masked_key} · {self.region}"

    def to_json(self) -> dict[str, str]:
        return {
            "access_key_id": self.access_key_id,
            "secret_access_key": self.secret_access_key,
            "region": self.region,
        }


async def insert_aws_source(
    session: AsyncSession,
    cipher: CredentialCipher,
    organization_id: uuid.UUID,
    *,
    name: str,
    credentials: AwsCredentials,
    created_by: uuid.UUID | None = None,
) -> uuid.UUID:
    """Écrit la source dans la transaction de l'appelant. Le secret n'est stocké que chiffré ;
    la source naît `syncing`, et c'est le poller des agents qui appellera AWS."""
    source_id = uuid.uuid4()
    await session.execute(
        insert(Source).values(
            id=source_id,
            organization_id=organization_id,
            created_by=created_by,
            service=Service.AWS.value,
            name=name,
            account=credentials.account_label,
            region=credentials.region,
            credentials_encrypted=cipher.encrypt_credentials(credentials.to_json()),
            status=SourceStatus.SYNCING.value,
            field_mapping={},
        )
    )
    return source_id


# --- Ce qui est conservé d'un élément (raw_events.payload) ------------------------------------

_REMOTE_IP: Spec = {
    "IpAddressV4": None,
    "Country": {"CountryCode": None},
    "GeoLocation": {"Lat": None, "Lon": None},
}
# `AccessKeyId` n'y figure pas : remplacé par `access_key_masked` et `access_key_fingerprint`.
_GUARDDUTY_SPEC: Spec = {
    "Id": None,
    "Type": None,
    "Severity": None,
    "CreatedAt": None,
    "UpdatedAt": None,
    "Region": None,
    "AccountId": None,
    "Resource": {
        "ResourceType": None,
        "AccessKeyDetails": {"UserName": None, "UserType": None, "PrincipalId": None},
        "S3BucketDetails": [{"Name": None, "Arn": None, "Type": None}],
        "InstanceDetails": {"InstanceId": None},
    },
    "Service": {
        "Count": None,
        "EventFirstSeen": None,
        "EventLastSeen": None,
        "Archived": None,
        "Action": {
            "ActionType": None,
            "AwsApiCallAction": {"Api": None, "ServiceName": None, "RemoteIpDetails": _REMOTE_IP},
            "NetworkConnectionAction": {
                "ConnectionDirection": None,
                "Protocol": None,
                "RemoteIpDetails": _REMOTE_IP,
            },
            "PortProbeAction": {"PortProbeDetails": [{"RemoteIpDetails": _REMOTE_IP}]},
        },
    },
}
_CLOUDTRAIL_SPEC: Spec = {
    "EventId": None,
    "EventName": None,
    "EventSource": None,
    "EventTime": None,
    "ReadOnly": None,
    "Username": None,
    "Resources": [{"ResourceType": None, "ResourceName": None}],
}
# Détail (`CloudTrailEvent`, texte JSON) : ni `requestParameters`, ni `errorMessage` (ils citent
# des valeurs, parfois des secrets), ni `accessKeyId` (empreinte seulement).
_CLOUDTRAIL_DETAIL_SPEC: Spec = {
    "eventTime": None,
    "eventSource": None,
    "eventName": None,
    "awsRegion": None,
    "sourceIPAddress": None,
    "userAgent": None,
    "errorCode": None,
    "readOnly": None,
    "eventType": None,
    "recipientAccountId": None,
    "userIdentity": {
        "type": None,
        "arn": None,
        "accountId": None,
        "userName": None,
        "principalId": None,
    },
    "responseElements": {"ConsoleLogin": None},
}


def _protect_key(payload: dict[str, Any], value: object, salt: str | None) -> None:
    if not isinstance(value, str):
        return
    identity = protect_credential(value, salt)
    payload["access_key_masked"] = clean(identity.masked)
    if identity.fingerprint is not None:
        payload["access_key_fingerprint"] = identity.fingerprint


def _detail(value: object) -> Mapping[str, Any] | None:
    if not isinstance(value, str) or len(value) > MAX_DETAIL_BYTES:
        return None
    try:
        parsed = strict_json(value)
    except ValueError:
        return None
    return parsed if isinstance(parsed, Mapping) else None


_EVENT_NAME = re.compile(r"[A-Za-z0-9]{1,128}")


def raw_record(feed: Feed, item: object, salt: str | None = None) -> RawRecord:
    """Un élément réduit aux champs utilisés, textes nettoyés. L'identifiant de clé d'accès est
    lu ici une seule fois, en entier, pour son masque et son empreinte (avec le sel)."""
    if not isinstance(item, Mapping):
        return RawRecord(MALFORMED_EVENT_TYPE, {})
    if feed is Feed.GUARDDUTY:
        payload = trim(item, _GUARDDUTY_SPEC)
        key = mapping(mapping(item.get("Resource")).get("AccessKeyDetails")).get("AccessKeyId")
        _protect_key(payload, key, salt)
        count = as_int(mapping(item.get("Service")).get("Count")) or 1
        action = "updated" if count > 1 else "created"
        return RawRecord(f"aws.guardduty_finding.{action}", payload)

    payload = trim(item, _CLOUDTRAIL_SPEC)
    detail = _detail(item.get("CloudTrailEvent"))
    if detail is not None:
        payload["detail"] = trim(detail, _CLOUDTRAIL_DETAIL_SPEC)
    key = mapping(mapping(detail).get("userIdentity")).get("accessKeyId") or item.get("AccessKeyId")
    _protect_key(payload, key, salt)
    name = payload.get("EventName") or mapping(payload.get("detail")).get("eventName")
    if name == "ConsoleLogin":
        kind = "console_login"
    elif mapping(payload.get("detail")).get("errorCode"):
        kind = "api_call_failed"
    else:
        kind = "api_call"
    return RawRecord(f"aws.cloudtrail_event.{kind}", payload)


# --- Normalisation ------------------------------------------------------------------------------

_FINDING_ID = re.compile(r"[A-Za-z0-9]{1,64}")
_FINDING_TYPE = re.compile(r"[A-Za-z0-9:/._!&-]{1,128}")
_INSTANCE_ID = re.compile(r"i-[0-9a-f]{8,17}")
_BUCKET_ARN = re.compile(r"arn:aws:s3:::[a-z0-9.-]{3,63}")
_COUNTRY = re.compile(r"[A-Z]{2}")
_EVENT_ID = re.compile(r"[A-Za-z0-9-]{1,64}")
_EVENT_SOURCE = re.compile(r"([a-z0-9-]{1,64})\.amazonaws\.com")
_ERROR_CODE = re.compile(r"[A-Za-z0-9._-]{1,128}")

# Types GuardDuty connus : (titre, groupe nominal pour le message, types ClearSOC).
_KNOWN_FINDINGS: dict[str, tuple[str, str, tuple[FindingType, ...]]] = {
    "Exfiltration:S3/AnomalousBehavior": (
        "Lecture anormale d'objets S3",
        "une lecture anormale d'objets S3",
        (FindingType.EXFILTRATION,),
    ),
    "Exfiltration:S3/MaliciousIPCaller": (
        "Lecture d'objets S3 depuis une adresse malveillante",
        "une lecture d'objets S3 depuis une adresse malveillante",
        (FindingType.EXFILTRATION,),
    ),
    "UnauthorizedAccess:IAMUser/MaliciousIPCaller": (
        "Appel d'API depuis une adresse malveillante",
        "un appel d'API depuis une adresse malveillante",
        (),
    ),
    "UnauthorizedAccess:IAMUser/MaliciousIPCaller.Custom": (
        "Appel d'API depuis une adresse de la liste de menaces",
        "un appel d'API depuis une adresse de la liste de menaces",
        (),
    ),
    "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS": (
        "Identifiants d'une instance utilisés hors d'AWS",
        "l'utilisation hors d'AWS des identifiants d'une instance",
        (),
    ),
    "UnauthorizedAccess:IAMUser/ConsoleLoginSuccess.B": (
        "Connexion à la console inhabituelle",
        "une connexion inhabituelle à la console",
        (),
    ),
    "UnauthorizedAccess:EC2/SSHBruteForce": (
        "Brute force SSH sur une instance EC2",
        "un brute force SSH",
        (),
    ),
    "UnauthorizedAccess:EC2/RDPBruteForce": (
        "Brute force RDP sur une instance EC2",
        "un brute force RDP",
        (),
    ),
    "Policy:S3/BucketAnonymousAccessGranted": (
        "Bucket S3 ouvert aux accès anonymes",
        "l'ouverture d'un bucket S3 aux accès anonymes",
        (FindingType.PUBLIC_EXPOSURE,),
    ),
    "Policy:S3/BucketPublicAccessGranted": (
        "Bucket S3 rendu public",
        "un bucket S3 rendu public",
        (FindingType.PUBLIC_EXPOSURE,),
    ),
    "Policy:S3/BucketBlockPublicAccessDisabled": (
        "Blocage de l'accès public désactivé sur un bucket S3",
        "la désactivation du blocage de l'accès public d'un bucket S3",
        (FindingType.PUBLIC_EXPOSURE,),
    ),
    "Policy:IAMUser/RootCredentialUsage": (
        "Utilisation des identifiants root",
        "une utilisation des identifiants root",
        (),
    ),
}
# Sinon, d'après le but de la menace (`ThreatPurpose:…`).
_PURPOSES: dict[str, tuple[str, str]] = {
    "Backdoor": ("Porte dérobée", "une porte dérobée"),
    "Behavior": ("Comportement inhabituel", "un comportement inhabituel"),
    "CredentialAccess": ("Vol d'identifiants", "une tentative de vol d'identifiants"),
    "CryptoCurrency": ("Minage de cryptomonnaie", "du minage de cryptomonnaie"),
    "DefenseEvasion": ("Contournement des défenses", "un contournement des défenses"),
    "Discovery": ("Reconnaissance", "une reconnaissance"),
    "Execution": ("Exécution suspecte", "une exécution suspecte"),
    "Exfiltration": ("Exfiltration de données", "une exfiltration de données"),
    "Impact": ("Atteinte aux ressources", "une atteinte aux ressources"),
    "InitialAccess": ("Accès initial", "une tentative d'accès initial"),
    "PenTest": ("Outil de test d'intrusion", "l'usage d'un outil de test d'intrusion"),
    "Persistence": ("Persistance", "une tentative de persistance"),
    "Policy": ("Configuration à risque", "une configuration à risque"),
    "PrivilegeEscalation": ("Élévation de privilèges", "une élévation de privilèges"),
    "Recon": ("Reconnaissance", "une reconnaissance"),
    "Stealth": ("Dissimulation", "une tentative de dissimulation"),
    "Trojan": ("Cheval de Troie", "un cheval de Troie"),
    "UnauthorizedAccess": ("Accès non autorisé", "un accès non autorisé"),
}
_UNKNOWN_PURPOSE = ("Menace détectée", "une menace")


def _describe(finding_type: str) -> tuple[str, str, list[str]]:
    known = _KNOWN_FINDINGS.get(finding_type) or _KNOWN_FINDINGS.get(finding_type.split("!", 1)[0])
    if known is not None:
        title, phrase, known_types = known
        return title, phrase, [t.value for t in known_types]
    purpose = finding_type.split(":", 1)[0]
    title, phrase = _PURPOSES.get(purpose, _UNKNOWN_PURPOSE)
    found: list[str] = []
    if purpose in ("Recon", "Discovery"):
        found.append(FindingType.RECON.value)
    elif purpose == "Exfiltration":
        found.append(FindingType.EXFILTRATION.value)
    if "DenialOfService" in finding_type:
        found.append(FindingType.DDOS.value)
    return title, phrase, found


def _severity(value: object) -> OcsfSeverity:
    """Échelle GuardDuty : 1 à 3,9 faible, 4 à 6,9 moyenne, 7 à 8,9 élevée, 9 à 10 critique."""
    if isinstance(value, bool) or not isinstance(value, int | float) or not math.isfinite(value):
        return OcsfSeverity.UNKNOWN
    if not 0 < value <= 10:
        return OcsfSeverity.UNKNOWN
    if value < 4:
        return OcsfSeverity.LOW
    if value < 7:
        return OcsfSeverity.MEDIUM
    if value < 9:
        return OcsfSeverity.HIGH
    return OcsfSeverity.CRITICAL


def _coordinate(value: object, bound: float) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    number = float(value)
    return number if math.isfinite(number) and -bound <= number <= bound else None


def _remote(action: Mapping[str, Any]) -> Mapping[str, Any]:
    for kind in ("AwsApiCallAction", "NetworkConnectionAction"):
        found = mapping(mapping(action.get(kind)).get("RemoteIpDetails"))
        if found:
            return found
    probes = mapping(action.get("PortProbeAction")).get("PortProbeDetails")
    return mapping(first(probes).get("RemoteIpDetails"))


def _endpoint(remote: Mapping[str, Any]) -> dict[str, Any] | None:
    address = ip(remote.get("IpAddressV4"))
    if address is None:
        return None
    geo: dict[str, Any] = {}
    country = match(_COUNTRY, mapping(remote.get("Country")).get("CountryCode"))
    if country:
        geo["country_code"] = country
    location = mapping(remote.get("GeoLocation"))
    lat, lon = _coordinate(location.get("Lat"), 90), _coordinate(location.get("Lon"), 180)
    if lat is not None and lon is not None:
        geo |= {"lat": lat, "lon": lon}
    return {"ip": address, **({"geo": geo} if geo else {})}


def _credential(payload: Mapping[str, Any]) -> dict[str, str]:
    found: dict[str, str] = {}
    masked = payload.get("access_key_masked")
    if isinstance(masked, str) and MASK in masked and len(masked) <= 64:
        found["credential_uid"] = masked
    fingerprint = match(FINGERPRINT_PATTERN, payload.get("access_key_fingerprint"))
    if fingerprint:
        found["credential_fingerprint"] = fingerprint
    return found


def _guardduty(payload: Mapping[str, Any]) -> OcsfEvent:
    finding_id = match(_FINDING_ID, payload.get("Id"))
    finding_type = match(_FINDING_TYPE, payload.get("Type"))
    when = iso_time(payload.get("UpdatedAt"))
    if finding_id is None or finding_type is None or when is None:
        raise ValueError("finding GuardDuty sans identifiant, type ni date")
    service = mapping(payload.get("Service"))
    count = as_int(service.get("Count")) or 1
    resource_data = mapping(payload.get("Resource"))
    key_details = mapping(resource_data.get("AccessKeyDetails"))
    user = text(key_details.get("UserName"))
    credential = _credential(payload)

    resource: dict[str, Any] | None = None
    where = ""
    kind = resource_data.get("ResourceType")
    if kind == "S3Bucket":
        bucket = first(resource_data.get("S3BucketDetails"))
        name = text(bucket.get("Name"))
        if name:
            resource = {"type": "s3-bucket", "name": name}
            arn = match(_BUCKET_ARN, bucket.get("Arn"))
            if arn:
                resource["uid"] = arn
            where = f" sur le bucket {name}"
    elif kind == "Instance":
        instance = match(
            _INSTANCE_ID, mapping(resource_data.get("InstanceDetails")).get("InstanceId")
        )
        if instance:
            resource = {"type": "ec2-instance", "name": instance, "uid": instance}
            where = f" sur l'instance {instance}"
    elif kind == "AccessKey" and user:
        resource = {"type": "iam-user", "name": user}

    endpoint = _endpoint(_remote(mapping(service.get("Action"))))
    title, phrase, types = _describe(finding_type)
    by = f", par {user}" if user else ""
    with_key = (
        f" avec la clé {credential['credential_uid']}" if "credential_uid" in credential else ""
    )
    origin = f", depuis {endpoint['ip']}" if endpoint else ""

    data: dict[str, Any] = {
        "class_uid": OcsfClass.DETECTION_FINDING.value,
        "category_uid": OcsfCategory.FINDINGS.value,
        "activity_id": 2 if count > 1 else 1,  # Update / Create
        "severity_id": _severity(payload.get("Severity")).value,
        "time": when.isoformat(),
        "message": f"GuardDuty signale {phrase}{where}{by}{with_key}{origin}.",
        "metadata": {
            "service": Service.AWS.value,
            "product": "GuardDuty",
            "original_event_id": f"guardduty:{finding_id}:{count}",
        },
        "finding": {"title": f"{title} ({finding_type})", "uid": finding_id, "types": types},
    }
    if count > 1:
        data["count"] = count
        start, end = iso_time(service.get("EventFirstSeen")), iso_time(service.get("EventLastSeen"))
        if start and end and start <= end:
            data |= {"start_time": start.isoformat(), "end_time": end.isoformat()}
    actor = {**({"user": user} if user else {}), **credential}
    if actor:
        data["actor"] = actor
    if endpoint:
        data["src_endpoint"] = endpoint
    if resource:
        data["resource"] = resource
    return finish_event(data)


# API Activity (6003) : Create 1, Read 2, Update 3, Delete 4, Other 99 — d'après le verbe.
_VERBS: tuple[tuple[tuple[str, ...], int], ...] = (
    (("Create", "Put", "Add", "Attach", "Run", "Start", "Import", "Register", "Upload", "Copy"), 1),
    (("Get", "List", "Describe", "Lookup", "Head", "Search", "Download"), 2),
    (("Delete", "Remove", "Detach", "Terminate", "Stop", "Revoke", "Deregister",
      "Disassociate"), 4),
    (("Update", "Modify", "Set", "Enable", "Disable", "Change", "Reset", "Tag", "Untag",
      "Associate", "Replace", "Restore", "Authorize"), 3),
)  # fmt: skip


def _activity(name: str) -> int:
    for prefixes, activity in _VERBS:
        if name.startswith(prefixes):
            return activity
    return 99


def _cloudtrail(payload: Mapping[str, Any]) -> OcsfEvent:
    detail = mapping(payload.get("detail"))
    event_id = match(_EVENT_ID, payload.get("EventId"))
    name = match(_EVENT_NAME, payload.get("EventName") or detail.get("eventName"))
    when = iso_time(payload.get("EventTime")) or iso_time(detail.get("eventTime"))
    if event_id is None or name is None or when is None:
        raise ValueError("événement CloudTrail sans identifiant, nom ni date")
    source = _EVENT_SOURCE.fullmatch(str(payload.get("EventSource") or detail.get("eventSource")))
    group = source.group(1) if source else None
    identity = mapping(detail.get("userIdentity"))
    user = text(identity.get("userName")) or text(payload.get("Username"))
    address = ip(detail.get("sourceIPAddress"))
    error = match(_ERROR_CODE, detail.get("errorCode"))
    credential = _credential(payload)
    origin = f" depuis {address}" if address else ""

    data: dict[str, Any] = {
        "time": when.isoformat(),
        "severity_id": OcsfSeverity.INFORMATIONAL.value,
        "metadata": {
            "service": Service.AWS.value,
            "product": "CloudTrail",
            "original_event_id": f"cloudtrail:{event_id}",
        },
    }
    actor = {**({"user": user} if user else {}), **credential}
    if actor:
        data["actor"] = actor
    if address:
        data["src_endpoint"] = {"ip": address}

    if name == "ConsoleLogin":
        outcome = mapping(detail.get("responseElements")).get("ConsoleLogin")
        if outcome == "Success" and not error:
            status, sentence = OcsfStatus.SUCCESS, "Connexion à la console AWS réussie"
        elif outcome == "Failure" or error:
            status, sentence = OcsfStatus.FAILURE, "Échec de connexion à la console AWS"
        else:
            status, sentence = OcsfStatus.UNKNOWN, "Connexion à la console AWS"
        who = f" pour {user}" if user else ""
        data.update(
            class_uid=OcsfClass.AUTHENTICATION.value,
            category_uid=OcsfCategory.IDENTITY_ACCESS.value,
            activity_id=1,  # Logon
            status_id=status.value,
            message=f"{sentence}{who}{origin}.",
        )
        return finish_event(data)

    resource = first(payload.get("Resources"))
    resource_name, resource_type = (
        text(resource.get("ResourceName")),
        text(resource.get("ResourceType")),
    )
    if resource_name:
        data["resource"] = {
            **({"type": resource_type} if resource_type else {}),
            "name": resource_name,
        }
    service = f" ({group})" if group else ""
    by = f" par {user}" if user else " par un appelant inconnu"
    with_key = (
        f" avec la clé {credential['credential_uid']}" if "credential_uid" in credential else ""
    )
    refused = f", refusé ({error})" if error else ""
    origin_text = f", depuis {address}" if address else ""
    data.update(
        class_uid=OcsfClass.API_ACTIVITY.value,
        category_uid=OcsfCategory.APPLICATION.value,
        activity_id=_activity(name),
        status_id=(OcsfStatus.FAILURE if error else OcsfStatus.SUCCESS).value,
        message=f"CloudTrail : {name}{service}{by}{with_key}{origin_text}{refused}.",
    )
    return finish_event(data)


def normalize_record(record: RawRecord) -> OcsfEvent:
    """`RawRecord` (issu de `raw_record`) → OCSF. Fonction pure : lève `ValueError` sinon."""
    if record.event_type.startswith("aws.guardduty_finding."):
        return _guardduty(record.payload)
    if record.event_type.startswith("aws.cloudtrail_event."):
        return _cloudtrail(record.payload)
    raise ValueError("élément AWS inexploitable")


# --- Curseur --------------------------------------------------------------------------------------

_DETECTOR = re.compile(r"[a-f0-9]{32}")
_TOKEN = re.compile(r"[\x21-\x7e]{1,4096}")
_ARN = re.compile(r"arn:aws:(?:iam|sts)::\d{12}:[A-Za-z0-9+=,.@_/:-]{1,512}")
_ACCOUNT = re.compile(r"\d{12}")
_MAX_CURSOR_PAGES = 10_000


@dataclass(frozen=True)
class _Position:
    feed: Feed
    detector: str | None = None
    token: str | None = None
    until: datetime | None = None
    pages: int = 0
    # Lecture globale : rang du service dans GLOBAL_EVENT_SOURCES.
    index: int = 0

    def dump(self) -> str:
        data: dict[str, Any] = {"feed": self.feed.value, "pages": self.pages}
        if self.index:
            data["index"] = self.index
        if self.detector:
            data["detector"] = self.detector
        if self.token:
            data["token"] = self.token
        if self.until:
            data["until"] = self.until.isoformat()
        return json.dumps(data, separators=(",", ":"))

    @classmethod
    def load(cls, raw: str | None) -> "_Position | None":
        """`None` : début de la synchronisation (contrôle de l'identité). Un curseur abîmé fait
        repartir du début plutôt que d'être cru."""
        if raw is None:
            return None
        try:
            data = strict_json(raw) if len(raw) <= 8_192 else None
        except ValueError:
            data = None
        position = cls._from(data)
        if position is None:
            log.warning("Curseur AWS illisible : la synchronisation repart du début")
        return position

    @classmethod
    def _from(cls, data: object) -> "_Position | None":
        if not isinstance(data, dict) or data.get("feed") not in set(Feed):
            return None
        detector, token, until = data.get("detector"), data.get("token"), data.get("until")
        pages, index = data.get("pages", 0), data.get("index", 0)
        if as_int(index) is None or index >= len(GLOBAL_EVENT_SOURCES):
            return None
        if detector is not None and match(_DETECTOR, detector) is None:
            return None
        if token is not None and match(_TOKEN, token) is None:
            return None
        parsed_until = iso_time(until) if until is not None else None
        if until is not None and parsed_until is None:
            return None
        if as_int(pages) is None or pages > _MAX_CURSOR_PAGES:
            return None
        return cls(Feed(data["feed"]), detector, token, parsed_until, pages, index)


def _is_write(event: object) -> bool:
    """Événement en écriture (`ReadOnly=false`). Un élément malformé est gardé : `normalize`
    le refusera et il sera compté, comme ailleurs."""
    if not isinstance(event, Mapping):
        return True
    return event.get("ReadOnly") != "true"


class _Unavailable(Exception):  # noqa: N818 - un état, pas une erreur de source
    """Flux facultatif indisponible : marqué dans `sync_state.features`, jamais remonté."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


# (service, région) → client boto3.
ClientFactory = Callable[[str, str], Any]


class AwsConnector(BaseConnector):
    SERVICE: ClassVar[Service] = Service.AWS
    DISPLAY_NAME: ClassVar[str] = "AWS"
    REQUIRED_PERMISSIONS: ClassVar[tuple[Permission, ...]] = (
        PERMISSION_LIST_DETECTORS,
        PERMISSION_LIST_FINDINGS,
        PERMISSION_GET_FINDINGS,
        PERMISSION_LOOKUP_EVENTS,
    )
    # 1 appel par seconde au plus : sous la limite de CloudTrail LookupEvents (2 par seconde).
    RATE_LIMIT: ClassVar[RateLimit] = RateLimit(max_calls=1, per_seconds=1)
    POLL_INTERVAL: ClassVar[timedelta] = timedelta(minutes=5)
    BACKFILL_DAYS: ClassVar[int] = 90  # LookupEvents : 90 jours ; GuardDuty garde 90 jours

    def __init__(self, context: ConnectorContext, *, clients: ClientFactory | None = None) -> None:
        super().__init__(context)
        self._factory = clients
        self._clients: dict[str, Any] = {}
        self._credentials: AwsCredentials | None = None

    def use_clients(self, clients: ClientFactory | None) -> None:
        """Clients de remplacement (tests), avant `connect()`. `None` : les vrais clients boto3."""
        self._factory = clients

    async def connect(self) -> None:
        try:
            credentials = AwsCredentials.parse(self.context.credentials)
        except InvalidAwsCredentials:
            raise PermanentError(CREDENTIALS_UNREADABLE) from None
        factory = self._factory or _boto_clients(credentials)
        specs = {s: (s, credentials.region) for s in SERVICES}
        if Feed.CLOUDTRAIL_GLOBAL in feeds_for(credentials.region):
            specs[GLOBAL_CLIENT] = ("cloudtrail", GLOBAL_REGION)
        clients = await asyncio.to_thread(
            lambda: {key: factory(service, region) for key, (service, region) in specs.items()}
        )
        for key, client in clients.items():
            service, region = specs[key]
            expected = f"https://{service}.{region}.amazonaws.com"
            if getattr(getattr(client, "meta", None), "endpoint_url", None) != expected:
                raise PermanentError(ENDPOINT_REFUSED)
        self._credentials = credentials
        self._clients = clients

    async def disconnect(self) -> None:
        for client in self._clients.values():
            if isinstance(client, BaseClient):
                client.close()
        self._clients = {}
        self._credentials = None

    def normalize(self, record: RawRecord) -> OcsfEvent:
        return normalize_record(record)

    # --- Synchronisation ---

    async def fetch_page(self, *, since: datetime, cursor: str | None, backfill: bool) -> Page:
        position = _Position.load(cursor)
        if position is None:
            await self._check_identity()
            return Page([], _Position(self._feeds()[0]).dump())
        if position.feed not in self._feeds():
            return Page([], None)  # curseur d'une lecture globale, source passée en us-east-1
        try:
            if position.feed is Feed.GUARDDUTY:
                return await self._guardduty_page(position, since)
            if position.feed is Feed.CLOUDTRAIL:
                return await self._cloudtrail_page(position, since)
            return await self._global_page(position, since)
        except _Unavailable as unavailable:
            await self.report_feature(position.feed, available=False, message=unavailable.message)
            log.info(
                "Flux AWS %s indisponible",
                position.feed.value,
                extra={"source_id": str(self.context.source.source_id)},
            )
            return Page([], self._next_feed(position.feed))

    def _feeds(self) -> tuple[Feed, ...]:
        region = self._credentials.region if self._credentials else GLOBAL_REGION
        return feeds_for(region)

    def _next_feed(self, feed: Feed) -> str | None:
        feeds = self._feeds()
        index = feeds.index(feed) + 1
        return _Position(feeds[index]).dump() if index < len(feeds) else None

    async def _check_identity(self) -> None:
        response = await self._api("sts", "get_caller_identity", None)
        arn = match(_ARN, response.get("Arn"))
        if arn is None or match(_ACCOUNT, response.get("Account")) is None:
            raise TransientError(MALFORMED_RESPONSE)
        if arn.endswith(":root"):
            raise PermanentError(ROOT_KEY_REFUSED)

    async def _guardduty_page(self, position: _Position, since: datetime) -> Page:
        feed = Feed.GUARDDUTY
        if position.detector is None:
            listed = await self._api("guardduty", "list_detectors", feed, MaxResults=PAGE_SIZE)
            ids = listed.get("DetectorIds")
            if not isinstance(ids, list) or not all(match(_DETECTOR, i) for i in ids):
                raise TransientError(MALFORMED_RESPONSE)
            if not ids:
                raise _Unavailable(GUARDDUTY_DISABLED)
            return Page([], _Position(feed, detector=ids[0]).dump())

        params: dict[str, Any] = {
            "DetectorId": position.detector,
            "FindingCriteria": {
                "Criterion": {
                    "updatedAt": {"GreaterThanOrEqual": int(since.timestamp() * 1000)},
                    "service.archived": {"Equals": ["false"]},
                }
            },
            "SortCriteria": {"AttributeName": "updatedAt", "OrderBy": "DESC"},
            "MaxResults": PAGE_SIZE,
        }
        if position.token:
            params["NextToken"] = position.token
        listed = await self._api("guardduty", "list_findings", feed, **params)
        ids = listed.get("FindingIds")
        if (
            not isinstance(ids, list)
            or len(ids) > PAGE_SIZE
            or not all(match(_FINDING_ID, i) for i in ids)
        ):
            raise TransientError(MALFORMED_RESPONSE)
        items: list[object] = []
        if ids:
            got = await self._api(
                "guardduty", "get_findings", feed, DetectorId=position.detector, FindingIds=ids
            )
            found = got.get("Findings")
            if not isinstance(found, list) or len(found) > PAGE_SIZE:
                raise TransientError(MALFORMED_RESPONSE)
            items = found
        await self.report_feature(feed, available=True)
        records = [raw_record(feed, item, self.context.entity_salt) for item in items]
        return Page(records, self._following(position, listed.get("NextToken")))

    async def _cloudtrail_page(self, position: _Position, since: datetime) -> Page:
        feed = Feed.CLOUDTRAIL
        # Même fenêtre d'une page à l'autre : un NextToken n'est valable qu'avec ses paramètres.
        until = position.until or self.context.clock()
        params: dict[str, Any] = {
            "LookupAttributes": [{"AttributeKey": "ReadOnly", "AttributeValue": "false"}],
            "StartTime": since,
            "EndTime": until,
            "MaxResults": PAGE_SIZE,
        }
        if position.token:
            params["NextToken"] = position.token
        response = await self._api("cloudtrail", "lookup_events", feed, **params)
        events = response.get("Events")
        if not isinstance(events, list) or len(events) > PAGE_SIZE:
            raise TransientError(MALFORMED_RESPONSE)
        await self.report_feature(feed, available=True)
        records = [raw_record(feed, item, self.context.entity_salt) for item in events]
        following = _Position(feed, until=until, pages=position.pages)
        return Page(records, self._following(following, response.get("NextToken")))

    async def _global_page(self, position: _Position, since: datetime) -> Page:
        """Une page des événements d'un service global, en us-east-1, écritures seulement."""
        feed = Feed.CLOUDTRAIL_GLOBAL
        until = position.until or self.context.clock()
        params: dict[str, Any] = {
            "LookupAttributes": [
                {
                    "AttributeKey": "EventSource",
                    "AttributeValue": GLOBAL_EVENT_SOURCES[position.index],
                }
            ],
            "StartTime": since,
            "EndTime": until,
            "MaxResults": PAGE_SIZE,
        }
        if position.token:
            params["NextToken"] = position.token
        response = await self._api(GLOBAL_CLIENT, "lookup_events", feed, **params)
        events = response.get("Events")
        if not isinstance(events, list) or len(events) > PAGE_SIZE:
            raise TransientError(MALFORMED_RESPONSE)
        await self.report_feature(feed, available=True)
        records = [
            raw_record(feed, item, self.context.entity_salt) for item in events if _is_write(item)
        ]
        current = _Position(feed, until=until, pages=position.pages, index=position.index)
        following = self._following(current, response.get("NextToken"), keep_index=True)
        if following is not None:
            return Page(records, following)
        if position.index + 1 < len(GLOBAL_EVENT_SOURCES):
            return Page(records, _Position(feed, until=until, index=position.index + 1).dump())
        return Page(records, self._next_feed(feed))

    def _following(
        self, position: _Position, token: object, *, keep_index: bool = False
    ) -> str | None:
        """Le curseur de la page suivante du même flux ; sinon le flux suivant (ou, pour la
        lecture globale, `None` : le service global suivant est choisi par l'appelant)."""
        next_token = match(_TOKEN, token)
        pages = position.pages + 1
        if next_token is not None and pages >= MAX_PAGES_PER_FEED:
            log.warning(
                "Flux AWS %s tronqué à %d pages pour cette synchronisation",
                position.feed.value,
                pages,
                extra={"source_id": str(self.context.source.source_id)},
            )
            next_token = None
        if next_token is None:
            return None if keep_index else self._next_feed(position.feed)
        return _Position(
            position.feed, position.detector, next_token, position.until, pages, position.index
        ).dump()

    # --- Droits ---

    async def validate_permissions(self) -> PermissionReport:
        """L'identité (clé valide, pas root) et chaque appel du connecteur, sur une page d'un
        élément. Les droits d'une clé IAM ne sont pas lisibles sans permission supplémentaire :
        le rapport le dit (risque R-3)."""
        missing: list[str] = []

        def probe(service: str, operation: str, feed: Feed | None, **params: Any) -> Any:
            async def run() -> Mapping[str, Any]:
                return await self._api(service, operation, feed, **params)

            return run

        try:
            await self.call(self._check_identity)
            try:
                detectors = await self.call(
                    probe("guardduty", "list_detectors", Feed.GUARDDUTY, MaxResults=1)
                )
                ids = detectors.get("DetectorIds")
                if isinstance(ids, list) and ids and match(_DETECTOR, ids[0]):
                    listed = await self.call(
                        probe(
                            "guardduty",
                            "list_findings",
                            Feed.GUARDDUTY,
                            DetectorId=ids[0],
                            MaxResults=1,
                        )
                    )
                    finding_ids = listed.get("FindingIds")
                    if isinstance(finding_ids, list) and finding_ids:
                        await self.call(
                            probe(
                                "guardduty",
                                "get_findings",
                                Feed.GUARDDUTY,
                                DetectorId=ids[0],
                                FindingIds=finding_ids[:1],
                            )
                        )
                else:
                    missing.append("GuardDuty (non activé dans la région)")
            except _Unavailable:
                missing.append("GuardDuty (non activé dans la région)")
            try:
                await self.call(probe("cloudtrail", "lookup_events", Feed.CLOUDTRAIL, MaxResults=1))
            except _Unavailable:
                missing.append(PERMISSION_LOOKUP_EVENTS.name)
        except PermanentError as exc:
            return PermissionReport(ok=False, missing=tuple(missing), message=exc.user_message)
        message = (
            f"Indisponible : {', '.join(missing)}. {_RIGHTS_NOTE}" if missing else _RIGHTS_NOTE
        )
        return PermissionReport(ok=True, missing=tuple(missing), message=message)

    # --- Appels ---

    async def _api(
        self, service: str, operation: str, feed: Feed | None, **params: Any
    ) -> Mapping[str, Any]:
        """Un appel à AWS, erreurs traduites. Le texte d'une erreur d'AWS n'est jamais repris."""
        client = self._clients.get(service)
        if client is None:
            raise RuntimeError("connect() doit être appelé avant tout appel à AWS")
        method = getattr(client, operation)
        try:
            response = await asyncio.to_thread(lambda: method(**params))
        except ClientError as exc:
            raise _translate(exc, feed) from None
        except (NoCredentialsError, PartialCredentialsError):
            raise PermanentError(CREDENTIALS_UNREADABLE) from None
        except BotoCoreError:
            raise TransientError(UNREACHABLE) from None
        if not isinstance(response, Mapping):
            raise TransientError(MALFORMED_RESPONSE)
        return response


def _boto_clients(credentials: AwsCredentials) -> ClientFactory:
    """Les vrais clients : clé explicite, région de la liste blanche, endpoint officiel."""
    session = boto3.session.Session(
        aws_access_key_id=credentials.access_key_id,
        aws_secret_access_key=credentials.secret_access_key,
        region_name=credentials.region,
    )

    def factory(service: str, region: str) -> Any:
        # `verify=True` : le magasin de certificats par défaut, jamais `AWS_CA_BUNDLE`.
        return session.client(service, region_name=region, config=CLIENT_CONFIG, verify=True)

    return factory


def _translate(exc: ClientError, feed: Feed | None) -> Exception:
    error = mapping(exc.response.get("Error"))
    code = str(error.get("Code", ""))
    status = as_int(mapping(exc.response.get("ResponseMetadata")).get("HTTPStatusCode")) or 0
    if code in _CREDENTIAL_CODES:
        return PermanentError(CREDENTIALS_REJECTED)
    if code in _OPT_IN_CODES:
        return PermanentError(REGION_NOT_ENABLED)
    if code in _THROTTLE_CODES or status == 429:
        return TransientError(RATE_LIMITED, retry_after=THROTTLE_WAIT)
    if code in _DENIED_CODES or status == 403:
        if feed is Feed.GUARDDUTY:
            return PermanentError(GUARDDUTY_FORBIDDEN)
        if feed is Feed.CLOUDTRAIL:
            return _Unavailable(CLOUDTRAIL_FORBIDDEN)
        if feed is Feed.CLOUDTRAIL_GLOBAL:
            return _Unavailable(GLOBAL_EVENTS_FORBIDDEN)
        return PermanentError(CREDENTIALS_REJECTED)
    if feed is Feed.GUARDDUTY and code in _GUARDDUTY_GONE_CODES:
        return _Unavailable(GUARDDUTY_DISABLED)
    if code in _SERVER_CODES or status >= 500:
        return TransientError(UNREACHABLE)
    return TransientError(MALFORMED_RESPONSE)

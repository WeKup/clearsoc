"""Valeurs fermées partagées par la base, l'API et les agents.

Elles reprennent exactement les types TypeScript du front (`spec.md`, section 5) :
une valeur ajoutée ici doit l'être aussi côté front, et inversement.
"""

from enum import StrEnum


class Severity(StrEnum):
    CRITICAL = "critical"
    WARNING = "warning"
    SAFE = "safe"
    INFO = "info"


class AttackSeverity(StrEnum):
    """Seules ces deux sévérités sont tracées sur la carte."""

    CRITICAL = "critical"
    WARNING = "warning"


class IncidentStatus(StrEnum):
    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    ESCALATED = "escalated"
    RESOLVED = "resolved"


class Service(StrEnum):
    AWS = "aws"
    GCP = "gcp"
    GITHUB = "github"
    WEBHOOK = "webhook"


class SourceStatus(StrEnum):
    ONLINE = "online"
    OFFLINE = "offline"
    SYNCING = "syncing"
    ERROR = "error"


class AttackType(StrEnum):
    BRUTE_FORCE = "brute-force"
    SCAN = "scan"
    DDOS = "ddos"
    API_ABUSE = "api-abuse"


class IncidentOrigin(StrEnum):
    """`backfill` : trouvé en analysant l'historique d'une source à sa connexion."""

    LIVE = "live"
    BACKFILL = "backfill"


class TextSource(StrEnum):
    """Le front n'affiche « Résumé IA » que pour `llm`."""

    TEMPLATE = "template"
    LLM = "llm"


class MemberRole(StrEnum):
    OWNER = "owner"
    MEMBER = "member"


class EntityKind(StrEnum):
    """Identités et ressources reliées à un incident (vérification « c'était toi ? », phase 2)."""

    USER = "user"
    IP = "ip"
    RESOURCE = "resource"
    # Identité d'une clé ou d'un jeton, stockée en empreinte salée, jamais en clair (0007).
    CREDENTIAL = "credential"
    # Finding de la source (`source:finding.uid`, 0012) : reconnaît une réémission du même
    # finding. Ne sert pas à corréler.
    FINDING = "finding"


class ActorType(StrEnum):
    USER = "user"
    AGENT = "agent"
    SYSTEM = "system"


class ActivityAction(StrEnum):
    """Actions du journal `incident_activity` (spec, section 2)."""

    CREATED = "created"
    VIEWED = "viewed"
    ACKNOWLEDGED = "acknowledged"
    ESCALATED = "escalated"
    RESOLVED = "resolved"
    REOPENED = "reopened"
    PLAYBOOK_STEP_CHECKED = "playbook_step_checked"
    PLAYBOOK_STEP_UNCHECKED = "playbook_step_unchecked"
    TEXT_GENERATED = "text_generated"
    # Action de réponse préparée depuis l'incident, jamais exécutée en Phase 1 (2.8 B).
    ACTION_PREPARED = "action_prepared"


class OrganizationAction(StrEnum):
    """Actions du journal `organization_activity` : hors incident (0010)."""

    SOURCE_CREATED = "source_created"
    SOURCE_RECONNECT_REQUESTED = "source_reconnect_requested"
    WEBHOOK_SECRET_ROTATED = "webhook_secret_rotated"  # noqa: S105 - nom d'action
    NOTIFICATION_PREFERENCES_UPDATED = "notification_preferences_updated"
    # Jeton d'une source remplacé (3.1) : la ligne ne porte jamais le jeton.
    SOURCE_CREDENTIALS_REPLACED = "source_credentials_replaced"

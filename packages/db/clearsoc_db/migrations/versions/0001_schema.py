"""Schéma initial : tables, index, rôles PostgreSQL et droits.

Révision : 0001
Précédente :
Créée le : 2026-11-01

Généré par autogenerate puis relu et complété à la main (extension, séquence, rôles,
droits). Ce qui fait l'isolation entre organisations (RLS) est dans 0003, et le journal
append-only et chaîné dans 0002.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from pgvector.sqlalchemy import Vector
from sqlalchemy.dialects import postgresql

revision: str = "0001"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP_ROLE = "clearsoc_app"
MAINTENANCE_ROLE = "clearsoc_maintenance"
# Propriétaire de la fonction de recherche par e-mail (connexion, inscription).
# Ne se connecte jamais.
AUTH_ROLE = "clearsoc_auth"

# Maintenance : uniquement SELECT et DELETE, sur les seules tables utiles. Les lignes qu'il
# peut voir et supprimer sont bornées par des politiques RLS (0003) : événements bruts de
# plus de 7 jours, et données de démo. Aucun INSERT, aucun UPDATE.
MAINTENANCE_TABLES = ("raw_events", "sources", "incidents", "incident_activity")

# Droits du rôle applicatif (API et agents), table par table. Ce qui n'est pas listé
# est interdit : pas d'UPDATE/DELETE sur le journal, pas de DELETE sur les événements
# bruts (seule la purge, rôle maintenance, en supprime).
APP_GRANTS: dict[str, str] = {
    "organizations": "SELECT, INSERT, UPDATE (name, next_incident_number)",
    "users": "SELECT, INSERT, UPDATE (name, email, hashed_password, avatar_url, timezone)",
    "memberships": "SELECT, INSERT, UPDATE (role), DELETE",
    "invitations": "SELECT, INSERT, UPDATE (accepted_at), DELETE",
    "notification_preferences": "SELECT, INSERT, UPDATE",
    "sources": "SELECT, INSERT, UPDATE, DELETE",
    "raw_events": "SELECT, INSERT",
    "alerts": "SELECT, INSERT, UPDATE",
    "incidents": "SELECT, INSERT, UPDATE",
    "incident_alerts": "SELECT, INSERT",
    "incident_timeline": "SELECT, INSERT",
    "incident_entities": "SELECT, INSERT",
    "incident_playbook_progress": "SELECT, INSERT, DELETE",
    "attacks": "SELECT, INSERT",
    "incident_activity": "SELECT, INSERT",
}


def _create_roles() -> None:
    # Les rôles sont propres au serveur, pas à la base : on ne les recrée pas s'ils existent,
    # mais on (ré)impose leurs attributs. Ils naissent sans droit de connexion : le mot de
    # passe et LOGIN sont donnés au déploiement (clearsoc_db.roles), jamais dans une migration.
    # Aucun rôle de l'application n'échappe à la RLS : chacun n'a que les politiques qui le visent.
    for role in (APP_ROLE, MAINTENANCE_ROLE, AUTH_ROLE):
        op.execute(
            f"""
            DO $$
            BEGIN
              IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{role}') THEN
                CREATE ROLE {role} NOLOGIN;
              END IF;
            END $$;
            """
        )
        op.execute(
            f"ALTER ROLE {role} NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION"
        )
    op.execute(f"ALTER ROLE {AUTH_ROLE} NOLOGIN")


def _grant() -> None:
    op.execute("REVOKE ALL ON SCHEMA public FROM PUBLIC")
    op.execute(f"GRANT USAGE ON SCHEMA public TO {APP_ROLE}, {MAINTENANCE_ROLE}, {AUTH_ROLE}")
    for table, privileges in APP_GRANTS.items():
        op.execute(f"GRANT {privileges} ON {table} TO {APP_ROLE}")
    for table in MAINTENANCE_TABLES:
        op.execute(f"GRANT SELECT, DELETE ON {table} TO {MAINTENANCE_ROLE}")
    op.execute(f"GRANT SELECT (id, email, hashed_password) ON users TO {AUTH_ROLE}")
    op.execute(f"GRANT USAGE ON SEQUENCE incident_activity_seq TO {APP_ROLE}")


def upgrade() -> None:
    op.execute("CREATE EXTENSION IF NOT EXISTS vector")
    _create_roles()

    op.create_table(
        "organizations",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("next_incident_number", sa.Integer(), server_default="1000", nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_organizations")),
    )
    op.create_table(
        "users",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("email", sa.Text(), nullable=False),
        sa.Column("hashed_password", sa.Text(), nullable=False),
        sa.Column("avatar_url", sa.Text(), nullable=True),
        sa.Column("timezone", sa.Text(), server_default="Europe/Paris", nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_users")),
    )
    op.create_index("uq_users_email_lower", "users", [sa.text("lower(email)")], unique=True)
    op.create_table(
        "invitations",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("email", sa.Text(), nullable=False),
        sa.Column("role", sa.Text(), nullable=False),
        sa.Column("token_hash", sa.LargeBinary(), nullable=False),
        sa.Column("invited_by", sa.UUID(), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("accepted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("organization_id", sa.UUID(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint("role IN ('owner', 'member')", name=op.f("ck_invitations_role_valid")),
        sa.ForeignKeyConstraint(
            ["invited_by"],
            ["users.id"],
            name=op.f("fk_invitations_invited_by_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_invitations_organization_id_organizations"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_invitations")),
        sa.UniqueConstraint("token_hash", name=op.f("uq_invitations_token_hash")),
    )
    op.create_table(
        "memberships",
        sa.Column("organization_id", sa.UUID(), nullable=False),
        sa.Column("user_id", sa.UUID(), nullable=False),
        sa.Column("role", sa.Text(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint("role IN ('owner', 'member')", name=op.f("ck_memberships_role_valid")),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_memberships_organization_id_organizations"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name=op.f("fk_memberships_user_id_users"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("organization_id", "user_id", name=op.f("pk_memberships")),
    )
    op.create_table(
        "notification_preferences",
        sa.Column("organization_id", sa.UUID(), nullable=False),
        sa.Column("user_id", sa.UUID(), nullable=False),
        sa.Column("email_enabled", sa.Boolean(), server_default="true", nullable=False),
        sa.Column("slack_enabled", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("critical_only", sa.Boolean(), server_default="true", nullable=False),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_notification_preferences_organization_id_organizations"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_notification_preferences_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint(
            "organization_id", "user_id", name=op.f("pk_notification_preferences")
        ),
    )
    op.create_table(
        "sources",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("created_by", sa.UUID(), nullable=True),
        sa.Column("service", sa.Text(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("account", sa.Text(), nullable=False),
        sa.Column("region", sa.Text(), nullable=True),
        sa.Column("credentials_encrypted", sa.LargeBinary(), nullable=True),
        sa.Column("status", sa.Text(), server_default="syncing", nullable=False),
        sa.Column("last_sync_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("field_mapping", postgresql.JSONB(), server_default="{}", nullable=False),
        sa.Column("sync_state", postgresql.JSONB(), server_default="{}", nullable=False),
        sa.Column("is_demo", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("organization_id", sa.UUID(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "service IN ('aws', 'gcp', 'github', 'webhook')", name=op.f("ck_sources_service_valid")
        ),
        sa.CheckConstraint(
            "status IN ('online', 'offline', 'syncing', 'error')",
            name=op.f("ck_sources_status_valid"),
        ),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["users.id"],
            name=op.f("fk_sources_created_by_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_sources_organization_id_organizations"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_sources")),
        sa.UniqueConstraint("organization_id", "id", name=op.f("uq_sources_organization_id_id")),
    )
    op.create_table(
        "incidents",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("number", sa.Integer(), nullable=False),
        sa.Column(
            "public_id", sa.Text(), sa.Computed("'inc-' || number", persisted=True), nullable=False
        ),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("severity", sa.Text(), nullable=False),
        sa.Column("status", sa.Text(), server_default="open", nullable=False),
        sa.Column("summary_json", postgresql.JSONB(), nullable=False),
        sa.Column("reasoning", sa.ARRAY(sa.Text()), nullable=False),
        sa.Column("playbook_json", postgresql.JSONB(), nullable=False),
        sa.Column("text_source", sa.Text(), server_default="template", nullable=False),
        sa.Column("origin", sa.Text(), server_default="live", nullable=False),
        sa.Column("is_demo", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("alert_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("trigger_source_id", sa.UUID(), nullable=True),
        sa.Column("embedding", Vector(1536), nullable=True),
        sa.Column("organization_id", sa.UUID(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "origin IN ('live', 'backfill')", name=op.f("ck_incidents_origin_valid")
        ),
        sa.CheckConstraint(
            "severity IN ('critical', 'warning', 'safe', 'info')",
            name=op.f("ck_incidents_severity_valid"),
        ),
        sa.CheckConstraint(
            "status IN ('open', 'acknowledged', 'escalated', 'resolved')",
            name=op.f("ck_incidents_status_valid"),
        ),
        sa.CheckConstraint(
            "text_source IN ('template', 'llm')", name=op.f("ck_incidents_text_source_valid")
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "trigger_source_id"],
            ["sources.organization_id", "sources.id"],
            name=op.f("fk_incidents_organization_id_trigger_source_id_sources"),
            ondelete="SET NULL (trigger_source_id)",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_incidents_organization_id_organizations"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_incidents")),
        sa.UniqueConstraint("organization_id", "id", name=op.f("uq_incidents_organization_id_id")),
        sa.UniqueConstraint(
            "organization_id", "number", name=op.f("uq_incidents_organization_id_number")
        ),
        sa.UniqueConstraint(
            "organization_id", "public_id", name=op.f("uq_incidents_organization_id_public_id")
        ),
    )
    op.create_index("ix_incidents_created_at", "incidents", ["organization_id", "created_at"])
    op.create_index("ix_incidents_feed", "incidents", ["organization_id", "severity", "status"])
    op.create_table(
        "raw_events",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("source_id", sa.UUID(), nullable=False),
        sa.Column("event_type", sa.Text(), nullable=False),
        sa.Column("payload", postgresql.JSONB(), nullable=False),
        sa.Column("normalized", postgresql.JSONB(), nullable=False),
        sa.Column(
            "received_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("organization_id", sa.UUID(), nullable=False),
        sa.ForeignKeyConstraint(
            ["organization_id", "source_id"],
            ["sources.organization_id", "sources.id"],
            name=op.f("fk_raw_events_organization_id_source_id_sources"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_raw_events_organization_id_organizations"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_raw_events")),
        sa.UniqueConstraint("organization_id", "id", name=op.f("uq_raw_events_organization_id_id")),
    )
    op.create_index("ix_raw_events_payload", "raw_events", ["payload"], postgresql_using="gin")
    op.create_index("ix_raw_events_received_at", "raw_events", ["received_at"])
    op.create_table(
        "alerts",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("source_id", sa.UUID(), nullable=False),
        sa.Column("raw_event_id", sa.UUID(), nullable=True),
        sa.Column("event_type", sa.Text(), nullable=False),
        sa.Column("severity", sa.Text(), nullable=False),
        sa.Column("source_ip", postgresql.INET(), nullable=True),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("rule_ids", sa.ARRAY(sa.Text()), server_default="{}", nullable=False),
        sa.Column("dedupe_hash", sa.Text(), nullable=False),
        sa.Column("suppressed_by", sa.UUID(), nullable=True),
        sa.Column("organization_id", sa.UUID(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "severity IN ('critical', 'warning', 'safe', 'info')",
            name=op.f("ck_alerts_severity_valid"),
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "raw_event_id"],
            ["raw_events.organization_id", "raw_events.id"],
            name=op.f("fk_alerts_organization_id_raw_event_id_raw_events"),
            ondelete="SET NULL (raw_event_id)",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "source_id"],
            ["sources.organization_id", "sources.id"],
            name=op.f("fk_alerts_organization_id_source_id_sources"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_alerts_organization_id_organizations"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_alerts")),
        sa.UniqueConstraint(
            "organization_id", "dedupe_hash", name=op.f("uq_alerts_organization_id_dedupe_hash")
        ),
        sa.UniqueConstraint("organization_id", "id", name=op.f("uq_alerts_organization_id_id")),
    )
    op.create_index("ix_alerts_created_at", "alerts", ["organization_id", "created_at"])
    op.create_table(
        "attacks",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("source_id", sa.UUID(), nullable=False),
        sa.Column("incident_id", sa.UUID(), nullable=True),
        sa.Column("ip", postgresql.INET(), nullable=False),
        sa.Column("country_name", sa.Text(), nullable=False),
        sa.Column("country_code", sa.Text(), nullable=False),
        sa.Column("origin_lon", sa.Double(), nullable=False),
        sa.Column("origin_lat", sa.Double(), nullable=False),
        sa.Column("target_name", sa.Text(), nullable=False),
        sa.Column("target_lon", sa.Double(), nullable=False),
        sa.Column("target_lat", sa.Double(), nullable=False),
        sa.Column("attack_type", sa.Text(), nullable=False),
        sa.Column("label", sa.Text(), nullable=False),
        sa.Column("severity", sa.Text(), nullable=False),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("organization_id", sa.UUID(), nullable=False),
        sa.CheckConstraint(
            "attack_type IN ('brute-force', 'scan', 'ddos', 'api-abuse')",
            name=op.f("ck_attacks_attack_type_valid"),
        ),
        sa.CheckConstraint(
            "country_code ~ '^[A-Z]{2}$'", name=op.f("ck_attacks_country_code_iso2")
        ),
        sa.CheckConstraint(
            "severity IN ('critical', 'warning')", name=op.f("ck_attacks_severity_valid")
        ),
        sa.CheckConstraint(
            "origin_lon BETWEEN -180 AND 180 AND origin_lat BETWEEN -90 AND 90"
            " AND target_lon BETWEEN -180 AND 180 AND target_lat BETWEEN -90 AND 90",
            name=op.f("ck_attacks_coordinates_valid"),
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "incident_id"],
            ["incidents.organization_id", "incidents.id"],
            name=op.f("fk_attacks_organization_id_incident_id_incidents"),
            ondelete="SET NULL (incident_id)",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "source_id"],
            ["sources.organization_id", "sources.id"],
            name=op.f("fk_attacks_organization_id_source_id_sources"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_attacks_organization_id_organizations"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_attacks")),
    )
    op.create_index("ix_attacks_at", "attacks", ["organization_id", "at"])

    # seq est attribué par le trigger du journal (0002), après le verrou de l'organisation :
    # l'ordre des numéros est alors exactement l'ordre de la chaîne de hachage.
    op.execute("CREATE SEQUENCE incident_activity_seq AS bigint")
    op.create_table(
        "incident_activity",
        # autoincrement=False : sinon SQLAlchemy en ferait un BIGSERIAL, avec sa propre séquence.
        sa.Column("seq", sa.BigInteger(), autoincrement=False, nullable=False),
        sa.Column("incident_id", sa.UUID(), nullable=False),
        sa.Column("actor_type", sa.Text(), nullable=False),
        sa.Column("actor_id", sa.Text(), nullable=True),
        sa.Column("action", sa.Text(), nullable=False),
        sa.Column("metadata", postgresql.JSONB(), server_default="{}", nullable=False),
        sa.Column("is_demo", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("prev_hash", sa.LargeBinary(), nullable=True),
        sa.Column("row_hash", sa.LargeBinary(), nullable=False),
        sa.Column("organization_id", sa.UUID(), nullable=False),
        sa.CheckConstraint(
            "action IN ('created', 'viewed', 'acknowledged', 'escalated', 'resolved', 'reopened',"
            " 'playbook_step_checked', 'playbook_step_unchecked', 'text_generated')",
            name=op.f("ck_incident_activity_action_valid"),
        ),
        sa.CheckConstraint(
            "actor_type IN ('user', 'agent', 'system')",
            name=op.f("ck_incident_activity_actor_type_valid"),
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "incident_id"],
            ["incidents.organization_id", "incidents.id"],
            name=op.f("fk_incident_activity_organization_id_incident_id_incidents"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_incident_activity_organization_id_organizations"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("seq", name=op.f("pk_incident_activity")),
    )
    op.execute("ALTER SEQUENCE incident_activity_seq OWNED BY incident_activity.seq")
    op.create_index(
        "ix_incident_activity_chain", "incident_activity", ["organization_id", "is_demo", "seq"]
    )
    op.create_index("ix_incident_activity_incident", "incident_activity", ["incident_id", "seq"])
    op.create_table(
        "incident_entities",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("incident_id", sa.UUID(), nullable=False),
        sa.Column("kind", sa.Text(), nullable=False),
        sa.Column("value", sa.Text(), nullable=False),
        sa.Column("role", sa.Text(), nullable=True),
        sa.Column("organization_id", sa.UUID(), nullable=False),
        sa.CheckConstraint(
            "kind IN ('user', 'ip', 'resource')", name=op.f("ck_incident_entities_kind_valid")
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "incident_id"],
            ["incidents.organization_id", "incidents.id"],
            name=op.f("fk_incident_entities_organization_id_incident_id_incidents"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_incident_entities_organization_id_organizations"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_incident_entities")),
        sa.UniqueConstraint(
            "incident_id", "kind", "value", name=op.f("uq_incident_entities_incident_id_kind_value")
        ),
    )
    op.create_table(
        "incident_playbook_progress",
        sa.Column("incident_id", sa.UUID(), nullable=False),
        sa.Column("step_id", sa.Text(), nullable=False),
        sa.Column("checked_by", sa.UUID(), nullable=True),
        sa.Column(
            "checked_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("organization_id", sa.UUID(), nullable=False),
        sa.ForeignKeyConstraint(
            ["checked_by"],
            ["users.id"],
            name=op.f("fk_incident_playbook_progress_checked_by_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "incident_id"],
            ["incidents.organization_id", "incidents.id"],
            name=op.f("fk_incident_playbook_progress_organization_id_incident_id_incidents"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_incident_playbook_progress_organization_id_organizations"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint(
            "incident_id", "step_id", name=op.f("pk_incident_playbook_progress")
        ),
    )
    op.create_table(
        "incident_timeline",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("incident_id", sa.UUID(), nullable=False),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("source_service", sa.Text(), nullable=False),
        sa.Column("source_name", sa.Text(), nullable=False),
        sa.Column("is_trigger", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("organization_id", sa.UUID(), nullable=False),
        sa.ForeignKeyConstraint(
            ["organization_id", "incident_id"],
            ["incidents.organization_id", "incidents.id"],
            name=op.f("fk_incident_timeline_organization_id_incident_id_incidents"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_incident_timeline_organization_id_organizations"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_incident_timeline")),
    )
    op.create_index("ix_incident_timeline_incident", "incident_timeline", ["incident_id", "at"])
    op.create_index(
        "uq_incident_timeline_trigger",
        "incident_timeline",
        ["incident_id"],
        unique=True,
        postgresql_where=sa.text("is_trigger"),
    )
    op.create_table(
        "incident_alerts",
        sa.Column("incident_id", sa.UUID(), nullable=False),
        sa.Column("alert_id", sa.UUID(), nullable=False),
        sa.Column("organization_id", sa.UUID(), nullable=False),
        sa.ForeignKeyConstraint(
            ["organization_id", "alert_id"],
            ["alerts.organization_id", "alerts.id"],
            name=op.f("fk_incident_alerts_organization_id_alert_id_alerts"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "incident_id"],
            ["incidents.organization_id", "incidents.id"],
            name=op.f("fk_incident_alerts_organization_id_incident_id_incidents"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_incident_alerts_organization_id_organizations"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("incident_id", "alert_id", name=op.f("pk_incident_alerts")),
    )

    _grant()


def downgrade() -> None:
    for table in reversed(list(APP_GRANTS)):
        op.execute(f"DROP TABLE IF EXISTS {table} CASCADE")
    op.execute("DROP SEQUENCE IF EXISTS incident_activity_seq")
    op.execute("GRANT USAGE ON SCHEMA public TO PUBLIC")
    # Les rôles sont conservés : ils peuvent servir à d'autres bases du même serveur.

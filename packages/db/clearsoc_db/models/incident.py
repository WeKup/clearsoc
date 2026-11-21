"""Incidents et tout ce qui s'y rattache : alertes, chronologie, entités, playbook."""

import uuid
from datetime import datetime
from typing import Any

from pgvector.sqlalchemy import Vector
from sqlalchemy import (
    ARRAY,
    CheckConstraint,
    Computed,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from clearsoc_shared.enums import (
    EntityKind,
    IncidentOrigin,
    IncidentStatus,
    Severity,
    TextSource,
)

from .base import Base, CreatedAtMixin, TenantMixin, enum_check, new_id

EMBEDDING_DIMENSIONS = 1536


class Incident(TenantMixin, CreatedAtMixin, Base):
    __tablename__ = "incidents"
    __table_args__ = (
        UniqueConstraint("organization_id", "id"),
        UniqueConstraint("organization_id", "number"),
        UniqueConstraint("organization_id", "public_id"),
        # Un incident ouvert par une alerte porte « alert:<id> » : deux passages sur la même
        # alerte (message rejoué) ne peuvent pas ouvrir deux incidents.
        UniqueConstraint("organization_id", "idempotency_key"),
        ForeignKeyConstraint(
            ["organization_id", "trigger_source_id"],
            ["sources.organization_id", "sources.id"],
            ondelete="SET NULL (trigger_source_id)",
        ),
        Index("ix_incidents_feed", "organization_id", "severity", "status"),
        Index("ix_incidents_created_at", "organization_id", "created_at"),
        Index("ix_incidents_last_seen", "organization_id", "last_seen"),
        enum_check("severity", Severity),
        enum_check("status", IncidentStatus),
        enum_check("origin", IncidentOrigin),
        enum_check("text_source", TextSource),
        CheckConstraint(r"cve IS NULL OR cve ~ '^CVE-[0-9]{4}-[0-9]{4,19}$'", name="cve_format"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    # Numéro propre à l'organisation (D-5), attribué sous verrou par le compteur de l'organisation.
    number: Mapped[int]
    # Identifiant public, stable et lisible : « inc-1042 ».
    # STORED : indexable et identique quelle que soit la version de PostgreSQL.
    public_id: Mapped[str] = mapped_column(Text, Computed("'inc-' || number", persisted=True))
    title: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(Text, server_default=IncidentStatus.OPEN.value)
    # { happened, impact, exposed: { heading, lines } }
    summary_json: Mapped[dict[str, Any]]
    reasoning: Mapped[list[str]] = mapped_column(ARRAY(Text))
    # [{ id, title, description }]
    playbook_json: Mapped[list[dict[str, Any]]] = mapped_column(JSONB)
    text_source: Mapped[str] = mapped_column(Text, server_default=TextSource.TEMPLATE.value)
    origin: Mapped[str] = mapped_column(Text, server_default=IncidentOrigin.LIVE.value)
    # Incident issu d'une source de démo : son journal forme une chaîne à part (voir activity).
    is_demo: Mapped[bool] = mapped_column(server_default="false")
    alert_count: Mapped[int] = mapped_column(server_default="0")
    first_seen: Mapped[datetime]
    last_seen: Mapped[datetime]
    # Source de l'événement déclencheur : c'est elle que le feed affiche.
    trigger_source_id: Mapped[uuid.UUID | None]
    idempotency_key: Mapped[str | None] = mapped_column(Text)
    # CVE de l'incident (0011), tirée du champ structuré de l'événement : le feed la lit ici,
    # jamais dans le titre.
    cve: Mapped[str | None] = mapped_column(Text)
    # Réservé à la recherche par similarité (phase 2) : rien n'est généré en Phase 1 (D-24).
    embedding: Mapped[list[float] | None] = mapped_column(Vector(EMBEDDING_DIMENSIONS))


class IncidentAlert(TenantMixin, Base):
    __tablename__ = "incident_alerts"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "incident_id"],
            ["incidents.organization_id", "incidents.id"],
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["organization_id", "alert_id"],
            ["alerts.organization_id", "alerts.id"],
            ondelete="CASCADE",
        ),
        # Une alerte appartient à un seul incident.
        UniqueConstraint("organization_id", "alert_id"),
    )

    incident_id: Mapped[uuid.UUID] = mapped_column(primary_key=True)
    alert_id: Mapped[uuid.UUID] = mapped_column(primary_key=True)


class IncidentTimelineEvent(TenantMixin, Base):
    __tablename__ = "incident_timeline"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "incident_id"],
            ["incidents.organization_id", "incidents.id"],
            ondelete="CASCADE",
        ),
        Index("ix_incident_timeline_incident", "incident_id", "at"),
        # Un seul événement déclencheur par incident.
        Index(
            "uq_incident_timeline_trigger",
            "incident_id",
            unique=True,
            postgresql_where=text("is_trigger"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    incident_id: Mapped[uuid.UUID]
    at: Mapped[datetime]
    title: Mapped[str] = mapped_column(Text)
    source_service: Mapped[str] = mapped_column(Text)
    source_name: Mapped[str] = mapped_column(Text)
    is_trigger: Mapped[bool] = mapped_column(server_default="false")


class IncidentEntity(TenantMixin, Base):
    """Qui et quoi est concerné : identité (email, login), IP, ressource.

    Prépare la vérification « c'était toi ? » de la phase 2 (section 13 de la spec).
    """

    __tablename__ = "incident_entities"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "incident_id"],
            ["incidents.organization_id", "incidents.id"],
            ondelete="CASCADE",
        ),
        UniqueConstraint("incident_id", "kind", "value"),
        # Corrélation : les incidents qui partagent une IP, une ressource ou une credential.
        Index("ix_incident_entities_lookup", "organization_id", "kind", "value"),
        enum_check("kind", EntityKind),
        # Une credential n'est stockée qu'en empreinte (0007), jamais en clair.
        CheckConstraint(
            "kind <> 'credential' OR value ~ '^hmac-sha256:[0-9a-f]{64}$'",
            name="credential_fingerprint",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    incident_id: Mapped[uuid.UUID]
    kind: Mapped[str] = mapped_column(Text)
    value: Mapped[str] = mapped_column(Text)
    # Rôle dans l'incident : « actor », « target »…
    role: Mapped[str | None] = mapped_column(Text)


class IncidentPlaybookProgress(TenantMixin, Base):
    """Étapes cochées, partagées par toute l'équipe (D-17) : une ligne par étape cochée."""

    __tablename__ = "incident_playbook_progress"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "incident_id"],
            ["incidents.organization_id", "incidents.id"],
            ondelete="CASCADE",
        ),
    )

    incident_id: Mapped[uuid.UUID] = mapped_column(primary_key=True)
    step_id: Mapped[str] = mapped_column(Text, primary_key=True)
    checked_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    checked_at: Mapped[datetime] = mapped_column(server_default=text("now()"))

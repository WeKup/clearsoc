"""Sources connectées, événements bruts reçus, alertes classées par l'Agent Triage."""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    ARRAY,
    CheckConstraint,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    LargeBinary,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import INET
from sqlalchemy.orm import Mapped, mapped_column

from clearsoc_shared.enums import IncidentOrigin, Service, Severity, SourceStatus

from .base import Base, CreatedAtMixin, TenantMixin, enum_check, new_id


class Source(TenantMixin, CreatedAtMixin, Base):
    __tablename__ = "sources"
    __table_args__ = (
        # Cible des clés étrangères composites : une ligne enfant reste dans la même organisation.
        UniqueConstraint("organization_id", "id"),
        enum_check("service", Service),
        enum_check("status", SourceStatus),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    # Qui a ajouté la source (traçabilité, pas contrôle d'accès).
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    service: Mapped[str] = mapped_column(Text)
    name: Mapped[str] = mapped_column(Text)
    account: Mapped[str] = mapped_column(Text)
    region: Mapped[str | None] = mapped_column(Text)
    # Credentials chiffrées (MultiFernet) : jamais loguées, jamais renvoyées au front.
    # Vide pour une source de démo, qui n'est jamais interrogée.
    credentials_encrypted: Mapped[bytes | None] = mapped_column(LargeBinary)
    status: Mapped[str] = mapped_column(Text, server_default=SourceStatus.SYNCING.value)
    last_sync_at: Mapped[datetime | None]
    error: Mapped[str | None] = mapped_column(Text)
    # Webhook : quels champs du JSON reçu donnent time, severity, ip, message.
    field_mapping: Mapped[dict[str, Any]] = mapped_column(server_default="{}")
    # État de synchronisation (curseur du backfill reprenable, dernier poll…).
    sync_state: Mapped[dict[str, Any]] = mapped_column(server_default="{}")
    # Données fictives du simulateur : jamais interrogée, seule éligible au LLM en niveau gratuit.
    is_demo: Mapped[bool] = mapped_column(server_default="false")
    # Désactivée : plus interrogée, et son webhook refuse tout appel (même 401 qu'inconnue).
    enabled: Mapped[bool] = mapped_column(server_default="true")


class RawEvent(TenantMixin, Base):
    """Événement tel que reçu (`payload`) et normalisé en OCSF (`normalized`). Rétention 7 jours."""

    __tablename__ = "raw_events"
    # Pas de RETURNING des valeurs par défaut après l'INSERT : le webhook (rôle de l'API)
    # écrit l'événement brut mais n'a pas le droit de le relire (0008).
    __mapper_args__ = {"eager_defaults": False}  # noqa: RUF012 - attribut lu par SQLAlchemy
    __table_args__ = (
        UniqueConstraint("organization_id", "id"),
        ForeignKeyConstraint(
            ["organization_id", "source_id"],
            ["sources.organization_id", "sources.id"],
            ondelete="CASCADE",
        ),
        Index("ix_raw_events_payload", "payload", postgresql_using="gin"),
        Index("ix_raw_events_received_at", "received_at"),
        enum_check("origin", IncidentOrigin),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    source_id: Mapped[uuid.UUID]
    event_type: Mapped[str] = mapped_column(Text)
    payload: Mapped[dict[str, Any]]
    normalized: Mapped[dict[str, Any]]
    received_at: Mapped[datetime] = mapped_column(server_default=func.now())
    # `backfill` : récupéré dans l'historique de la source à sa connexion (recopié sur l'incident).
    origin: Mapped[str] = mapped_column(Text, server_default=IncidentOrigin.LIVE.value)


class Alert(TenantMixin, CreatedAtMixin, Base):
    __tablename__ = "alerts"
    __table_args__ = (
        UniqueConstraint("organization_id", "id"),
        # Dédup par organisation (D-3) : deux organisations ne partagent jamais une alerte.
        UniqueConstraint("organization_id", "dedupe_hash"),
        ForeignKeyConstraint(
            ["organization_id", "source_id"],
            ["sources.organization_id", "sources.id"],
            ondelete="CASCADE",
        ),
        # La purge des raw_events (7 j) ne doit ni échouer ni effacer l'alerte :
        # seule la colonne raw_event_id passe à NULL (PostgreSQL ≥ 15).
        ForeignKeyConstraint(
            ["organization_id", "raw_event_id"],
            ["raw_events.organization_id", "raw_events.id"],
            ondelete="SET NULL (raw_event_id)",
        ),
        Index("ix_alerts_created_at", "organization_id", "created_at"),
        Index("ix_alerts_occurred_at", "organization_id", "occurred_at"),
        enum_check("severity", Severity),
        CheckConstraint("event_count >= 1", name="event_count_positive"),
        CheckConstraint("last_occurred_at >= occurred_at", name="occurrence_order"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    source_id: Mapped[uuid.UUID]
    raw_event_id: Mapped[uuid.UUID | None]
    event_type: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(Text)
    source_ip: Mapped[str | None] = mapped_column(INET)
    title: Mapped[str] = mapped_column(Text)
    description: Mapped[str] = mapped_column(Text)
    # Règles R-… qui ont déclenché, réutilisées par les templates pour expliquer l'incident.
    rule_ids: Mapped[list[str]] = mapped_column(ARRAY(Text), server_default="{}")
    dedupe_hash: Mapped[str] = mapped_column(Text)
    # Heure de l'événement (OCSF `time`), pas du traitement : la corrélation en dépend.
    occurred_at: Mapped[datetime]
    # Alerte agrégée (brute force) : dernier événement compté, et combien.
    last_occurred_at: Mapped[datetime]
    event_count: Mapped[int] = mapped_column(server_default="1")
    # Règle de suppression (faux positif) appliquée, phase 2.
    suppressed_by: Mapped[uuid.UUID | None]

"""Attaques tracées sur la carte, géolocalisées par le backend."""

import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, ForeignKeyConstraint, Index, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import INET
from sqlalchemy.orm import Mapped, mapped_column

from clearsoc_shared.enums import AttackSeverity, AttackType

from .base import Base, TenantMixin, enum_check, new_id


class Attack(TenantMixin, Base):
    __tablename__ = "attacks"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "source_id"],
            ["sources.organization_id", "sources.id"],
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["organization_id", "incident_id"],
            ["incidents.organization_id", "incidents.id"],
            ondelete="SET NULL (incident_id)",
        ),
        ForeignKeyConstraint(
            ["organization_id", "alert_id"],
            ["alerts.organization_id", "alerts.id"],
            ondelete="SET NULL (alert_id)",
        ),
        # Une attaque par alerte au plus : rejouer l'alerte n'en trace pas une seconde.
        UniqueConstraint("organization_id", "alert_id"),
        Index("ix_attacks_at", "organization_id", "at"),
        enum_check("attack_type", AttackType),
        enum_check("severity", AttackSeverity),
        CheckConstraint("country_code ~ '^[A-Z]{2}$'", name="country_code_iso2"),
        CheckConstraint(
            "origin_lon BETWEEN -180 AND 180 AND origin_lat BETWEEN -90 AND 90"
            " AND target_lon BETWEEN -180 AND 180 AND target_lat BETWEEN -90 AND 90",
            name="coordinates_valid",
        ),
        CheckConstraint(
            "(target_lon IS NULL) = (target_lat IS NULL)", name="target_coordinates_together"
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    source_id: Mapped[uuid.UUID]
    incident_id: Mapped[uuid.UUID | None]
    alert_id: Mapped[uuid.UUID | None]
    ip: Mapped[str] = mapped_column(INET)
    country_name: Mapped[str] = mapped_column(Text)
    country_code: Mapped[str] = mapped_column(Text)
    origin_lon: Mapped[float]
    origin_lat: Mapped[float]
    target_name: Mapped[str] = mapped_column(Text)
    # Absentes quand la source n'a pas de région (GitHub, webhook réel) : point sans ligne.
    target_lon: Mapped[float | None]
    target_lat: Mapped[float | None]
    attack_type: Mapped[str] = mapped_column(Text)
    label: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(Text)
    at: Mapped[datetime]

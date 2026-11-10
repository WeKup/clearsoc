"""Sessions (refresh tokens rotatifs) et journal d'authentification (migration 0009)."""

import uuid
from datetime import datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import CheckConstraint, ForeignKey, Index, LargeBinary, Text, text
from sqlalchemy.dialects.postgresql import INET
from sqlalchemy.orm import Mapped, mapped_column

from .base import Base, enum_check, new_id


class AuthEventType(StrEnum):
    REGISTERED = "registered"
    LOGIN_SUCCEEDED = "login_succeeded"
    # Un verrou vient d'être posé (e-mail saisi ou IP), après trop d'échecs.
    LOGIN_LOCKED = "login_locked"
    LOGOUT = "logout"
    LOGOUT_ALL = "logout_all"
    REFRESH_REUSE_DETECTED = "refresh_reuse_detected"
    PASSWORD_CHANGED = "password_changed"  # noqa: S105 - nom d'événement, pas un secret


class RefreshToken(Base):
    """Un jeton par rotation, HACHÉ. `family_id` = une session (un appareil).

    Pas d'`organization_id` : la session appartient à l'utilisateur ; l'organisation est
    choisie à chaque émission d'un access token, parmi ses appartenances.
    """

    __tablename__ = "refresh_tokens"
    __table_args__ = (
        Index("ix_refresh_tokens_family_id", "family_id"),
        Index("ix_refresh_tokens_user_id", "user_id"),
        CheckConstraint("octet_length(token_hash) = 32", name="hash_length"),
        CheckConstraint("expires_at > created_at", name="expiry"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True)
    family_id: Mapped[uuid.UUID]
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    token_hash: Mapped[bytes] = mapped_column(LargeBinary, unique=True)
    created_at: Mapped[datetime]
    expires_at: Mapped[datetime]
    family_expires_at: Mapped[datetime]
    used_at: Mapped[datetime | None]
    revoked_at: Mapped[datetime | None]


class AuthEvent(Base):
    """Journal d'authentification : l'API ne peut qu'y AJOUTER des lignes. Jamais de secret."""

    __tablename__ = "auth_events"
    __table_args__ = (
        Index("ix_auth_events_at", "at"),
        Index("ix_auth_events_user_id", "user_id", "at"),
        enum_check("event", AuthEventType),
    )
    # Pas de RETURNING après l'INSERT : l'API n'a pas le droit de relire le journal.
    __mapper_args__ = {"eager_defaults": False}  # noqa: RUF012 - attribut lu par SQLAlchemy

    # Identifiant tiré par l'application : sinon l'INSERT devrait le relire (RETURNING).
    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True, default=new_id, server_default=text("gen_random_uuid()")
    )
    at: Mapped[datetime]
    event: Mapped[str] = mapped_column(Text)
    user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    ip: Mapped[str | None] = mapped_column(INET)
    metadata_: Mapped[dict[str, Any]] = mapped_column("metadata", server_default="{}")


__all__ = ["AuthEvent", "AuthEventType", "RefreshToken"]

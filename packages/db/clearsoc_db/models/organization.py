"""Organisations, utilisateurs, appartenance, invitations, préférences."""

import uuid
from datetime import datetime

from sqlalchemy import ForeignKey, Index, LargeBinary, Text, text
from sqlalchemy.orm import Mapped, mapped_column

from clearsoc_shared.enums import MemberRole

from .base import Base, CreatedAtMixin, TenantMixin, enum_check, new_id

# Les numéros d'incident commencent à 1000 dans chaque organisation (inc-1000, inc-1001…).
FIRST_INCIDENT_NUMBER = 1000


class Organization(CreatedAtMixin, Base):
    __tablename__ = "organizations"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(Text)
    # Compteur des numéros d'incident : incrémenté sous verrou de ligne (voir repositories).
    next_incident_number: Mapped[int] = mapped_column(server_default=str(FIRST_INCIDENT_NUMBER))
    # Sel des empreintes de credentials (`incident_entities`, kind `credential`), tiré au hasard
    # à la création : la même clé dans deux organisations donne deux empreintes sans rapport.
    entity_salt: Mapped[str] = mapped_column(
        Text,
        server_default=text("replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', '')"),
    )


class User(CreatedAtMixin, Base):
    """Identité globale : une personne peut appartenir à plusieurs organisations.

    Pas d'`organization_id`, mais une RLS propre (0003) : le rôle applicatif ne voit que
    l'utilisateur courant (`app.user_id`) et les membres de l'organisation courante, et ne
    crée ou ne modifie que lui-même. Sans contexte, la seule lecture possible passe par
    `auth_find_user` (connexion, inscription).
    """

    __tablename__ = "users"
    __table_args__ = (Index("uq_users_email_lower", text("lower(email)"), unique=True),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(Text)
    email: Mapped[str] = mapped_column(Text)
    hashed_password: Mapped[str] = mapped_column(Text)
    avatar_url: Mapped[str | None] = mapped_column(Text)
    # Fuseau de l'utilisateur, pour la fenêtre de nuit « 23h → 8h » (D-6).
    timezone: Mapped[str] = mapped_column(Text, server_default="Europe/Paris")


class Membership(TenantMixin, CreatedAtMixin, Base):
    __tablename__ = "memberships"
    __table_args__ = (enum_check("role", MemberRole),)

    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), primary_key=True
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    role: Mapped[str] = mapped_column(Text)


class Invitation(TenantMixin, CreatedAtMixin, Base):
    """Lien d'invitation à usage unique (D-18) : seul le hachage du jeton est stocké."""

    __tablename__ = "invitations"
    __table_args__ = (enum_check("role", MemberRole),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    email: Mapped[str] = mapped_column(Text)
    role: Mapped[str] = mapped_column(Text)
    token_hash: Mapped[bytes] = mapped_column(LargeBinary, unique=True)
    invited_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    expires_at: Mapped[datetime]
    accepted_at: Mapped[datetime | None]


class NotificationPreferences(TenantMixin, Base):
    __tablename__ = "notification_preferences"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), primary_key=True
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    email_enabled: Mapped[bool] = mapped_column(server_default="true")
    slack_enabled: Mapped[bool] = mapped_column(server_default="false")
    critical_only: Mapped[bool] = mapped_column(server_default="true")


__all__ = [
    "FIRST_INCIDENT_NUMBER",
    "Invitation",
    "Membership",
    "NotificationPreferences",
    "Organization",
    "User",
]

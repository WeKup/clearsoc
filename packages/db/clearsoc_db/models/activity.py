"""Journal d'activité des incidents : append-only et chaîné, future source des preuves d'audit."""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import BigInteger, FetchedValue, ForeignKeyConstraint, Index, LargeBinary, Text
from sqlalchemy.orm import Mapped, mapped_column

from clearsoc_shared.enums import ActivityAction, ActorType

from .base import Base, TenantMixin, enum_check


class IncidentActivity(TenantMixin, Base):
    """Qui a fait quoi sur quel incident, et quand.

    Les colonnes `seq`, `is_demo`, `created_at`, `prev_hash` et `row_hash` sont remplies
    par la base elle-même (trigger), jamais par l'application : l'horodatage vient de
    l'horloge du serveur et l'ordre de la chaîne est celui des insertions réelles.
    """

    __tablename__ = "incident_activity"
    __table_args__ = (
        # RESTRICT : un incident qui a un historique ne peut pas disparaître.
        ForeignKeyConstraint(
            ["organization_id", "incident_id"],
            ["incidents.organization_id", "incidents.id"],
            ondelete="RESTRICT",
        ),
        Index("ix_incident_activity_chain", "organization_id", "is_demo", "seq"),
        Index("ix_incident_activity_incident", "incident_id", "seq"),
        enum_check("actor_type", ActorType),
        enum_check("action", ActivityAction),
    )

    seq: Mapped[int] = mapped_column(
        BigInteger, primary_key=True, autoincrement=False, server_default=FetchedValue()
    )
    incident_id: Mapped[uuid.UUID]
    actor_type: Mapped[str] = mapped_column(Text)
    # Utilisateur, ou identifiant de l'agent (« triage », « analyst »…) selon actor_type.
    actor_id: Mapped[str | None] = mapped_column(Text)
    action: Mapped[str] = mapped_column(Text)
    metadata_: Mapped[dict[str, Any]] = mapped_column("metadata", server_default="{}")
    is_demo: Mapped[bool] = mapped_column(server_default=FetchedValue())
    created_at: Mapped[datetime] = mapped_column(server_default=FetchedValue())
    prev_hash: Mapped[bytes | None] = mapped_column(LargeBinary, server_default=FetchedValue())
    row_hash: Mapped[bytes] = mapped_column(LargeBinary, server_default=FetchedValue())

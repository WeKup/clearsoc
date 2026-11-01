"""Socle des modèles : conventions de nommage, types par défaut, colonnes communes."""

import uuid
from datetime import datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, MetaData, func
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, declared_attr, mapped_column

# Noms de contraintes stables : Alembic peut les retrouver et les migrations restent lisibles.
NAMING_CONVENTION = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_N_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_N_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING_CONVENTION)
    type_annotation_map = {  # noqa: RUF012 - attribut de classe attendu par SQLAlchemy
        datetime: DateTime(timezone=True),
        uuid.UUID: UUID(as_uuid=True),
        dict[str, Any]: JSONB,
    }


def enum_check(column: str, values: type[StrEnum]) -> CheckConstraint:
    """Contrainte CHECK limitant une colonne texte aux valeurs d'une énumération."""
    allowed = ", ".join(f"'{v.value}'" for v in values)
    return CheckConstraint(f"{column} IN ({allowed})", name=f"{column}_valid")


def new_id() -> uuid.UUID:
    return uuid.uuid4()


class TenantMixin:
    """Toute table métier appartient à une organisation.

    `organization_id` est la clé de l'isolation : la RLS de PostgreSQL ne laisse voir
    que les lignes de l'organisation fixée dans la transaction (voir `tenancy.py`).
    """

    @declared_attr
    def organization_id(cls) -> Mapped[uuid.UUID]:  # noqa: N805 - convention declared_attr
        return mapped_column(
            ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        )


class CreatedAtMixin:
    created_at: Mapped[datetime] = mapped_column(server_default=func.now(), nullable=False)

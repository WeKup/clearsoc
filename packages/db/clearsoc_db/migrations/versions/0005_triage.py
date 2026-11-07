"""Triage : heure de l'événement et alertes agrégées.

Révision : 0005
Précédente : 0004
Créée le : 2026-11-07

- `alerts.occurred_at` : heure de l'événement (OCSF `time`), et non celle du traitement.
  La corrélation sur 15 minutes et un backfill de 90 jours en dépendent : un événement
  vieux de trois semaines ne doit pas être daté d'aujourd'hui.
- `alerts.last_occurred_at` et `alerts.event_count` : une alerte agrégée (brute force, D-3)
  représente plusieurs événements. Une seule alerte par fenêtre, avec le compte exact.
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# asyncpg n'accepte qu'une instruction par appel : une chaîne par instruction.
UPGRADE = [
    "ALTER TABLE alerts ADD COLUMN occurred_at timestamptz",
    "ALTER TABLE alerts ADD COLUMN last_occurred_at timestamptz",
    "ALTER TABLE alerts ADD COLUMN event_count integer DEFAULT 1 NOT NULL",
    # Lignes existantes (aucune en production à cette date) : l'heure de création à défaut.
    "UPDATE alerts SET occurred_at = created_at, last_occurred_at = created_at",
    "ALTER TABLE alerts ALTER COLUMN occurred_at SET NOT NULL",
    "ALTER TABLE alerts ALTER COLUMN last_occurred_at SET NOT NULL",
    "ALTER TABLE alerts ADD CONSTRAINT ck_alerts_event_count_positive CHECK (event_count >= 1)",
    "ALTER TABLE alerts ADD CONSTRAINT ck_alerts_occurrence_order"
    " CHECK (last_occurred_at >= occurred_at)",
    "CREATE INDEX ix_alerts_occurred_at ON alerts (organization_id, occurred_at)",
]


def upgrade() -> None:
    for statement in UPGRADE:
        op.execute(statement)


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS ix_alerts_occurred_at")
    op.execute("ALTER TABLE alerts DROP CONSTRAINT IF EXISTS ck_alerts_occurrence_order")
    op.execute("ALTER TABLE alerts DROP CONSTRAINT IF EXISTS ck_alerts_event_count_positive")
    op.execute("ALTER TABLE alerts DROP COLUMN IF EXISTS event_count")
    op.execute("ALTER TABLE alerts DROP COLUMN IF EXISTS last_occurred_at")
    op.execute("ALTER TABLE alerts DROP COLUMN IF EXISTS occurred_at")

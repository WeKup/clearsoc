"""Étape 3.7 : une attaque peut ne pas avoir de position de cible.

Révision : 0014
Précédente : 0013
Créée le : 2026-11-25

- `attacks.target_lon` et `attacks.target_lat` deviennent facultatives, ensemble (contrainte
  `target_coordinates_together`) : une source sans région (GitHub, webhook réel) n'a pas de
  position à donner. Avant, l'Analyst abandonnait ces attaques sans rien dire ; maintenant
  l'attaquant s'affiche sur la carte, sans ligne.
- Les contraintes de bornes (`coordinates_valid`) restent : une valeur absente les satisfait,
  une valeur hors bornes les viole toujours.
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0014"
down_revision: str | None = "0013"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.alter_column("attacks", "target_lon", nullable=True)
    op.alter_column("attacks", "target_lat", nullable=True)
    op.create_check_constraint(
        op.f("ck_attacks_target_coordinates_together"),
        "attacks",
        "(target_lon IS NULL) = (target_lat IS NULL)",
    )


def downgrade() -> None:
    # Les attaques sans cible n'ont pas de valeur de repli : elles sont retirées.
    op.execute("DELETE FROM attacks WHERE target_lon IS NULL")
    op.drop_constraint(op.f("ck_attacks_target_coordinates_together"), "attacks", type_="check")
    op.alter_column("attacks", "target_lon", nullable=False)
    op.alter_column("attacks", "target_lat", nullable=False)

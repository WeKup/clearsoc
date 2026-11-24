"""Étape 3.2 : remplacement de la clé d'une source AWS, réémission d'un finding.

Révision : 0012
Précédente : 0011
Créée le : 2026-11-21

- `clearsoc_api` peut modifier `sources.account`, en plus de `status`, `error` et
  `credentials_encrypted` : pour une source AWS, `account` affiche l'identifiant de clé
  MASQUÉ (`AKIA••••MPLE · eu-west-3`), qui doit suivre la clé remplacée par
  `PUT /sources/{id}/credentials`. La clé complète n'y figure jamais.
- `incident_entities.kind` accepte `finding` : l'identité d'un finding chez sa source
  (`source:finding.uid`). L'Analyst reconnaît ainsi une réémission du même finding (GuardDuty
  met à jour un finding au lieu d'en créer un) et ne notifie pas une seconde fois si la
  sévérité de l'incident ne change pas. Ce type d'entité ne sert pas à corréler.
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0012"
down_revision: str | None = "0011"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

API_ROLE = "clearsoc_api"


def _entity_kinds(kinds: Sequence[str]) -> list[str]:
    values = ", ".join(f"'{k}'" for k in kinds)
    return [
        "ALTER TABLE incident_entities DROP CONSTRAINT ck_incident_entities_kind_valid",
        "ALTER TABLE incident_entities ADD CONSTRAINT ck_incident_entities_kind_valid"
        f" CHECK (kind IN ({values}))",
    ]


KINDS_0007 = ("user", "ip", "resource", "credential")


def upgrade() -> None:
    op.execute(f"GRANT UPDATE (account) ON sources TO {API_ROLE}")
    for statement in _entity_kinds((*KINDS_0007, "finding")):
        op.execute(statement)


def downgrade() -> None:
    op.execute("DELETE FROM incident_entities WHERE kind = 'finding'")
    for statement in _entity_kinds(KINDS_0007):
        op.execute(statement)
    op.execute(f"REVOKE UPDATE (account) ON sources FROM {API_ROLE}")

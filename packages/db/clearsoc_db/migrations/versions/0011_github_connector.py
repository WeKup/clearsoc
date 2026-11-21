"""Étape 3.1 : CVE d'un incident dans une colonne dédiée, remplacement d'une credential.

Révision : 0011
Précédente : 0010
Créée le : 2026-11-21

- `incidents.cve` : la CVE de l'incident, recopiée par l'Analyst depuis le champ structuré de
  l'événement (`vulnerabilities[].cve.uid`). Le feed la lit ici et plus jamais dans le titre.
  Nullable ; format contrôlé par la base (`CVE-AAAA-NNNN`, 4 à 19 chiffres). Les agents
  peuvent la remplir au rattachement d'une alerte (UPDATE sur cette seule colonne en plus).
- `organization_activity.action` accepte `source_credentials_replaced` : le jeton d'une source
  remplacé par un membre (`PUT /sources/{id}/credentials`). La ligne ne porte jamais le jeton.
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0011"
down_revision: str | None = "0010"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

AGENTS_ROLE = "clearsoc_agents"

ORG_ACTIONS_0010 = (
    "source_created",
    "source_reconnect_requested",
    "webhook_secret_rotated",
    "notification_preferences_updated",
)
ORG_ACTIONS = (*ORG_ACTIONS_0010, "source_credentials_replaced")
CVE_FORMAT = r"^CVE-[0-9]{4}-[0-9]{4,19}$"


def _in(values: Sequence[str]) -> str:
    return ", ".join(f"'{v}'" for v in values)


def _org_actions(values: Sequence[str]) -> list[str]:
    return [
        "ALTER TABLE organization_activity DROP CONSTRAINT ck_organization_activity_action_valid",
        "ALTER TABLE organization_activity ADD CONSTRAINT ck_organization_activity_action_valid"
        f" CHECK (action IN ({_in(values)}))",
    ]


UPGRADE = [
    "ALTER TABLE incidents ADD COLUMN cve text",
    f"ALTER TABLE incidents ADD CONSTRAINT ck_incidents_cve_format"
    f" CHECK (cve IS NULL OR cve ~ '{CVE_FORMAT}')",
    f"GRANT UPDATE (cve) ON incidents TO {AGENTS_ROLE}",
    *_org_actions(ORG_ACTIONS),
]

DOWNGRADE = [
    *_org_actions(ORG_ACTIONS_0010),
    f"REVOKE UPDATE (cve) ON incidents FROM {AGENTS_ROLE}",
    "ALTER TABLE incidents DROP CONSTRAINT IF EXISTS ck_incidents_cve_format",
    "ALTER TABLE incidents DROP COLUMN IF EXISTS cve",
]


def upgrade() -> None:
    for statement in UPGRADE:
        op.execute(statement)


def downgrade() -> None:
    for statement in DOWNGRADE:
        op.execute(statement)

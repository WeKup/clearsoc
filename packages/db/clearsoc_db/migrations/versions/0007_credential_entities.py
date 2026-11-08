"""Corrélation sur l'identité d'une credential : entité `credential` et sel par organisation.

Révision : 0007
Précédente : 0006
Créée le : 2026-11-08

Une clé exposée dans un dépôt et la même clé utilisée depuis une adresse externe n'ont ni IP
ni ressource en commun : sans ce lien, elles formaient deux incidents. L'Analyst enregistre
désormais une entité `credential` pour chaque identifiant de credential vu dans un événement
(`finding.credential_uid`, `actor.credential_uid`) et corrèle aussi sur elle.

L'identifiant n'est **jamais stocké en clair** : la valeur de l'entité est une empreinte
`HMAC-SHA256(sel de l'organisation, identifiant)`. Le sel (`organizations.entity_salt`) est
propre à chaque organisation et tiré au hasard à sa création : la même clé dans deux
organisations donne deux empreintes sans rapport, et une empreinte ne se retrouve pas par
dictionnaire sans le sel. L'affichage masqué (`AKIA••••MPLE`) vient toujours de l'événement.
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0007"
down_revision: str | None = "0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

UPGRADE = [
    # gen_random_uuid() est natif depuis PostgreSQL 13 : 122 bits aléatoires, sans extension.
    "ALTER TABLE organizations ADD COLUMN entity_salt text NOT NULL"
    " DEFAULT replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', '')",
    "ALTER TABLE incident_entities DROP CONSTRAINT ck_incident_entities_kind_valid",
    "ALTER TABLE incident_entities ADD CONSTRAINT ck_incident_entities_kind_valid"
    " CHECK (kind IN ('user', 'ip', 'resource', 'credential'))",
    # Une empreinte, jamais une valeur en clair : 64 caractères hexadécimaux préfixés.
    "ALTER TABLE incident_entities ADD CONSTRAINT ck_incident_entities_credential_fingerprint"
    " CHECK (kind <> 'credential' OR value ~ '^hmac-sha256:[0-9a-f]{64}$')",
]


def upgrade() -> None:
    for statement in UPGRADE:
        op.execute(statement)


def downgrade() -> None:
    op.execute("DELETE FROM incident_entities WHERE kind = 'credential'")
    op.execute(
        "ALTER TABLE incident_entities"
        " DROP CONSTRAINT IF EXISTS ck_incident_entities_credential_fingerprint"
    )
    op.execute("ALTER TABLE incident_entities DROP CONSTRAINT ck_incident_entities_kind_valid")
    op.execute(
        "ALTER TABLE incident_entities ADD CONSTRAINT ck_incident_entities_kind_valid"
        " CHECK (kind IN ('user', 'ip', 'resource'))"
    )
    op.execute("ALTER TABLE organizations DROP COLUMN IF EXISTS entity_salt")

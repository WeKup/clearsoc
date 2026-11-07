"""Ingestion : source activable, origine des événements, recherche d'une source de webhook.

Révision : 0004
Précédente : 0003
Créée le : 2026-11-07

- `sources.enabled` : une source désactivée n'est plus interrogée et son webhook refuse
  tout appel (même 401 qu'une source inconnue).
- `raw_events.origin` : `live` ou `backfill`. L'Analyst (2.6) le recopie dans
  `incidents.origin`, pour afficher « voici ce qu'on a trouvé sur vos 90 derniers jours ».
- `webhook_find_source(id)` : le webhook reçoit un identifiant de source SANS organisation.
  La RLS interdit au rôle applicatif de lire une source hors de son organisation : cette
  fonction SECURITY DEFINER, sur le modèle de `auth_find_user`, est la seule voie. Elle ne
  renvoie que l'organisation et les credentials CHIFFRÉES d'une source webhook active,
  rien d'autre. Son propriétaire, `clearsoc_ingest`, ne se connecte jamais et ne lit que
  ces colonnes des sources de type webhook.
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP_ROLE = "clearsoc_app"
INGEST_ROLE = "clearsoc_ingest"

# asyncpg n'accepte qu'une instruction par appel : une chaîne par instruction.
CREATE_ROLE = f"""
DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{INGEST_ROLE}') THEN
    CREATE ROLE {INGEST_ROLE} NOLOGIN;
  END IF;
END $$;
"""

FIND_SOURCE = [
    f"ALTER ROLE {INGEST_ROLE} NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE"
    " NOREPLICATION",
    f"GRANT USAGE ON SCHEMA public TO {INGEST_ROLE}",
    f"GRANT SELECT (id, organization_id, service, enabled, credentials_encrypted)"
    f" ON sources TO {INGEST_ROLE}",
    f"CREATE POLICY ingest_lookup ON sources FOR SELECT TO {INGEST_ROLE}"
    " USING (service = 'webhook')",
    """CREATE FUNCTION webhook_find_source(p_source_id uuid)
       RETURNS TABLE (organization_id uuid, credentials_encrypted bytea)
       LANGUAGE sql STABLE SECURITY DEFINER
       SET search_path = pg_catalog, pg_temp
       AS $$
         SELECT s.organization_id, s.credentials_encrypted FROM public.sources s
         WHERE s.id = p_source_id
           AND s.service = 'webhook'
           AND s.enabled
           AND s.credentials_encrypted IS NOT NULL
       $$""",
    f"ALTER FUNCTION webhook_find_source(uuid) OWNER TO {INGEST_ROLE}",
    "REVOKE ALL ON FUNCTION webhook_find_source(uuid) FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION webhook_find_source(uuid) TO {APP_ROLE}",
]


def upgrade() -> None:
    op.execute("ALTER TABLE sources ADD COLUMN enabled boolean DEFAULT true NOT NULL")
    op.execute("ALTER TABLE raw_events ADD COLUMN origin text DEFAULT 'live' NOT NULL")
    op.execute(
        "ALTER TABLE raw_events ADD CONSTRAINT ck_raw_events_origin_valid"
        " CHECK (origin IN ('live', 'backfill'))"
    )
    op.execute(CREATE_ROLE)
    for statement in FIND_SOURCE:
        op.execute(statement)


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS webhook_find_source(uuid)")
    op.execute("DROP POLICY IF EXISTS ingest_lookup ON sources")
    op.execute(f"REVOKE ALL ON sources FROM {INGEST_ROLE}")
    op.execute(f"REVOKE USAGE ON SCHEMA public FROM {INGEST_ROLE}")
    op.execute("ALTER TABLE raw_events DROP CONSTRAINT IF EXISTS ck_raw_events_origin_valid")
    op.execute("ALTER TABLE raw_events DROP COLUMN IF EXISTS origin")
    op.execute("ALTER TABLE sources DROP COLUMN IF EXISTS enabled")
    # Le rôle est propre au serveur (comme ceux de 0001) : on ne le supprime pas.

"""Analyst : clés d'unicité des incidents, attaques reliées à leur alerte, liste du poller.

Révision : 0006
Précédente : 0005
Créée le : 2026-11-07

Idempotence en base (un message peut être traité deux fois, limite notée en 2.4) :
- `incident_alerts` : une alerte appartient à UN incident au plus, unique `(organization_id,
  alert_id)` ;
- `incidents.idempotency_key` : l'incident ouvert par une alerte porte `alert:<id>`, unique
  par organisation. Deux passages sur la même alerte ne peuvent pas ouvrir deux incidents ;
- `attacks.alert_id` : une attaque par alerte au plus.

Corrélation : index `(organization_id, kind, value)` sur les entités, pour retrouver les
incidents qui partagent une IP ou une ressource.

Poller : `poller_list_sources()`, SECURITY DEFINER sur le modèle de `webhook_find_source`. La
RLS interdit au rôle applicatif de lister les sources de toutes les organisations ; le poller
en a besoin pour planifier. La fonction ne renvoie que des identifiants (organisation, source)
des sources actives et réelles, rien d'autre. Son propriétaire, `clearsoc_poller`, ne se
connecte jamais et ne lit que ces colonnes.
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP_ROLE = "clearsoc_app"
POLLER_ROLE = "clearsoc_poller"

# asyncpg n'accepte qu'une instruction par appel : une chaîne par instruction.
UNIQUENESS = [
    "ALTER TABLE incidents ADD COLUMN idempotency_key text",
    "ALTER TABLE incidents ADD CONSTRAINT uq_incidents_organization_id_idempotency_key"
    " UNIQUE (organization_id, idempotency_key)",
    "ALTER TABLE incident_alerts ADD CONSTRAINT uq_incident_alerts_organization_id_alert_id"
    " UNIQUE (organization_id, alert_id)",
    "ALTER TABLE attacks ADD COLUMN alert_id uuid",
    "ALTER TABLE attacks ADD CONSTRAINT fk_attacks_organization_id_alert_id_alerts"
    " FOREIGN KEY (organization_id, alert_id) REFERENCES alerts (organization_id, id)"
    " ON DELETE SET NULL (alert_id)",
    "ALTER TABLE attacks ADD CONSTRAINT uq_attacks_organization_id_alert_id"
    " UNIQUE (organization_id, alert_id)",
    "CREATE INDEX ix_incident_entities_lookup ON incident_entities (organization_id, kind, value)",
    "CREATE INDEX ix_incidents_last_seen ON incidents (organization_id, last_seen)",
]

CREATE_ROLE = f"""
DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{POLLER_ROLE}') THEN
    CREATE ROLE {POLLER_ROLE} NOLOGIN;
  END IF;
END $$;
"""

LIST_SOURCES = [
    f"ALTER ROLE {POLLER_ROLE} NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE"
    " NOREPLICATION",
    f"GRANT USAGE ON SCHEMA public TO {POLLER_ROLE}",
    f"GRANT SELECT (id, organization_id, enabled, is_demo) ON sources TO {POLLER_ROLE}",
    f"CREATE POLICY poller_list ON sources FOR SELECT TO {POLLER_ROLE}"
    " USING (enabled AND NOT is_demo)",
    """CREATE FUNCTION poller_list_sources()
       RETURNS TABLE (organization_id uuid, source_id uuid)
       LANGUAGE sql STABLE SECURITY DEFINER
       SET search_path = pg_catalog, pg_temp
       AS $$
         SELECT s.organization_id, s.id FROM public.sources s
         WHERE s.enabled AND NOT s.is_demo
         ORDER BY s.organization_id, s.id
       $$""",
    f"ALTER FUNCTION poller_list_sources() OWNER TO {POLLER_ROLE}",
    "REVOKE ALL ON FUNCTION poller_list_sources() FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION poller_list_sources() TO {APP_ROLE}",
]


def upgrade() -> None:
    for statement in UNIQUENESS:
        op.execute(statement)
    op.execute(CREATE_ROLE)
    for statement in LIST_SOURCES:
        op.execute(statement)


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS poller_list_sources()")
    op.execute("DROP POLICY IF EXISTS poller_list ON sources")
    op.execute(f"REVOKE ALL ON sources FROM {POLLER_ROLE}")
    op.execute(f"REVOKE USAGE ON SCHEMA public FROM {POLLER_ROLE}")
    op.execute("DROP INDEX IF EXISTS ix_incidents_last_seen")
    op.execute("DROP INDEX IF EXISTS ix_incident_entities_lookup")
    op.execute("ALTER TABLE attacks DROP CONSTRAINT IF EXISTS uq_attacks_organization_id_alert_id")
    op.execute(
        "ALTER TABLE attacks DROP CONSTRAINT IF EXISTS fk_attacks_organization_id_alert_id_alerts"
    )
    op.execute("ALTER TABLE attacks DROP COLUMN IF EXISTS alert_id")
    op.execute(
        "ALTER TABLE incident_alerts"
        " DROP CONSTRAINT IF EXISTS uq_incident_alerts_organization_id_alert_id"
    )
    op.execute(
        "ALTER TABLE incidents"
        " DROP CONSTRAINT IF EXISTS uq_incidents_organization_id_idempotency_key"
    )
    op.execute("ALTER TABLE incidents DROP COLUMN IF EXISTS idempotency_key")
    # Le rôle est propre au serveur (comme ceux de 0001) : on ne le supprime pas.

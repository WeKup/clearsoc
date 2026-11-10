"""Partie B de l'étape 2.8 : journal hors incident, actions préparées, cible d'une action.

Révision : 0010
Précédente : 0009
Créée le : 2026-11-09

- `organization_activity` : ce qu'un membre fait sur l'organisation et pas sur un incident
  (créer une source, relancer sa synchro, faire tourner le secret d'un webhook, changer ses
  préférences). L'API n'a que le droit d'y AJOUTER des lignes de son organisation (politique
  d'INSERT), sans les relire ; `created_at` est fixé par la base. Un trigger refuse UPDATE,
  DELETE et TRUNCATE à tout le monde, superuser compris. Pas de chaînage de hachage
  (contrairement à `incident_activity`) : limite notée dans decisions.md.
- `incident_activity.action` accepte `action_prepared` : une action de réponse préparée
  depuis l'incident (jamais exécutée en Phase 1).
- `incident_has_credential(incident, identifiant)` : « cette clé fait-elle partie de cet
  incident ? ». Les credentials ne sont stockées qu'en empreinte HMAC salée par organisation
  (0007), et l'API ne doit pas lire le sel. Cette fonction SECURITY DEFINER calcule
  l'empreinte avec le sel de l'organisation COURANTE (`app.org_id`) et renvoie un booléen,
  rien d'autre. Propriétaire : `clearsoc_actions`, qui ne se connecte jamais. HMAC-SHA256
  écrit en SQL (RFC 2104, bloc de 64 octets) : pgcrypto n'est pas installé.
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0010"
down_revision: str | None = "0009"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

API_ROLE = "clearsoc_api"
ACTIONS_ROLE = "clearsoc_actions"

ORG_ACTIONS = (
    "source_created",
    "source_reconnect_requested",
    "webhook_secret_rotated",
    "notification_preferences_updated",
)
INCIDENT_ACTIONS = (
    "created",
    "viewed",
    "acknowledged",
    "escalated",
    "resolved",
    "reopened",
    "playbook_step_checked",
    "playbook_step_unchecked",
    "text_generated",
)


def _in(values: Sequence[str]) -> str:
    return ", ".join(f"'{v}'" for v in values)


APPEND_ONLY = """
CREATE FUNCTION organization_activity_append_only() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  RAISE EXCEPTION 'organization_activity est append-only : % refusé', TG_OP;
END;
$$;
"""

HAS_CREDENTIAL = """
CREATE FUNCTION incident_has_credential(p_incident_id uuid, p_credential_uid text)
RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  org uuid := public.app_current_org();
  k bytea;
  inner_key bytea;
  outer_key bytea;
  fingerprint text;
BEGIN
  IF org IS NULL OR p_credential_uid IS NULL THEN
    RETURN false;
  END IF;
  SELECT convert_to(o.entity_salt, 'UTF8') INTO k FROM public.organizations o WHERE o.id = org;
  IF k IS NULL THEN
    RETURN false;
  END IF;
  -- HMAC (RFC 2104) : clé ramenée à un bloc de 64 octets, puis XOR 0x36 / 0x5c.
  IF octet_length(k) > 64 THEN
    k := sha256(k);
  END IF;
  k := k || decode(repeat('00', 64 - octet_length(k)), 'hex');
  inner_key := k;
  outer_key := k;
  FOR i IN 0..63 LOOP
    inner_key := set_byte(inner_key, i, get_byte(k, i) # 54);
    outer_key := set_byte(outer_key, i, get_byte(k, i) # 92);
  END LOOP;
  fingerprint := 'hmac-sha256:' || encode(
    sha256(outer_key || sha256(inner_key || convert_to(btrim(p_credential_uid), 'UTF8'))),
    'hex'
  );
  RETURN EXISTS (
    SELECT 1 FROM public.incident_entities e
    WHERE e.organization_id = org AND e.incident_id = p_incident_id
      AND e.kind = 'credential' AND e.value = fingerprint
  );
END;
$$;
"""

UPGRADE = [
    # --- Journal hors incident ---------------------------------------------------------------
    f"""CREATE TABLE organization_activity (
         id uuid NOT NULL,
         organization_id uuid NOT NULL,
         actor_type text NOT NULL,
         actor_id text,
         action text NOT NULL,
         subject_id uuid,
         metadata jsonb NOT NULL DEFAULT '{{}}',
         created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
         CONSTRAINT pk_organization_activity PRIMARY KEY (id),
         CONSTRAINT fk_organization_activity_organization_id_organizations
           FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE RESTRICT,
         CONSTRAINT ck_organization_activity_actor_type_valid
           CHECK (actor_type IN ('user', 'agent', 'system')),
         CONSTRAINT ck_organization_activity_action_valid CHECK (action IN ({_in(ORG_ACTIONS)}))
       )""",
    "CREATE INDEX ix_organization_activity_org ON organization_activity"
    " (organization_id, created_at)",
    "ALTER TABLE organization_activity ENABLE ROW LEVEL SECURITY",
    "ALTER TABLE organization_activity FORCE ROW LEVEL SECURITY",
    f"""CREATE POLICY organization_activity_append ON organization_activity FOR INSERT
        TO {API_ROLE} WITH CHECK (organization_id = app_current_org())""",
    f"""GRANT INSERT (id, organization_id, actor_type, actor_id, action, subject_id, metadata)
        ON organization_activity TO {API_ROLE}""",
    APPEND_ONLY,
    "CREATE TRIGGER organization_activity_no_rewrite BEFORE UPDATE OR DELETE"
    " ON organization_activity FOR EACH ROW EXECUTE FUNCTION organization_activity_append_only()",
    "CREATE TRIGGER organization_activity_no_truncate BEFORE TRUNCATE"
    " ON organization_activity FOR EACH STATEMENT"
    " EXECUTE FUNCTION organization_activity_append_only()",
    # --- Action préparée dans le journal de l'incident ---------------------------------------
    "ALTER TABLE incident_activity DROP CONSTRAINT ck_incident_activity_action_valid",
    "ALTER TABLE incident_activity ADD CONSTRAINT ck_incident_activity_action_valid"
    f" CHECK (action IN ({_in((*INCIDENT_ACTIONS, 'action_prepared'))}))",
    # --- La clé visée fait-elle partie de l'incident ? ---------------------------------------
    f"""
    DO $$
    BEGIN
      IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{ACTIONS_ROLE}') THEN
        CREATE ROLE {ACTIONS_ROLE} NOLOGIN;
      END IF;
    END $$;
    """,
    f"ALTER ROLE {ACTIONS_ROLE} NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE",
    f"GRANT USAGE ON SCHEMA public TO {ACTIONS_ROLE}",
    f"GRANT SELECT (id, entity_salt) ON organizations TO {ACTIONS_ROLE}",
    f"GRANT SELECT (organization_id, incident_id, kind, value) ON incident_entities"
    f" TO {ACTIONS_ROLE}",
    f"""CREATE POLICY actions_lookup ON organizations FOR SELECT TO {ACTIONS_ROLE}
        USING (id = app_current_org())""",
    f"""CREATE POLICY actions_lookup ON incident_entities FOR SELECT TO {ACTIONS_ROLE}
        USING (organization_id = app_current_org())""",
    HAS_CREDENTIAL,
    f"ALTER FUNCTION incident_has_credential(uuid, text) OWNER TO {ACTIONS_ROLE}",
    "REVOKE ALL ON FUNCTION incident_has_credential(uuid, text) FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION incident_has_credential(uuid, text) TO {API_ROLE}",
]


def upgrade() -> None:
    for statement in UPGRADE:
        op.execute(statement)


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS incident_has_credential(uuid, text)")
    op.execute("DROP POLICY IF EXISTS actions_lookup ON incident_entities")
    op.execute("DROP POLICY IF EXISTS actions_lookup ON organizations")
    op.execute(f"REVOKE ALL ON incident_entities FROM {ACTIONS_ROLE}")
    op.execute(f"REVOKE ALL ON organizations FROM {ACTIONS_ROLE}")
    op.execute(f"REVOKE USAGE ON SCHEMA public FROM {ACTIONS_ROLE}")
    op.execute("ALTER TABLE incident_activity DROP CONSTRAINT ck_incident_activity_action_valid")
    op.execute(
        "ALTER TABLE incident_activity ADD CONSTRAINT ck_incident_activity_action_valid"
        f" CHECK (action IN ({_in(INCIDENT_ACTIONS)}))"
    )
    op.execute("DROP TABLE IF EXISTS organization_activity")
    op.execute("DROP FUNCTION IF EXISTS organization_activity_append_only()")

"""Étape 3.4 : sources de démonstration créées par l'API, et reset du simulateur.

Révision : 0013
Précédente : 0012
Créée le : 2026-11-24

- `clearsoc_api` peut écrire `sources.is_demo` à la CRÉATION (colonne ajoutée à son INSERT).
  Le simulateur est un client de l'API publique : il ne crée pas ses sources par un autre
  chemin. L'API n'accepte `demo: true` que si le serveur est en mode démo (`DEMO_MODE`).
- `is_demo` ne change jamais ensuite : aucun rôle n'a UPDATE sur la colonne (0008), et un
  trigger refuse le changement à TOUS, superuser compris. Une source réelle ne peut donc pas
  devenir une source de démo (elle échapperait au poller et gagnerait la géolocalisation
  déclarée), ni l'inverse (une source de démo ne serait plus purgée).
- `reset_demo_incident_counter(organization)` : après le reset du simulateur, les numéros
  d'incident repartent de 1000, pour que deux lancements donnent les mêmes textes (les
  variantes de formulation dépendent du numéro). La fonction ne touche le compteur QUE si
  l'organisation n'a plus aucun incident : un numéro réel n'est jamais réutilisé. Propriétaire :
  `clearsoc_demo_reset`, rôle qui ne se connecte jamais, avec les seules colonnes nécessaires ;
  seul `clearsoc_maintenance` peut l'appeler.
- `webhook_protect_credential(valeur)` : le webhook (rôle `clearsoc_api`) reçoit des valeurs
  complètes de clés et ne doit ni les stocker ni fournir lui-même leur empreinte. La fonction
  (SECURITY DEFINER, propriétaire `clearsoc_actions` de 0010, qui ne se connecte jamais)
  renvoie l'empreinte salée avec le sel de l'organisation COURANTE (`app.org_id`) : l'API ne lit
  jamais le sel. Même HMAC que `clearsoc_shared.fingerprint` (écrit en SQL, pgcrypto n'est pas
  installé). La valeur voyage en paramètre lié : `log_parameter_max_length` et
  `log_parameter_max_length_on_error` sont mis à 0 pour le rôle de l'API, le serveur ne la
  recopie donc pas dans ses journaux.
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0013"
down_revision: str | None = "0012"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

API_ROLE = "clearsoc_api"
MAINTENANCE_ROLE = "clearsoc_maintenance"
RESET_ROLE = "clearsoc_demo_reset"
# Propriétaire de `incident_has_credential` (0010) : lit `organizations.entity_salt`.
ACTIONS_ROLE = "clearsoc_actions"
# Premier numéro d'incident d'une organisation (`clearsoc_db.models.organization`).
FIRST_INCIDENT_NUMBER = 1000

CREATE_RESET_ROLE = f"""
DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{RESET_ROLE}') THEN
    CREATE ROLE {RESET_ROLE} NOLOGIN;
  END IF;
END $$;
"""

IMMUTABLE_FLAG = [
    """CREATE FUNCTION sources_is_demo_immutable() RETURNS trigger
       LANGUAGE plpgsql
       SET search_path = pg_catalog, pg_temp
       AS $$
       BEGIN
         RAISE EXCEPTION 'sources.is_demo est fixé à la création et ne change jamais';
       END
       $$""",
    "CREATE TRIGGER sources_is_demo_immutable BEFORE UPDATE ON sources"
    " FOR EACH ROW WHEN (OLD.is_demo IS DISTINCT FROM NEW.is_demo)"
    " EXECUTE FUNCTION sources_is_demo_immutable()",
]

RESET_COUNTER = [
    f"ALTER ROLE {RESET_ROLE} NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE"
    " NOREPLICATION",
    f"GRANT USAGE ON SCHEMA public TO {RESET_ROLE}",
    f"GRANT SELECT (id, next_incident_number), UPDATE (next_incident_number)"
    f" ON organizations TO {RESET_ROLE}",
    f"GRANT SELECT (organization_id) ON incidents TO {RESET_ROLE}",
    # Sans politique, la RLS (forcée) ne montrerait aucune ligne à ce rôle. Les colonnes
    # accordées et le corps de la fonction bornent ce qu'il peut faire de ces lignes.
    f"CREATE POLICY demo_reset_organizations ON organizations FOR SELECT TO {RESET_ROLE}"
    " USING (true)",
    f"CREATE POLICY demo_reset_counter ON organizations FOR UPDATE TO {RESET_ROLE}"
    " USING (true) WITH CHECK (true)",
    f"CREATE POLICY demo_reset_incidents ON incidents FOR SELECT TO {RESET_ROLE} USING (true)",
    f"""CREATE FUNCTION reset_demo_incident_counter(target uuid) RETURNS boolean
       LANGUAGE plpgsql SECURITY DEFINER
       SET search_path = pg_catalog, pg_temp
       AS $$
       DECLARE
         updated integer;
       BEGIN
         UPDATE public.organizations o
            SET next_incident_number = {FIRST_INCIDENT_NUMBER}
          WHERE o.id = target
            AND o.next_incident_number <> {FIRST_INCIDENT_NUMBER}
            AND NOT EXISTS (SELECT 1 FROM public.incidents i WHERE i.organization_id = target);
         GET DIAGNOSTICS updated = ROW_COUNT;
         RETURN updated = 1;
       END
       $$""",
    f"ALTER FUNCTION reset_demo_incident_counter(uuid) OWNER TO {RESET_ROLE}",
    "REVOKE ALL ON FUNCTION reset_demo_incident_counter(uuid) FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION reset_demo_incident_counter(uuid) TO {MAINTENANCE_ROLE}",
]

PROTECT_CREDENTIAL = [
    """CREATE FUNCTION webhook_protect_credential(p_value text) RETURNS text
       LANGUAGE plpgsql STABLE SECURITY DEFINER
       SET search_path = pg_catalog, pg_temp
       AS $$
       DECLARE
         org uuid := public.app_current_org();
         k bytea;
         inner_key bytea;
         outer_key bytea;
       BEGIN
         IF org IS NULL OR p_value IS NULL THEN
           RETURN NULL;
         END IF;
         SELECT convert_to(o.entity_salt, 'UTF8') INTO k
           FROM public.organizations o WHERE o.id = org;
         IF k IS NULL THEN
           RETURN NULL;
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
         RETURN 'hmac-sha256:' || encode(
           sha256(outer_key || sha256(inner_key || convert_to(btrim(p_value), 'UTF8'))),
           'hex'
         );
       END
       $$""",
    f"ALTER FUNCTION webhook_protect_credential(text) OWNER TO {ACTIONS_ROLE}",
    "REVOKE ALL ON FUNCTION webhook_protect_credential(text) FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION webhook_protect_credential(text) TO {API_ROLE}",
    # Le serveur ne journalise jamais la valeur liée (ni dans une requête lente, ni en erreur).
    f"ALTER ROLE {API_ROLE} SET log_parameter_max_length = 0",
    f"ALTER ROLE {API_ROLE} SET log_parameter_max_length_on_error = 0",
]


def upgrade() -> None:
    op.execute(f"GRANT INSERT (is_demo) ON sources TO {API_ROLE}")
    for statement in IMMUTABLE_FLAG:
        op.execute(statement)
    op.execute(CREATE_RESET_ROLE)
    for statement in RESET_COUNTER:
        op.execute(statement)
    for statement in PROTECT_CREDENTIAL:
        op.execute(statement)


def downgrade() -> None:
    op.execute(f"ALTER ROLE {API_ROLE} RESET log_parameter_max_length_on_error")
    op.execute(f"ALTER ROLE {API_ROLE} RESET log_parameter_max_length")
    op.execute("DROP FUNCTION IF EXISTS webhook_protect_credential(text)")
    op.execute("DROP FUNCTION IF EXISTS reset_demo_incident_counter(uuid)")
    op.execute("DROP POLICY IF EXISTS demo_reset_incidents ON incidents")
    op.execute("DROP POLICY IF EXISTS demo_reset_counter ON organizations")
    op.execute("DROP POLICY IF EXISTS demo_reset_organizations ON organizations")
    op.execute(f"REVOKE ALL ON incidents FROM {RESET_ROLE}")
    op.execute(f"REVOKE ALL ON organizations FROM {RESET_ROLE}")
    op.execute(f"REVOKE USAGE ON SCHEMA public FROM {RESET_ROLE}")
    op.execute("DROP TRIGGER IF EXISTS sources_is_demo_immutable ON sources")
    op.execute("DROP FUNCTION IF EXISTS sources_is_demo_immutable()")
    op.execute(f"REVOKE INSERT (is_demo) ON sources FROM {API_ROLE}")

"""Journal d'activité : append-only, chaîné par hachage, sérialisé par organisation.

Révision : 0002
Précédente : 0001
Créée le : 2026-11-01

Chaque ligne contient le hachage de la précédente (même organisation, même chaîne :
réelle ou démo, D-23). Modifier ou supprimer une ligne casse la chaîne, ce que
`verify_activity_journal` détecte et localise. Limite : supprimer les DERNIÈRES lignes
d'une chaîne ne laisse pas de rupture ; seul un ancrage externe du dernier hachage
(export des preuves, phase 2) le détecte. Les insertions d'une organisation sont sérialisées
par un verrou consultatif : sans lui, deux insertions simultanées reprendraient le
même maillon et la chaîne bifurquerait.
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

ROW_HASH = """
CREATE FUNCTION activity_row_hash(
  prev bytea, org uuid, incident uuid, demo boolean, seq bigint,
  actor_type text, actor_id text, action text, metadata jsonb, created_at timestamptz
) RETURNS bytea
LANGUAGE sql STABLE
AS $$
  -- Tableau JSON : sérialisation sans ambiguïté (NULL, séparateurs) et déterministe
  -- (jsonb normalise l'ordre des clés de metadata).
  SELECT sha256(
    coalesce(prev, ''::bytea) || convert_to(
      jsonb_build_array(
        org, incident, demo, seq, actor_type, actor_id, action, metadata,
        to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
      )::text,
      'UTF8'
    )
  )
$$;
"""

BEFORE_INSERT = """
CREATE FUNCTION incident_activity_before_insert() RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
  previous bytea;
BEGIN
  -- La lecture du maillon précédent doit voir les insertions validées entre-temps :
  -- c'est vrai en READ COMMITTED (nouvel instantané à chaque requête), pas au-delà.
  IF current_setting('transaction_isolation') <> 'read committed' THEN
    RAISE EXCEPTION 'incident_activity : écriture uniquement en READ COMMITTED (isolation %)',
      current_setting('transaction_isolation');
  END IF;

  -- Une seule insertion à la fois par organisation, jusqu'à la fin de la transaction.
  PERFORM pg_advisory_xact_lock(
    hashtextextended('incident_activity:' || NEW.organization_id::text, 0)
  );

  -- La chaîne (réelle ou démo) suit l'incident ; STRICT échoue s'il est invisible ou absent.
  SELECT i.is_demo INTO STRICT NEW.is_demo
  FROM incidents i
  WHERE i.organization_id = NEW.organization_id AND i.id = NEW.incident_id;

  -- Numéro et heure attribués après le verrou : leur ordre est celui de la chaîne.
  NEW.seq := nextval('incident_activity_seq');
  NEW.created_at := clock_timestamp();

  SELECT a.row_hash INTO previous
  FROM incident_activity a
  WHERE a.organization_id = NEW.organization_id AND a.is_demo = NEW.is_demo
  ORDER BY a.seq DESC
  LIMIT 1;

  NEW.prev_hash := previous;
  NEW.row_hash := activity_row_hash(
    previous, NEW.organization_id, NEW.incident_id, NEW.is_demo, NEW.seq,
    NEW.actor_type, NEW.actor_id, NEW.action, NEW.metadata, NEW.created_at
  );
  RETURN NEW;
END;
$$;
"""

APPEND_ONLY = """
CREATE FUNCTION incident_activity_append_only() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  -- Seule exception : le rôle de maintenance supprime la chaîne de DÉMO (reset du
  -- simulateur, D-22). Jamais une ligne réelle, jamais de modification. La RLS borne
  -- déjà ce rôle aux lignes de démo (0003) : ceci en est la seconde barrière.
  IF TG_OP = 'DELETE' AND current_user = 'clearsoc_maintenance' AND OLD.is_demo THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'incident_activity est append-only : % refusé', TG_OP;
END;
$$;
"""

# Ce trigger empêche toute réécriture par l'application et par la maintenance, et refuse
# les UPDATE/DELETE/TRUNCATE d'un superuser distrait. Il ne protège PAS d'un superuser qui
# le désactive : c'est la chaîne de hachage, vérifiée ci-dessous, qui rend l'altération
# détectable et localisable.
VERIFY = """
CREATE FUNCTION verify_activity_journal(org uuid)
RETURNS TABLE (seq bigint, is_demo boolean, incident_id uuid, problem text)
LANGUAGE sql STABLE
AS $$
  -- Parcourt les deux chaînes de l'organisation (réelle et démo) et renvoie chaque
  -- rupture : 'content' = la ligne a été modifiée ; 'link' = son maillon précédent
  -- n'est plus celui attendu (ligne supprimée ou insérée hors trigger avant elle).
  SELECT c.seq, c.is_demo, c.incident_id,
         CASE WHEN c.row_hash IS DISTINCT FROM c.computed THEN 'content' ELSE 'link' END
  FROM (
    SELECT a.seq, a.is_demo, a.incident_id, a.prev_hash, a.row_hash,
           lag(a.row_hash) OVER (PARTITION BY a.is_demo ORDER BY a.seq) AS expected_prev,
           activity_row_hash(
             a.prev_hash, a.organization_id, a.incident_id, a.is_demo, a.seq,
             a.actor_type, a.actor_id, a.action, a.metadata, a.created_at
           ) AS computed
    FROM incident_activity a
    WHERE a.organization_id = org
  ) c
  WHERE c.prev_hash IS DISTINCT FROM c.expected_prev
     OR c.row_hash IS DISTINCT FROM c.computed
  ORDER BY c.is_demo, c.seq
$$;
"""


def upgrade() -> None:
    op.execute(ROW_HASH)
    op.execute(BEFORE_INSERT)
    op.execute(APPEND_ONLY)
    op.execute(VERIFY)
    op.execute(
        "CREATE TRIGGER incident_activity_chain BEFORE INSERT ON incident_activity"
        " FOR EACH ROW EXECUTE FUNCTION incident_activity_before_insert()"
    )
    op.execute(
        "CREATE TRIGGER incident_activity_no_rewrite BEFORE UPDATE OR DELETE ON incident_activity"
        " FOR EACH ROW EXECUTE FUNCTION incident_activity_append_only()"
    )
    op.execute(
        "CREATE TRIGGER incident_activity_no_truncate BEFORE TRUNCATE ON incident_activity"
        " FOR EACH STATEMENT EXECUTE FUNCTION incident_activity_append_only()"
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS incident_activity_no_truncate ON incident_activity")
    op.execute("DROP TRIGGER IF EXISTS incident_activity_no_rewrite ON incident_activity")
    op.execute("DROP TRIGGER IF EXISTS incident_activity_chain ON incident_activity")
    op.execute("DROP FUNCTION IF EXISTS verify_activity_journal(uuid)")
    op.execute("DROP FUNCTION IF EXISTS incident_activity_append_only()")
    op.execute("DROP FUNCTION IF EXISTS incident_activity_before_insert()")
    op.execute(
        "DROP FUNCTION IF EXISTS activity_row_hash(bytea, uuid, uuid, boolean, bigint,"
        " text, text, text, jsonb, timestamptz)"
    )

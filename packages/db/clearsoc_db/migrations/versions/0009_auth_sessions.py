"""Sessions : refresh tokens rotatifs, journal d'authentification, appartenances de l'utilisateur.

Révision : 0009
Précédente : 0008
Créée le : 2026-11-09

- `refresh_tokens` : un jeton opaque par rotation, stocké HACHÉ (SHA-256 d'un jeton de 256
  bits aléatoires), groupé par famille (`family_id` = une session, un appareil). Un jeton
  déjà utilisé qui revient = vol probable : toute la famille est révoquée. RLS : l'API ne
  voit que les jetons de l'utilisateur courant (`app.user_id`).
- `auth_refresh_lookup(hash)` : le refresh arrive sans aucun contexte (pas d'access token
  valide). Fonction SECURITY DEFINER sur le modèle de `auth_find_user` : entrée = un
  hachage, sortie = l'état du jeton, rien d'autre. Propriétaire : `clearsoc_auth`.
- `auth_events` : journal des événements d'authentification (connexion, verrouillage,
  déconnexion globale, réutilisation de refresh…). L'API n'a QUE le droit d'y ajouter : ni
  lecture, ni modification, ni suppression. Jamais de secret : l'e-mail saisi n'y figure
  qu'en empreinte HMAC.
- `memberships_self` : l'utilisateur voit ses propres appartenances sans organisation fixée
  (choix de l'organisation à la connexion et au refresh).

Ces tables n'ont pas d'`organization_id` : une session et un échec de connexion précèdent le
choix d'une organisation (un e-mail inconnu n'en a aucune).
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0009"
down_revision: str | None = "0008"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

API_ROLE = "clearsoc_api"
AUTH_ROLE = "clearsoc_auth"

AUTH_EVENTS = (
    "registered",
    "login_succeeded",
    "login_locked",
    "logout",
    "logout_all",
    "refresh_reuse_detected",
    "password_changed",
)

UPGRADE = [
    """CREATE TABLE refresh_tokens (
         id uuid NOT NULL,
         family_id uuid NOT NULL,
         user_id uuid NOT NULL,
         token_hash bytea NOT NULL,
         created_at timestamptz NOT NULL,
         expires_at timestamptz NOT NULL,
         family_expires_at timestamptz NOT NULL,
         used_at timestamptz,
         revoked_at timestamptz,
         CONSTRAINT pk_refresh_tokens PRIMARY KEY (id),
         CONSTRAINT fk_refresh_tokens_user_id_users FOREIGN KEY (user_id)
           REFERENCES users (id) ON DELETE CASCADE,
         CONSTRAINT uq_refresh_tokens_token_hash UNIQUE (token_hash),
         CONSTRAINT ck_refresh_tokens_hash_length CHECK (octet_length(token_hash) = 32),
         CONSTRAINT ck_refresh_tokens_expiry CHECK (expires_at > created_at)
       )""",
    "CREATE INDEX ix_refresh_tokens_family_id ON refresh_tokens (family_id)",
    "CREATE INDEX ix_refresh_tokens_user_id ON refresh_tokens (user_id)",
    "ALTER TABLE refresh_tokens ENABLE ROW LEVEL SECURITY",
    "ALTER TABLE refresh_tokens FORCE ROW LEVEL SECURITY",
    f"""CREATE POLICY refresh_tokens_self ON refresh_tokens TO {API_ROLE}
        USING (user_id = app_current_user()) WITH CHECK (user_id = app_current_user())""",
    f"GRANT SELECT, INSERT, UPDATE (used_at, revoked_at) ON refresh_tokens TO {API_ROLE}",
    # Lecture par la seule fonction de recherche (même modèle que auth_find_user).
    f"""GRANT SELECT (id, family_id, user_id, token_hash, expires_at, family_expires_at,
        used_at, revoked_at) ON refresh_tokens TO {AUTH_ROLE}""",
    f"CREATE POLICY auth_lookup ON refresh_tokens FOR SELECT TO {AUTH_ROLE} USING (true)",
    """CREATE FUNCTION auth_refresh_lookup(p_token_hash bytea)
       RETURNS TABLE (token_id uuid, family_id uuid, user_id uuid, expires_at timestamptz,
                      family_expires_at timestamptz, used_at timestamptz,
                      revoked_at timestamptz)
       LANGUAGE sql STABLE SECURITY DEFINER
       SET search_path = pg_catalog, pg_temp
       AS $$
         SELECT t.id, t.family_id, t.user_id, t.expires_at, t.family_expires_at, t.used_at,
                t.revoked_at
         FROM public.refresh_tokens t WHERE t.token_hash = p_token_hash
       $$""",
    f"ALTER FUNCTION auth_refresh_lookup(bytea) OWNER TO {AUTH_ROLE}",
    "REVOKE ALL ON FUNCTION auth_refresh_lookup(bytea) FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION auth_refresh_lookup(bytea) TO {API_ROLE}",
    # --- Journal d'authentification : ajout seulement --------------------------------------
    f"""CREATE TABLE auth_events (
         id uuid NOT NULL DEFAULT gen_random_uuid(),
         at timestamptz NOT NULL,
         event text NOT NULL,
         user_id uuid,
         ip inet,
         metadata jsonb NOT NULL DEFAULT '{{}}',
         CONSTRAINT pk_auth_events PRIMARY KEY (id),
         CONSTRAINT fk_auth_events_user_id_users FOREIGN KEY (user_id)
           REFERENCES users (id) ON DELETE SET NULL,
         CONSTRAINT ck_auth_events_event_valid CHECK (event IN ({
        ", ".join(f"'{e}'" for e in AUTH_EVENTS)
    }))
       )""",
    "CREATE INDEX ix_auth_events_at ON auth_events (at)",
    "CREATE INDEX ix_auth_events_user_id ON auth_events (user_id, at)",
    "ALTER TABLE auth_events ENABLE ROW LEVEL SECURITY",
    "ALTER TABLE auth_events FORCE ROW LEVEL SECURITY",
    f"CREATE POLICY auth_events_append ON auth_events FOR INSERT TO {API_ROLE} WITH CHECK (true)",
    f"GRANT INSERT ON auth_events TO {API_ROLE}",
    # --- Appartenances de l'utilisateur courant ------------------------------------------------
    f"""CREATE POLICY memberships_self ON memberships FOR SELECT TO {API_ROLE}
        USING (user_id = app_current_user())""",
]


def upgrade() -> None:
    for statement in UPGRADE:
        op.execute(statement)


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS memberships_self ON memberships")
    op.execute("DROP TABLE IF EXISTS auth_events")
    op.execute("DROP FUNCTION IF EXISTS auth_refresh_lookup(bytea)")
    op.execute("DROP TABLE IF EXISTS refresh_tokens")

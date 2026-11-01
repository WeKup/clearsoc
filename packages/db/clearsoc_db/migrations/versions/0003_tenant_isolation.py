"""Isolation : Row-Level Security forcée sur toutes les tables, y compris users.

Révision : 0003
Précédente : 0002
Créée le : 2026-11-01

Chaque table métier n'expose au rôle applicatif que les lignes de l'organisation fixée
dans la transaction (`app.org_id`, posé par `clearsoc_db.tenancy.tenant_session`) :
- USING : ce qu'on peut lire, modifier et supprimer ;
- WITH CHECK : ce qu'on peut écrire (insertion, ou modification qui changerait l'organisation).
Sans organisation fixée, `app_current_org()` vaut NULL : aucune ligne ne correspond.

FORCE : la RLS s'applique aussi au propriétaire des tables. Seul le superuser (migrations)
y échappe. Aucun rôle de l'application n'a BYPASSRLS : chacun ne voit que ce que ses
politiques autorisent (`users` : soi et ses collègues ; maintenance : événements bruts de
plus de 7 jours et données de démo ; clearsoc_auth : lecture de users via auth_find_user).
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP_ROLE = "clearsoc_app"
MAINTENANCE_ROLE = "clearsoc_maintenance"
AUTH_ROLE = "clearsoc_auth"

# Table → colonne qui désigne l'organisation propriétaire de la ligne.
ISOLATED_TABLES: dict[str, str] = {
    "organizations": "id",
    "memberships": "organization_id",
    "invitations": "organization_id",
    "notification_preferences": "organization_id",
    "sources": "organization_id",
    "raw_events": "organization_id",
    "alerts": "organization_id",
    "incidents": "organization_id",
    "incident_alerts": "organization_id",
    "incident_timeline": "organization_id",
    "incident_entities": "organization_id",
    "incident_playbook_progress": "organization_id",
    "attacks": "organization_id",
    "incident_activity": "organization_id",
}

CURRENT_ORG = """
CREATE FUNCTION app_current_org() RETURNS uuid
LANGUAGE sql STABLE
AS $$
  -- NULL si rien n'est fixé ('' après la fin d'une transaction qui l'avait fixé) :
  -- toute comparaison avec NULL est fausse, donc zéro ligne. Une valeur qui n'est pas
  -- un UUID fait échouer la requête.
  SELECT NULLIF(current_setting('app.org_id', true), '')::uuid
$$;
"""

CURRENT_USER = """
CREATE FUNCTION app_current_user() RETURNS uuid
LANGUAGE sql STABLE
AS $$
  SELECT NULLIF(current_setting('app.user_id', true), '')::uuid
$$;
"""

# --- users -----------------------------------------------------------------------------
# Identité globale, sans organisation. Le rôle applicatif ne voit que l'utilisateur courant
# et les membres de l'organisation courante ; il ne crée et ne modifie que lui-même.
USERS_POLICIES = [
    f"""CREATE POLICY users_visible ON users FOR SELECT TO {APP_ROLE}
        USING (
          id = app_current_user()
          OR EXISTS (
            SELECT 1 FROM memberships m
            WHERE m.user_id = users.id AND m.organization_id = app_current_org()
          )
        )""",
    f"""CREATE POLICY users_insert_self ON users FOR INSERT TO {APP_ROLE}
        WITH CHECK (id = app_current_user())""",
    f"""CREATE POLICY users_update_self ON users FOR UPDATE TO {APP_ROLE}
        USING (id = app_current_user()) WITH CHECK (id = app_current_user())""",
    # Lecture par la seule fonction auth_find_user (propriétaire clearsoc_auth). Ce rôle ne se
    # connecte pas et ne lit que id, email et hashed_password (droit par colonne, 0001).
    f"CREATE POLICY auth_lookup ON users FOR SELECT TO {AUTH_ROLE} USING (true)",
]

# Seule voie d'accès à users pour une session sans organisation (connexion, inscription) :
# entrée = un e-mail, sortie = id + hachage du mot de passe, rien d'autre.
# SECURITY DEFINER exécute la fonction avec les droits de clearsoc_auth ; search_path est
# fixé (pg_temp en dernier) pour qu'aucun objet de l'appelant ne puisse s'y substituer.
# (asyncpg n'accepte qu'une instruction par appel : une chaîne par instruction.)
AUTH_FIND_USER = [
    """CREATE FUNCTION auth_find_user(p_email text)
       RETURNS TABLE (user_id uuid, hashed_password text)
       LANGUAGE sql STABLE SECURITY DEFINER
       SET search_path = pg_catalog, pg_temp
       AS $$
         SELECT u.id, u.hashed_password FROM public.users u
         WHERE lower(u.email) = lower(p_email)
       $$""",
    f"ALTER FUNCTION auth_find_user(text) OWNER TO {AUTH_ROLE}",
    "REVOKE ALL ON FUNCTION auth_find_user(text) FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION auth_find_user(text) TO {APP_ROLE}",
]

# --- Maintenance -----------------------------------------------------------------------
# Pas de BYPASSRLS : le rôle ne voit et ne supprime que ce que ces politiques autorisent.
# Il n'a de droits (SELECT, DELETE) que sur ces quatre tables (0001) ; les tables filles
# d'un incident ou d'une source de démo suivent par cascade des clés étrangères.
MAINTENANCE_SCOPE: dict[str, str] = {
    # Purge : rétention de 7 jours inscrite dans la base, quel que soit le code appelant.
    "raw_events": "received_at < now() - interval '7 days'",
    # Reset du simulateur : uniquement les données de démo.
    "sources": "is_demo",
    "incidents": "is_demo",
    "incident_activity": "is_demo",
}


def upgrade() -> None:
    op.execute(CURRENT_ORG)
    op.execute(CURRENT_USER)
    for table, owner in ISOLATED_TABLES.items():
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY tenant_isolation ON {table} TO {APP_ROLE}"
            f" USING ({owner} = app_current_org())"
            f" WITH CHECK ({owner} = app_current_org())"
        )

    op.execute("ALTER TABLE users ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE users FORCE ROW LEVEL SECURITY")
    for policy in USERS_POLICIES:
        op.execute(policy)
    for statement in AUTH_FIND_USER:
        op.execute(statement)

    for table, condition in MAINTENANCE_SCOPE.items():
        # SELECT et DELETE : un DELETE avec WHERE doit aussi pouvoir lire les lignes visées.
        for command in ("SELECT", "DELETE"):
            op.execute(
                f"CREATE POLICY maintenance_{command.lower()} ON {table}"
                f" FOR {command} TO {MAINTENANCE_ROLE} USING ({condition})"
            )


def downgrade() -> None:
    for table in MAINTENANCE_SCOPE:
        op.execute(f"DROP POLICY IF EXISTS maintenance_select ON {table}")
        op.execute(f"DROP POLICY IF EXISTS maintenance_delete ON {table}")
    op.execute("DROP FUNCTION IF EXISTS auth_find_user(text)")
    for name in ("users_visible", "users_insert_self", "users_update_self", "auth_lookup"):
        op.execute(f"DROP POLICY IF EXISTS {name} ON users")
    op.execute("ALTER TABLE users NO FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE users DISABLE ROW LEVEL SECURITY")
    for table in ISOLATED_TABLES:
        op.execute(f"DROP POLICY IF EXISTS tenant_isolation ON {table}")
        op.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")
    op.execute("DROP FUNCTION IF EXISTS app_current_user()")
    op.execute("DROP FUNCTION IF EXISTS app_current_org()")

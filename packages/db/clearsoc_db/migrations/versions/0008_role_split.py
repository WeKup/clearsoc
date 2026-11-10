"""Rôles séparés : un pour l'API, un pour les agents. L'ancien rôle commun ne garde rien.

Révision : 0008
Précédente : 0007
Créée le : 2026-11-09

Jusqu'ici l'API et les agents se connectaient tous deux avec `clearsoc_app`. Une faille de
l'API donnait donc tout ce que les agents peuvent faire, dont `poller_list_sources()`, qui
liste les sources de TOUTES les organisations. Chaque processus a maintenant son rôle, avec
seulement ce qu'il utilise :

- `clearsoc_api` : inscription et connexion (`auth_find_user`), webhook
  (`webhook_find_source`, écriture des événements bruts), lecture des incidents, changement
  de STATUT, playbook, journal, préférences, sources (création, reconnexion, secret du
  webhook). Il ne relit jamais les credentials d'une source.
- `clearsoc_agents` : poller (`poller_list_sources`, credentials, état de synchronisation),
  Triage, Analyst. Il ne touche jamais au STATUT d'un incident (décision humaine), ni aux
  utilisateurs, ni aux préférences, ni au playbook.

Les deux : NOSUPERUSER, NOBYPASSRLS, propriétaires d'aucune table, RLS forcée. Créés sans
LOGIN ; le mot de passe est donné au déploiement (`python -m clearsoc_db.roles`).
`clearsoc_app` perd tous ses droits et son LOGIN. Il n'est pas supprimé : un rôle appartient
au serveur, pas à la base (même règle que 0001).
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0008"
down_revision: str | None = "0007"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

LEGACY_ROLE = "clearsoc_app"
API_ROLE = "clearsoc_api"
AGENTS_ROLE = "clearsoc_agents"

# Recopie figée des droits de 0001 (pour la descente).
LEGACY_GRANTS: dict[str, str] = {
    "organizations": "SELECT, INSERT, UPDATE (name, next_incident_number)",
    "users": "SELECT, INSERT, UPDATE (name, email, hashed_password, avatar_url, timezone)",
    "memberships": "SELECT, INSERT, UPDATE (role), DELETE",
    "invitations": "SELECT, INSERT, UPDATE (accepted_at), DELETE",
    "notification_preferences": "SELECT, INSERT, UPDATE",
    "sources": "SELECT, INSERT, UPDATE, DELETE",
    "raw_events": "SELECT, INSERT",
    "alerts": "SELECT, INSERT, UPDATE",
    "incidents": "SELECT, INSERT, UPDATE",
    "incident_alerts": "SELECT, INSERT",
    "incident_timeline": "SELECT, INSERT",
    "incident_entities": "SELECT, INSERT",
    "incident_playbook_progress": "SELECT, INSERT, DELETE",
    "attacks": "SELECT, INSERT",
    "incident_activity": "SELECT, INSERT",
}

# Ce qui n'est pas listé est interdit. Chaque droit correspond à une route (API) ou à un agent.
API_GRANTS: dict[str, list[str]] = {
    # Inscription : crée l'organisation. Ni le compteur d'incidents, ni le sel des empreintes.
    "organizations": ["SELECT (id, name, created_at)", "INSERT (id, name)"],
    # Inscription, profil, changement de mot de passe. Pas de changement d'e-mail en Phase 1.
    "users": ["SELECT", "INSERT", "UPDATE (name, hashed_password, avatar_url, timezone)"],
    "memberships": ["SELECT", "INSERT"],
    "invitations": ["SELECT", "INSERT"],
    "notification_preferences": [
        "SELECT",
        "INSERT",
        "UPDATE (email_enabled, slack_enabled, critical_only)",
    ],
    # Les credentials ne sont jamais relues : écrites chiffrées à la création et à la rotation.
    "sources": [
        "SELECT (id, organization_id, created_by, service, name, account, region, status,"
        " last_sync_at, error, field_mapping, sync_state, is_demo, enabled, created_at)",
        "INSERT (id, organization_id, created_by, service, name, account, region,"
        " credentials_encrypted, status, field_mapping)",
        # Reconnexion (status, error) et rotation du secret du webhook.
        "UPDATE (status, error, credentials_encrypted)",
    ],
    # Webhook : écrit l'événement brut, ne le relit jamais.
    "raw_events": ["INSERT"],
    "alerts": ["SELECT"],
    # acknowledge, resolve, escalate : le statut, rien d'autre.
    "incidents": ["SELECT", "UPDATE (status)"],
    "incident_alerts": ["SELECT"],
    "incident_timeline": ["SELECT"],
    "incident_entities": ["SELECT"],
    "incident_playbook_progress": ["SELECT", "INSERT", "DELETE"],
    "attacks": ["SELECT"],
    "incident_activity": ["SELECT", "INSERT"],
}

AGENTS_GRANTS: dict[str, list[str]] = {
    # Numéro d'incident (compteur verrouillé, D-5) et sel des empreintes de credentials.
    "organizations": [
        "SELECT (id, next_incident_number, entity_salt)",
        "UPDATE (next_incident_number)",
    ],
    "sources": ["SELECT", "UPDATE (status, error, last_sync_at, sync_state)"],
    "raw_events": ["SELECT", "INSERT"],
    # Brute force agrégé (D-3) : seuls le compte et la dernière occurrence évoluent.
    "alerts": ["SELECT", "INSERT", "UPDATE (event_count, last_occurred_at)"],
    # Tout sauf le statut.
    "incidents": [
        "SELECT",
        "INSERT",
        "UPDATE (severity, title, summary_json, reasoning, playbook_json, text_source,"
        " alert_count, first_seen, last_seen)",
    ],
    "incident_alerts": ["SELECT", "INSERT"],
    "incident_timeline": ["SELECT", "INSERT"],
    "incident_entities": ["SELECT", "INSERT"],
    "attacks": ["SELECT", "INSERT"],
    "incident_activity": ["SELECT", "INSERT"],
}

# Tables d'organisation (politique `tenant_isolation`, 0003).
ISOLATED_TABLES = (
    "organizations",
    "memberships",
    "invitations",
    "notification_preferences",
    "sources",
    "raw_events",
    "alerts",
    "incidents",
    "incident_alerts",
    "incident_timeline",
    "incident_entities",
    "incident_playbook_progress",
    "attacks",
    "incident_activity",
)
# Politiques de `users` (0003) : seule l'API lit et écrit des utilisateurs.
USERS_POLICIES = ("users_visible", "users_insert_self", "users_update_self")

FUNCTIONS = {
    "auth_find_user(text)": API_ROLE,
    "webhook_find_source(uuid)": API_ROLE,
    "poller_list_sources()": AGENTS_ROLE,
}


def _create_role(role: str) -> None:
    op.execute(
        f"""
        DO $$
        BEGIN
          IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{role}') THEN
            CREATE ROLE {role} NOLOGIN;
          END IF;
        END $$;
        """
    )
    op.execute(f"ALTER ROLE {role} NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION")


def upgrade() -> None:
    for role in (API_ROLE, AGENTS_ROLE):
        _create_role(role)
        op.execute(f"GRANT USAGE ON SCHEMA public TO {role}")
        # Attribué par le trigger du journal (0002), qui s'exécute avec les droits de l'appelant.
        op.execute(f"GRANT USAGE ON SEQUENCE incident_activity_seq TO {role}")
    for role, grants in ((API_ROLE, API_GRANTS), (AGENTS_ROLE, AGENTS_GRANTS)):
        for table, privileges in grants.items():
            for privilege in privileges:
                op.execute(f"GRANT {privilege} ON {table} TO {role}")

    for table in ISOLATED_TABLES:
        op.execute(f"ALTER POLICY tenant_isolation ON {table} TO {API_ROLE}, {AGENTS_ROLE}")
    for policy in USERS_POLICIES:
        op.execute(f"ALTER POLICY {policy} ON users TO {API_ROLE}")

    for function, role in FUNCTIONS.items():
        op.execute(f"REVOKE EXECUTE ON FUNCTION {function} FROM {LEGACY_ROLE}")
        op.execute(f"GRANT EXECUTE ON FUNCTION {function} TO {role}")

    op.execute(f"REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {LEGACY_ROLE}")
    op.execute(f"REVOKE ALL ON SEQUENCE incident_activity_seq FROM {LEGACY_ROLE}")
    op.execute(f"REVOKE USAGE ON SCHEMA public FROM {LEGACY_ROLE}")
    op.execute(f"ALTER ROLE {LEGACY_ROLE} NOLOGIN")


def downgrade() -> None:
    op.execute(f"GRANT USAGE ON SCHEMA public TO {LEGACY_ROLE}")
    op.execute(f"GRANT USAGE ON SEQUENCE incident_activity_seq TO {LEGACY_ROLE}")
    for table, privileges in LEGACY_GRANTS.items():
        op.execute(f"GRANT {privileges} ON {table} TO {LEGACY_ROLE}")
    for function in FUNCTIONS:
        op.execute(f"GRANT EXECUTE ON FUNCTION {function} TO {LEGACY_ROLE}")
    for table in ISOLATED_TABLES:
        op.execute(f"ALTER POLICY tenant_isolation ON {table} TO {LEGACY_ROLE}")
    for policy in USERS_POLICIES:
        op.execute(f"ALTER POLICY {policy} ON users TO {LEGACY_ROLE}")
    for role in (API_ROLE, AGENTS_ROLE):
        for function, owner in FUNCTIONS.items():
            if owner == role:
                op.execute(f"REVOKE EXECUTE ON FUNCTION {function} FROM {role}")
        op.execute(f"REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {role}")
        op.execute(f"REVOKE ALL ON SEQUENCE incident_activity_seq FROM {role}")
        op.execute(f"REVOKE USAGE ON SCHEMA public FROM {role}")
    # LOGIN de clearsoc_app : redonné au déploiement par clearsoc_db.roles (version précédente).

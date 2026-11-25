"""Rôles PostgreSQL de l'application et activation de leur connexion.

- `clearsoc_api` : l'API. `clearsoc_agents` : les agents (Triage, Analyst, poller). Ni
  superuser, ni BYPASSRLS, ni propriétaires des tables : la RLS s'applique toujours à eux.
  Chacun n'a que les droits de son processus (migration 0008) : l'API ne peut pas appeler
  `poller_list_sources`, les agents ne peuvent pas appeler `auth_find_user` ni changer le
  statut d'un incident.
- `clearsoc_app` : ancien rôle commun à l'API et aux agents (jusqu'à 0007). Sans droit ni
  LOGIN depuis 0008.
- `clearsoc_maintenance` : purge des événements bruts et reset des données de démo.
  Pas de BYPASSRLS : SELECT et DELETE sur quatre tables, bornés par la RLS aux événements
  bruts de plus de 7 jours et aux données de démo. Aucun INSERT ni UPDATE. Son URL n'est
  fournie qu'au conteneur des agents.
- `clearsoc_auth` : ne se connecte jamais. Propriétaire de la fonction `auth_find_user`,
  seule voie de lecture de `users` pour une session sans organisation.
- `clearsoc_ingest` : ne se connecte jamais. Propriétaire de `webhook_find_source`, seule
  voie pour retrouver une source de webhook (organisation + credentials chiffrées) à partir
  de son seul identifiant.

Les migrations créent ces rôles sans droit de connexion. Au déploiement, après les
migrations, on leur donne LOGIN et un mot de passe :

    uv run python -m clearsoc_db.roles
    # lit DATABASE_ADMIN_URL, DB_API_PASSWORD, DB_AGENTS_PASSWORD, DB_MAINTENANCE_PASSWORD
"""

import asyncio
import os
import re
from urllib.parse import quote, urlsplit, urlunsplit

import asyncpg

API_ROLE = "clearsoc_api"
AGENTS_ROLE = "clearsoc_agents"
MAINTENANCE_ROLE = "clearsoc_maintenance"
AUTH_ROLE = "clearsoc_auth"
INGEST_ROLE = "clearsoc_ingest"
# Propriétaire de `poller_list_sources` (0006). Ne se connecte jamais.
POLLER_ROLE = "clearsoc_poller"
# Rôles qui reçoivent un droit de connexion (clearsoc_auth, clearsoc_ingest, clearsoc_poller
# et l'ancien clearsoc_app n'en ont jamais).
ROLES = (API_ROLE, AGENTS_ROLE, MAINTENANCE_ROLE)

# Mot de passe imposé : long et sans caractère spécial SQL, donc sans échappement possible
# à rater. Générer avec : python -c "import secrets; print(secrets.token_urlsafe(32))"
_PASSWORD = re.compile(r"[A-Za-z0-9_-]{24,128}")


def _check(role: str, password: str) -> None:
    if role not in ROLES:
        raise ValueError(f"Rôle inconnu : {role}")
    if not _PASSWORD.fullmatch(password):
        raise ValueError(
            f"Mot de passe de {role} refusé : 24 à 128 caractères parmi A-Z a-z 0-9 _ -"
        )


async def enable_login(admin_url: str, role: str, password: str) -> None:
    _check(role, password)
    conn = await asyncpg.connect(admin_url)
    try:
        # ALTER ROLE n'accepte pas de paramètre lié : le format est vérifié par _check.
        await conn.execute(f"ALTER ROLE {role} LOGIN PASSWORD '{password}'")
    finally:
        await conn.close()


def role_url(admin_url: str, role: str, password: str) -> str:
    """Même serveur et même base que `admin_url`, mais connecté avec `role`."""
    parts = urlsplit(admin_url)
    host = parts.hostname or ""
    netloc = f"{quote(role)}:{quote(password)}@{host}" + (f":{parts.port}" if parts.port else "")
    return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))


class WrongRoleError(RuntimeError):
    pass


async def require_role(url: str, expected: str) -> None:
    """Refuse de démarrer si l'URL ne se connecte pas avec le rôle attendu.

    Appelé au démarrage de l'API (`clearsoc_api`) et des agents (`clearsoc_agents`) : une URL
    interchangée par erreur donnerait à un processus les droits de l'autre. Le message ne
    contient jamais l'URL (elle porte le mot de passe).
    """
    conn = await asyncpg.connect(url.replace("postgresql+asyncpg://", "postgresql://", 1))
    try:
        current = str(await conn.fetchval("SELECT current_user"))
    finally:
        await conn.close()
    if current != expected:
        raise WrongRoleError(f"Connecté en tant que {current}, rôle attendu : {expected}")


async def enable_logins_from_env() -> None:
    """Donne LOGIN et leur mot de passe aux rôles de l'application (service `migrate`)."""
    admin_url = os.environ["DATABASE_ADMIN_URL"]
    await enable_login(admin_url, API_ROLE, os.environ["DB_API_PASSWORD"])
    await enable_login(admin_url, AGENTS_ROLE, os.environ["DB_AGENTS_PASSWORD"])
    await enable_login(admin_url, MAINTENANCE_ROLE, os.environ["DB_MAINTENANCE_PASSWORD"])


if __name__ == "__main__":
    asyncio.run(enable_logins_from_env())

"""Rôles PostgreSQL de l'application et activation de leur connexion.

- `clearsoc_app` : API et agents. Ni superuser, ni BYPASSRLS, ni propriétaire des tables :
  la RLS s'applique donc toujours à lui.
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
    # lit DATABASE_ADMIN_URL, DB_APP_PASSWORD, DB_MAINTENANCE_PASSWORD
"""

import asyncio
import os
import re
from urllib.parse import quote, urlsplit, urlunsplit

import asyncpg

APP_ROLE = "clearsoc_app"
MAINTENANCE_ROLE = "clearsoc_maintenance"
AUTH_ROLE = "clearsoc_auth"
INGEST_ROLE = "clearsoc_ingest"
# Propriétaire de `poller_list_sources` (0006). Ne se connecte jamais.
POLLER_ROLE = "clearsoc_poller"
# Rôles qui reçoivent un droit de connexion (clearsoc_auth n'en a jamais).
ROLES = (APP_ROLE, MAINTENANCE_ROLE)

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


async def _main() -> None:
    admin_url = os.environ["DATABASE_ADMIN_URL"]
    await enable_login(admin_url, APP_ROLE, os.environ["DB_APP_PASSWORD"])
    await enable_login(admin_url, MAINTENANCE_ROLE, os.environ["DB_MAINTENANCE_PASSWORD"])


if __name__ == "__main__":
    asyncio.run(_main())

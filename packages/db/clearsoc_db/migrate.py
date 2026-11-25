"""Migrations Alembic, lancées par code (service `migrate`, tests) ou en ligne de commande.

Les migrations s'exécutent avec un rôle administrateur (propriétaire du schéma). Les
services, eux, se connectent avec des rôles sans privilège : voir `roles.py`.

    uv run alembic -c packages/db/alembic.ini upgrade head   # avec DATABASE_ADMIN_URL
    python -m clearsoc_db.migrate                            # service `migrate` (Docker)

Le service `migrate` de compose.yml est le SEUL conteneur qui reçoit `DATABASE_ADMIN_URL` : il
met le schéma à jour, puis donne LOGIN et leur mot de passe aux rôles de l'application
(`roles.enable_logins_from_env`), et se termine. L'API et les agents démarrent après lui.
"""

import asyncio
import logging
import os
from pathlib import Path

from alembic import command
from alembic.config import Config

from clearsoc_db import roles

MIGRATIONS_DIR = Path(__file__).parent / "migrations"


def alembic_config(admin_url: str) -> Config:
    config = Config()
    config.set_main_option("script_location", str(MIGRATIONS_DIR))
    # ConfigParser interprète « % » : un mot de passe qui en contient doit être échappé.
    config.set_main_option("sqlalchemy.url", admin_url.replace("%", "%%"))
    return config


def upgrade(admin_url: str, revision: str = "head") -> None:
    command.upgrade(alembic_config(admin_url), revision)


def downgrade(admin_url: str, revision: str) -> None:
    command.downgrade(alembic_config(admin_url), revision)


def main() -> None:
    admin_url = os.environ.get("DATABASE_ADMIN_URL", "")
    if not admin_url:
        raise SystemExit("Variable d'environnement manquante : DATABASE_ADMIN_URL")
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
    log = logging.getLogger("clearsoc.migrate")
    upgrade(admin_url)
    log.info("Schéma à jour")
    asyncio.run(roles.enable_logins_from_env())
    log.info("Rôles de l'application activés")


if __name__ == "__main__":
    main()

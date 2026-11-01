"""Migrations Alembic, lancées par code (service `migrate`, tests) ou en ligne de commande.

Les migrations s'exécutent avec un rôle administrateur (propriétaire du schéma). Les
services, eux, se connectent avec des rôles sans privilège : voir `roles.py`.

    uv run alembic -c packages/db/alembic.ini upgrade head   # avec DATABASE_ADMIN_URL
"""

from pathlib import Path

from alembic import command
from alembic.config import Config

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

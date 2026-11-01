"""Environnement Alembic : migrations en mode asynchrone (asyncpg), rôle administrateur."""

import asyncio
import os
from logging.config import fileConfig

from alembic import context
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import NullPool

from clearsoc_db.models import Base
from clearsoc_db.session import to_async_url

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def _admin_url() -> str:
    url = config.get_main_option("sqlalchemy.url") or os.environ.get("DATABASE_ADMIN_URL")
    if not url:
        raise RuntimeError("DATABASE_ADMIN_URL manquant : URL du rôle qui exécute les migrations.")
    return url


def _run(connection: Connection) -> None:
    context.configure(connection=connection, target_metadata=target_metadata, compare_type=True)
    with context.begin_transaction():
        context.run_migrations()


async def _run_async() -> None:
    engine = create_async_engine(to_async_url(_admin_url()), poolclass=NullPool)
    async with engine.connect() as connection:
        await connection.run_sync(_run)
    await engine.dispose()


if context.is_offline_mode():
    raise RuntimeError(
        "Mode hors ligne non pris en charge : les migrations s'exécutent sur une base."
    )

asyncio.run(_run_async())

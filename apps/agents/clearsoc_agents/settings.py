"""Configuration du processus des agents, lue et validée au démarrage.

- `DATABASE_URL` : rôle applicatif (`clearsoc_app`), sous RLS. Triage, Analyst, poller.
- `DATABASE_MAINTENANCE_URL` : rôle `clearsoc_maintenance`, pour la purge SEULEMENT. Facultatif :
  sans elle, la purge ne tourne pas (avertissement au démarrage). Elle n'est jamais remplacée
  par `DATABASE_URL`, et elle doit en être différente.
- `REDIS_URL`, `ENCRYPTION_KEY` (credentials des sources, pour le poller).
"""

import os
from collections.abc import Mapping
from dataclasses import dataclass, field


class SettingsError(RuntimeError):
    pass


def _required(env: Mapping[str, str], name: str) -> str:
    value = env.get(name, "").strip()
    if not value or value == "change-me":
        raise SettingsError(f"Variable d'environnement manquante : {name}")
    return value


@dataclass(frozen=True)
class AgentSettings:
    # Les URL contiennent un mot de passe : jamais dans un repr ni un log.
    database_url: str = field(repr=False)
    redis_url: str = field(repr=False)
    encryption_key: str = field(repr=False)
    database_maintenance_url: str | None = field(default=None, repr=False)

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "AgentSettings":
        env = os.environ if env is None else env
        maintenance = env.get("DATABASE_MAINTENANCE_URL", "").strip() or None
        settings = cls(
            database_url=_required(env, "DATABASE_URL"),
            redis_url=_required(env, "REDIS_URL"),
            encryption_key=_required(env, "ENCRYPTION_KEY"),
            database_maintenance_url=None if maintenance == "change-me" else maintenance,
        )
        if settings.database_maintenance_url == settings.database_url:
            raise SettingsError(
                "DATABASE_MAINTENANCE_URL doit utiliser le rôle de maintenance, pas DATABASE_URL"
            )
        return settings

"""Configuration du processus des agents, lue et validée au démarrage.

- `DATABASE_AGENTS_URL` : rôle des agents (`clearsoc_agents`), sous RLS. Triage, Analyst,
  poller. Vérifié au démarrage (`require_role`) : jamais le rôle de l'API.
- `DATABASE_MAINTENANCE_URL` : rôle `clearsoc_maintenance`, pour la purge SEULEMENT. Facultatif :
  sans elle, la purge ne tourne pas (avertissement au démarrage). Elle n'est jamais remplacée
  par `DATABASE_AGENTS_URL`, et elle doit en être différente.
- `REDIS_URL`, `ENCRYPTION_KEY` (credentials des sources, pour le poller).
- `GEOIP_DATABASE` : base de géolocalisation locale (mmdb), `data/geoip/dbip-city-lite.mmdb` par
  défaut. Facultative : absente, les attaques n'ont pas de position (avertissement au démarrage).
- `LLM_PROVIDER` : provider de texte, `template` par défaut. Un provider inconnu ou pas encore
  disponible (`gemini` avant l'étape 3.8, `anthropic`) est refusé au démarrage.
"""

import os
from collections.abc import Mapping
from dataclasses import dataclass, field

from clearsoc_agents.llm.select import LLMConfigError, provider_named

DEFAULT_GEOIP_DATABASE = "data/geoip/dbip-city-lite.mmdb"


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
    llm_provider: str = "template"
    geoip_database: str = DEFAULT_GEOIP_DATABASE

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "AgentSettings":
        env = os.environ if env is None else env
        maintenance = env.get("DATABASE_MAINTENANCE_URL", "").strip() or None
        settings = cls(
            database_url=_required(env, "DATABASE_AGENTS_URL"),
            redis_url=_required(env, "REDIS_URL"),
            encryption_key=_required(env, "ENCRYPTION_KEY"),
            database_maintenance_url=None if maintenance == "change-me" else maintenance,
            llm_provider=env.get("LLM_PROVIDER", "").strip().lower() or "template",
            geoip_database=env.get("GEOIP_DATABASE", "").strip() or DEFAULT_GEOIP_DATABASE,
        )
        try:
            provider_named(settings.llm_provider)
        except LLMConfigError as exc:
            raise SettingsError(str(exc)) from None
        if settings.database_maintenance_url == settings.database_url:
            raise SettingsError(
                "DATABASE_MAINTENANCE_URL doit utiliser le rôle de maintenance,"
                " pas DATABASE_AGENTS_URL"
            )
        return settings

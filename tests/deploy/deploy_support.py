"""Fichiers de déploiement (3.6), lus tels qu'ils sont dans le dépôt : aucun Docker requis."""

from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[2]
COMPOSE = ROOT / "compose.yml"

# Services lancés par `docker compose up` (sans profil), et ceux du profil de démo.
DEFAULT_SERVICES = {"postgres", "redis", "migrate", "api", "agents", "web", "edge"}
DEMO_SERVICES = {"api-demo", "simulate"}
# Services ponctuels : ils se terminent, les autres tournent en permanence.
ONE_SHOT = {"migrate", "simulate"}

# Secrets du fichier .env (générés par scripts/init_env.py) et SEULS services qui peuvent les
# voir, que ce soit sous leur nom ou interpolés dans une autre valeur (URL, commande).
SECRET_RECIPIENTS = {
    "DB_PASSWORD": {"postgres", "migrate"},
    "DB_API_PASSWORD": {"migrate", "api", "api-demo"},
    "DB_AGENTS_PASSWORD": {"migrate", "agents"},
    "DB_MAINTENANCE_PASSWORD": {"migrate", "agents", "simulate"},
    "REDIS_PASSWORD": {"redis", "api", "api-demo", "agents"},
    "JWT_SECRET": {"api", "api-demo"},
    "ENCRYPTION_KEY": {"api", "api-demo", "agents"},
    "CLEARSOC_DEMO_PASSWORD": {"simulate"},
}

# Variables d'environnement sensibles et conteneurs qui les reçoivent (et eux seuls).
VARIABLE_RECIPIENTS = {
    "POSTGRES_PASSWORD": {"postgres"},
    "DATABASE_ADMIN_URL": {"migrate"},
    "DB_API_PASSWORD": {"migrate"},
    "DB_AGENTS_PASSWORD": {"migrate"},
    "DB_MAINTENANCE_PASSWORD": {"migrate"},
    "DATABASE_API_URL": {"api", "api-demo"},
    "DATABASE_AGENTS_URL": {"agents"},
    "DATABASE_MAINTENANCE_URL": {"agents", "simulate"},
    "REDIS_PASSWORD": {"redis"},
    "REDIS_URL": {"api", "api-demo", "agents"},
    "JWT_SECRET": {"api", "api-demo"},
    "ENCRYPTION_KEY": {"api", "api-demo", "agents"},
    "CLEARSOC_DEMO_PASSWORD": {"simulate"},
}


def load_compose() -> dict[str, Any]:
    data = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def environment(service: dict[str, Any]) -> dict[str, str]:
    """L'environnement d'un service, toujours écrit en dictionnaire (jamais en liste)."""
    env = service.get("environment", {})
    assert isinstance(env, dict), "environment s'écrit en dictionnaire"
    return {str(k): "" if v is None else str(v) for k, v in env.items()}

"""Types des fixtures de conteneurs, importables par nom depuis n'importe quelle suite.

Ils vivent hors de `conftest.py` : plusieurs dossiers de tests ont leur propre conftest,
et `from conftest import …` y devient ambigu.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class RedisTarget:
    host: str
    port: int
    password: str


@dataclass(frozen=True)
class DatabaseUrls:
    # Superuser du conteneur : migrations, vérifications d'administration et préparation des
    # données de test (jamais pour vérifier un droit).
    admin: str
    # Rôle de l'API (clearsoc_api) et rôle des agents (clearsoc_agents), sous RLS.
    api: str
    agents: str
    maintenance: str

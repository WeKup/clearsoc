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
    admin: str
    app: str
    maintenance: str

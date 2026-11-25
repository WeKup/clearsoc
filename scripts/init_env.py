"""Premier lancement de la stack Docker : génère les secrets dans `.env` (jamais commité).

    uv run python scripts/init_env.py     # crée .env à la racine du dépôt
    docker compose up -d --build

Aucun mot de passe par défaut : compose.yml exige chaque secret (`${NOM:?…}`) et refuse de
démarrer sans `.env`. Le fichier n'est JAMAIS écrasé : s'il existe, le script s'arrête sans
rien toucher (changer un mot de passe de rôle après coup demande de relancer les migrations,
voir le README). Rien de secret n'est affiché.

Bibliothèque standard uniquement. `uv run` choisit le bon Python (3.12) : le `python` du système
est souvent plus ancien (3.7 sous Windows), d'où la vérification de version avant toute
définition (les annotations `dict[str, str]` et `X | None` échouent sur Python < 3.10).
"""

import argparse
import base64
import os
import secrets
import sys
from pathlib import Path

MINIMUM_PYTHON = (3, 12)  # = requires-python de pyproject.toml (testé)

if sys.version_info[:2] < MINIMUM_PYTHON:  # avant toute annotation récente : pas de traceback
    sys.stderr.write(
        "ClearSOC demande Python {}.{} ou plus ; ce Python est le {}.{}.{}.\n"
        "Lancez le script avec uv, qui choisit la bonne version :\n"
        "    uv run python scripts/init_env.py\n".format(
            MINIMUM_PYTHON[0], MINIMUM_PYTHON[1], *sys.version_info[:3]
        )
    )
    raise SystemExit(1)

DEFAULT_TARGET = Path(__file__).resolve().parents[1] / ".env"

HEADER = """\
# ClearSOC : secrets de la stack Docker, générés par scripts/init_env.py.
# NE JAMAIS COMMITER (ignoré par .gitignore). Chaque conteneur ne reçoit que les siens
# (compose.yml). Compte de démo : demo@clearsoc.example / CLEARSOC_DEMO_PASSWORD.
"""


def _password() -> str:
    # 43 caractères parmi A-Z a-z 0-9 _ - : accepté par clearsoc_db.roles et sûr dans une URL.
    return secrets.token_urlsafe(32)


def generate() -> dict[str, str]:
    return {
        # Superutilisateur PostgreSQL, utilisé par le seul service des migrations.
        "DB_PASSWORD": _password(),
        "DB_API_PASSWORD": _password(),
        "DB_AGENTS_PASSWORD": _password(),
        "DB_MAINTENANCE_PASSWORD": _password(),
        "REDIS_PASSWORD": _password(),
        # Signature des jetons d'accès, des CSRF et des curseurs (clés dérivées).
        "JWT_SECRET": secrets.token_urlsafe(48),
        # Clé Fernet (32 octets en base64 URL) : chiffrement des credentials des sources.
        "ENCRYPTION_KEY": base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii"),
        # Compte de démo du simulateur (profil demo seulement).
        "CLEARSOC_DEMO_PASSWORD": _password(),
    }


def write(target: Path, values: dict[str, str]) -> None:
    """Crée le fichier (0600), ou lève FileExistsError s'il existe déjà : jamais d'écrasement."""
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(HEADER)
        for name, value in values.items():
            handle.write(f"{name}={value}\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--target", type=Path, default=DEFAULT_TARGET, help="fichier à créer")
    args = parser.parse_args(argv)
    values = generate()
    try:
        write(args.target, values)
    except FileExistsError:
        print(f"{args.target} existe déjà : rien n'a été modifié.", file=sys.stderr)
        return 1
    print(f"{len(values)} secrets générés dans {args.target} (à ne jamais commiter).")
    print("Ensuite : docker compose up -d --build")
    return 0


if __name__ == "__main__":
    sys.exit(main())

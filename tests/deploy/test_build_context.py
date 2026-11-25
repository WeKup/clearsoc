"""Contexte de construction réel : ce que Docker reçoit avec le `.dockerignore` du dépôt.

Copie des fichiers du dépôt (suivis ou non ignorés) dans un dossier temporaire, PLUS des
leurres sensibles placés dans les dossiers autorisés ; puis `docker build --output` exporte
le contexte reçu par le démon (aucune image de base, rien n'est téléchargé).
"""

import shutil
import subprocess
from pathlib import Path

import pytest

from deploy_support import ROOT

pytestmark = pytest.mark.docker

# Leurres : chacun sous un dossier que .dockerignore autorise.
DECOYS = [
    ".env",
    "config/config.env",
    "apps/api/clearsoc_api/.env",
    "apps/web/.env.local",
    "apps/web/.next/cache/x",
    "apps/web/node_modules/x/index.js",
    "packages/db/clearsoc_db/server.pem",
    "packages/shared/clearsoc_shared/private.key",
    "scripts/scenarios/credentials.json",
    "apps/agents/clearsoc_agents/__pycache__/x.pyc",
    "data/geoip/dbip-city-lite.mmdb",
    "apps/agents/clearsoc_agents/geo.mmdb",
]


def _repository_files() -> list[str]:
    out = subprocess.run(
        ["git", "ls-files", "-co", "--exclude-standard"],  # noqa: S607
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return [line for line in out.splitlines() if (ROOT / line).is_file()]


def test_only_what_the_images_use_reaches_the_daemon(tmp_path: Path) -> None:
    source = tmp_path / "repo"
    for name in _repository_files():
        target = source / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, target)
    for name in DECOYS:
        decoy = source / name
        decoy.parent.mkdir(parents=True, exist_ok=True)
        decoy.write_text("SECRET=leurre\n", encoding="utf-8")

    exported = tmp_path / "context"
    subprocess.run(  # noqa: S603 - arguments fixes
        ["docker", "build", "-q", "-f", "-", "--output", f"type=local,dest={exported}", "."],  # noqa: S607
        cwd=source,
        input="FROM scratch\nCOPY . /\n",
        text=True,
        capture_output=True,
        check=True,
        timeout=300,
    )
    received = sorted(
        p.relative_to(exported).as_posix() for p in exported.rglob("*") if p.is_file()
    )
    assert received, "contexte vide"
    for name in DECOYS:
        assert name not in received, name
    for path in received:
        parts = path.split("/")
        assert "tests" not in parts, path
        assert not path.startswith(("e2e/", "docs/phase1/", ".git/", "config/")), path
        assert not path.endswith((".env", ".pem", ".key", ".mmdb")), path
    # Ce dont les images ont besoin est bien là.
    for needed in (
        "uv.lock",
        "apps/api/clearsoc_api/app.py",
        "apps/agents/clearsoc_agents/runner.py",
        "scripts/simulate.py",
        "scripts/refresh_geoip.py",
        "scripts/scenarios/night.json",
        "packages/db/clearsoc_db/migrations/versions/0001_schema.py",
        "apps/web/package-lock.json",
        "apps/edge/nginx.conf",
        "docs/NOTICE.md",
    ):
        assert needed in received, needed

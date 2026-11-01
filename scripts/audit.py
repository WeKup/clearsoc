"""Audit des dépendances : Python (pip-audit sur le lockfile) et npm (front, e2e).

    uv run python -m scripts.audit

Code de sortie non nul si une vulnérabilité est trouvée : côté Python, n'importe
laquelle (pip-audit ne fournit pas de gravité) ; côté npm, à partir de « high ».
Outil de développement : il lance des commandes fixes, jamais construites à partir
d'une entrée extérieure.
"""

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NPM_PROJECTS = [ROOT / "apps" / "web", ROOT / "e2e"]


def _run(title: str, cmd: list[str], cwd: Path = ROOT, *, quiet: bool = False) -> bool:
    print(f"\n=== {title}\n$ {' '.join(cmd)}", flush=True)
    stdout = subprocess.DEVNULL if quiet else None
    result = subprocess.run(cmd, cwd=cwd, check=False, stdout=stdout)  # noqa: S603
    ok = result.returncode == 0
    print(f"--> {'OK' if ok else 'ÉCHEC'}", flush=True)
    return ok


def _tool(name: str, env_var: str | None = None) -> str:
    path = (os.environ.get(env_var) if env_var else None) or shutil.which(name)
    if not path:
        sys.exit(f"Introuvable : {name}. Est-il installé et dans le PATH ?")
    return path


def audit_python() -> bool:
    uv = _tool("uv", env_var="UV")  # `uv run` expose son propre chemin dans UV
    with tempfile.TemporaryDirectory() as tmp:
        requirements = Path(tmp) / "requirements.txt"
        exported = _run(
            "Export du lockfile Python (toutes les dépendances, avec empreintes)",
            [
                uv,
                "export",
                "--frozen",
                "--all-groups",
                "--no-emit-workspace",
                "--format",
                "requirements-txt",
                "--output-file",
                str(requirements),
            ],
            quiet=True,
        )
        if not exported:
            return False
        return _run(
            "pip-audit",
            [
                sys.executable,
                "-m",
                "pip_audit",
                "--requirement",
                str(requirements),
                "--require-hashes",
                "--disable-pip",
                "--progress-spinner",
                "off",
            ],
        )


def audit_npm() -> bool:
    npm = _tool("npm")
    results = [
        _run(
            f"npm audit ({p.relative_to(ROOT).as_posix()})",
            [npm, "audit", "--audit-level=high"],
            cwd=p,
        )
        for p in NPM_PROJECTS
    ]
    return all(results)


def main() -> int:
    ok = [audit_python(), audit_npm()]
    print(
        "\nAudit : "
        + ("aucune vulnérabilité bloquante." if all(ok) else "vulnérabilités trouvées.")
    )
    return 0 if all(ok) else 1


if __name__ == "__main__":
    raise SystemExit(main())

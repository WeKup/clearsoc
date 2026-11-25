"""Images Docker (3.6) : bases épinglées, utilisateur non-root, aucun secret dans le contexte.

Le contexte de construction est la racine du dépôt (D-21) : `.dockerignore` refuse tout,
puis n'autorise que ce que les images utilisent. La vérification sur un vrai contexte
(fichiers réellement envoyés au démon) est dans `test_stack.py`.
"""

import re
import subprocess
from pathlib import Path

import pytest

from deploy_support import ROOT, load_compose

DOCKERFILES = {
    "api": ROOT / "apps/api/Dockerfile",
    "agents": ROOT / "apps/agents/Dockerfile",
    "web": ROOT / "apps/web/Dockerfile",
    "edge": ROOT / "apps/edge/Dockerfile",
}
# Aucun de ces fichiers ne doit pouvoir entrer dans un contexte de construction.
NEVER_IN_CONTEXT = [
    "**/.env",
    "**/.env.*",
    "**/*.env",
    "**/*.pem",
    "**/*.key",
    "**/node_modules",
    "**/.next",
    "**/.venv",
    "**/__pycache__",
    "**/tests",
    "data",
    "**/*.mmdb",
    ".git",
]


def _instructions(path: Path) -> list[tuple[str, str]]:
    lines = path.read_text(encoding="utf-8").replace("\\\n", " ").splitlines()
    result = []
    for line in lines:
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            keyword, _, rest = stripped.partition(" ")
            result.append((keyword.upper(), rest.strip()))
    return result


def _args(path: Path) -> dict[str, str]:
    return {
        rest.split("=", 1)[0]: rest.split("=", 1)[1]
        for keyword, rest in _instructions(path)
        if keyword == "ARG" and "=" in rest
    }


@pytest.mark.parametrize("name", sorted(DOCKERFILES))
def test_base_images_are_pinned_by_version_and_digest(name: str) -> None:
    path = DOCKERFILES[name]
    args = _args(path)
    for keyword, rest in _instructions(path):
        if keyword != "FROM":
            continue
        image = rest.split()[0]
        image = re.sub(r"\$\{?(\w+)\}?", lambda m: args.get(m.group(1), m.group(0)), image)
        if "@" not in image and ":" not in image:
            continue  # étape précédente du même fichier (FROM build AS runtime)
        assert re.search(r":\d+\.\d+\.\d+", image), f"{name} : version exacte ({image})"
        assert re.search(r"@sha256:[0-9a-f]{64}$", image), f"{name} : digest ({image})"


@pytest.mark.parametrize("name", sorted(DOCKERFILES))
def test_final_stage_runs_as_a_non_root_user(name: str) -> None:
    instructions = _instructions(DOCKERFILES[name])
    final = max(i for i, (keyword, _) in enumerate(instructions) if keyword == "FROM")
    users = [rest for keyword, rest in instructions[final:] if keyword == "USER"]
    assert users, f"{name} : USER manquant dans l'étape finale"
    uid = users[-1].split(":")[0]
    assert uid.isdigit(), users[-1]
    assert uid != "0", users[-1]


def test_compose_users_match_the_images() -> None:
    services = load_compose()["services"]
    for name in DOCKERFILES:
        instructions = _instructions(DOCKERFILES[name])
        user = [rest for keyword, rest in instructions if keyword == "USER"][-1]
        assert str(services[name]["user"]) == user, name


@pytest.mark.parametrize("name", sorted(DOCKERFILES))
def test_no_secret_in_an_image(name: str) -> None:
    for keyword, rest in _instructions(DOCKERFILES[name]):
        if keyword in ("ARG", "ENV"):
            assert not re.search(r"PASSWORD|SECRET|_KEY\b|TOKEN", rest), rest
        if keyword in ("COPY", "ADD"):
            assert ".env" not in rest, rest


def test_geoip_database_is_fetched_at_build_time() -> None:
    text = DOCKERFILES["agents"].read_text(encoding="utf-8")
    assert "scripts.refresh_geoip" in text
    instructions = _instructions(DOCKERFILES["agents"])
    commands = " ".join(rest for keyword, rest in instructions if keyword in ("CMD", "ENTRYPOINT"))
    assert "refresh_geoip" not in commands, "jamais au démarrage"
    # Attribution (CC BY 4.0) livrée avec la base.
    assert "NOTICE.md" in text


def test_api_ignores_proxy_headers_of_uvicorn() -> None:
    # Seul clearsoc_api.security.clientip lit X-Forwarded-For (TRUSTED_PROXY_HOPS).
    text = DOCKERFILES["api"].read_text(encoding="utf-8")
    assert "--no-proxy-headers" in text


def test_front_freezes_the_api_url_at_build_time() -> None:
    instructions = _instructions(DOCKERFILES["web"])
    build = next(i for i, (k, r) in enumerate(instructions) if k == "RUN" and "next build" in r)
    before = " ".join(rest for keyword, rest in instructions[:build] if keyword in ("ARG", "ENV"))
    assert "API_INTERNAL_URL" in before


def test_dockerignore_denies_everything_by_default() -> None:
    lines = [
        line.strip()
        for line in (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.startswith("#")
    ]
    assert lines[0] == "*"
    allowed = [line for line in lines if line.startswith("!")]
    for rule in allowed:
        assert ".env" not in rule, rule
        assert rule.split("/")[0] != "!data", rule
    # Les exclusions sensibles viennent APRÈS les autorisations (la dernière règle l'emporte).
    last_allow = max(i for i, line in enumerate(lines) if line.startswith("!"))
    tail = lines[last_allow + 1 :]
    for pattern in NEVER_IN_CONTEXT:
        assert pattern in tail, pattern


def test_gitignore_keeps_the_local_env_out_of_git() -> None:
    paths = [".env", "config/config.env", "data/geoip/x.mmdb"]
    result = subprocess.run(  # noqa: S603 - chemins fixes
        ["git", "check-ignore", *paths],  # noqa: S607
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.stdout.split() == paths
    tracked = subprocess.run(
        ["git", "ls-files", ".env"],  # noqa: S607
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    assert tracked.stdout == ""


def test_gitattributes_forces_lf_for_scripts_and_container_files() -> None:
    text = (ROOT / ".gitattributes").read_text(encoding="utf-8")
    for pattern in ("*.sh", "Dockerfile", "*.conf", "compose.yml"):
        assert re.search(rf"^{re.escape(pattern)}\s+text\s+eol=lf\b", text, re.M), pattern
    result = subprocess.run(
        ["git", "check-attr", "eol", "--", "apps/api/Dockerfile", "apps/edge/nginx.conf"],  # noqa: S607
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    assert result.stdout.count("eol: lf") == 2


@pytest.mark.parametrize(
    "path", [*DOCKERFILES.values(), ROOT / "apps/edge/nginx.conf", ROOT / "compose.yml"]
)
def test_container_files_have_no_crlf(path: Path) -> None:
    assert b"\r\n" not in path.read_bytes(), path


@pytest.mark.parametrize("name", ["api", "agents"])
def test_workspace_code_is_never_taken_from_the_uv_cache(name: str) -> None:
    # uv garde le wheel d'un paquet local tant que son pyproject.toml ne change pas : avec le
    # cache, une image reconstruite contenait l'ancien code des agents (constaté en 3.6).
    final_sync = [
        rest
        for keyword, rest in _instructions(DOCKERFILES[name])
        if keyword == "RUN" and "uv sync" in rest and "--no-editable" in rest
    ]
    assert len(final_sync) == 1
    assert "--no-cache" in final_sync[0]
    assert "--mount=type=cache" not in final_sync[0]

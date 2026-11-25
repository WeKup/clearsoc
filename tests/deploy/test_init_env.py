"""Premier lancement : `python scripts/init_env.py` génère les secrets dans `.env`."""

import os
import re
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from clearsoc_api.security.settings import AuthSettings
from clearsoc_shared.crypto import CredentialCipher
from deploy_support import COMPOSE, SECRET_RECIPIENTS
from scripts import init_env

PYPROJECT = Path(__file__).resolve().parents[2] / "pyproject.toml"
ROLE_PASSWORD = re.compile(r"[A-Za-z0-9_-]{24,128}")


def _read(path: Path) -> dict[str, str]:
    values = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#"):
            key, _, value = line.partition("=")
            values[key] = value
    return values


def test_generates_every_secret_required_by_compose() -> None:
    required = set(re.findall(r"\$\{([A-Z0-9_]+):\?", COMPOSE.read_text(encoding="utf-8")))
    assert set(init_env.generate()) == required == set(SECRET_RECIPIENTS)


def test_values_are_strong_and_accepted_by_the_services() -> None:
    values = init_env.generate()
    for name in (
        "DB_PASSWORD",
        "DB_API_PASSWORD",
        "DB_AGENTS_PASSWORD",
        "DB_MAINTENANCE_PASSWORD",
        "REDIS_PASSWORD",
        "CLEARSOC_DEMO_PASSWORD",
    ):
        assert ROLE_PASSWORD.fullmatch(values[name]), name
        assert len(values[name]) >= 32, name
    CredentialCipher.from_setting(values["ENCRYPTION_KEY"])
    AuthSettings.from_env({"JWT_SECRET": values["JWT_SECRET"], "APP_ORIGIN": "http://localhost"})
    assert len(set(values.values())) == len(values)
    assert init_env.generate() != values


def test_writes_a_new_file_without_printing_any_secret(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / ".env"
    assert init_env.main(["--target", str(target)]) == 0
    values = _read(target)
    assert set(values) == set(init_env.generate())
    assert "DEMO_MODE" not in target.read_text(encoding="utf-8")
    out = capsys.readouterr()
    for value in values.values():
        assert value not in out.out
        assert value not in out.err
    assert b"\r\n" not in target.read_bytes()
    if sys.platform != "win32":
        assert stat.S_IMODE(os.stat(target).st_mode) == 0o600


def test_never_overwrites_an_existing_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / ".env"
    target.write_text("JWT_SECRET=existing\n", encoding="utf-8")
    assert init_env.main(["--target", str(target)]) == 1
    assert target.read_text(encoding="utf-8") == "JWT_SECRET=existing\n"
    assert "existe déjà" in capsys.readouterr().err


def _run_as(version: tuple[int, int, int], target: Path) -> "subprocess.CompletedProcess[str]":
    """Lance le script comme `python scripts/init_env.py` sous une version de Python simulée."""
    code = (
        "import runpy, sys\n"
        f"sys.version_info = ({version[0]}, {version[1]}, {version[2]}, 'final', 0)\n"
        f"sys.argv = ['init_env.py', '--target', {str(target)!r}]\n"
        f"runpy.run_path({str(init_env.__file__)!r}, run_name='__main__')\n"
    )
    return subprocess.run(  # noqa: S603 - code fixe, aucune entrée externe
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env={**os.environ, "PYTHONIOENCODING": "utf-8"},
        check=False,
    )


def test_an_old_python_gets_a_clear_message_and_nothing_is_written(tmp_path: Path) -> None:
    target = tmp_path / ".env"
    result = _run_as((3, 7, 9), target)
    assert result.returncode != 0
    assert "Python 3.12" in result.stderr
    assert "3.7.9" in result.stderr
    assert "uv run python scripts/init_env.py" in result.stderr
    assert "Traceback" not in result.stderr
    assert not target.exists()


def test_a_supported_python_still_writes_the_file(tmp_path: Path) -> None:
    target = tmp_path / ".env"
    result = _run_as((3, 12, 0), target)
    assert result.returncode == 0, result.stderr
    assert target.exists()


def test_the_minimum_version_matches_the_project() -> None:
    requires = re.search(r'requires-python\s*=\s*">=(\d+)\.(\d+)', PYPROJECT.read_text("utf-8"))
    assert requires is not None
    assert (int(requires[1]), int(requires[2])) == init_env.MINIMUM_PYTHON

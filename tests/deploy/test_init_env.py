"""Premier lancement : `python scripts/init_env.py` génère les secrets dans `.env`."""

import os
import re
import stat
import sys
from pathlib import Path

import pytest

from clearsoc_api.security.settings import AuthSettings
from clearsoc_shared.crypto import CredentialCipher
from deploy_support import COMPOSE, SECRET_RECIPIENTS
from scripts import init_env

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

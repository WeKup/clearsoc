"""`python -m clearsoc_db.migrate` : le service ponctuel `migrate` de compose.yml (3.6).

Schéma d'abord, puis connexion des rôles de l'application : l'API et les agents ne démarrent
qu'après lui, avec des rôles qui existent et ont leur mot de passe.
"""

import pytest

from clearsoc_db import migrate, roles


def test_upgrades_then_enables_the_roles(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    monkeypatch.setenv("DATABASE_ADMIN_URL", "postgresql://clearsoc:x@postgres:5432/clearsoc")
    monkeypatch.setattr(migrate, "upgrade", lambda url, revision="head": calls.append(url))

    async def enable() -> None:
        calls.append("roles")

    monkeypatch.setattr(roles, "enable_logins_from_env", enable)
    migrate.main()
    assert calls == ["postgresql://clearsoc:x@postgres:5432/clearsoc", "roles"]


def test_refuses_to_start_without_the_admin_url(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DATABASE_ADMIN_URL", raising=False)
    monkeypatch.setattr(migrate, "upgrade", lambda *_: pytest.fail("aucune migration"))
    with pytest.raises(SystemExit, match="DATABASE_ADMIN_URL"):
        migrate.main()

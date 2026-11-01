"""Le workspace est bien formé : chaque paquet s'importe et déclare ses types."""

import importlib
import sys
from pathlib import Path

import pytest

PACKAGES = [
    "clearsoc_shared",
    "clearsoc_db",
    "clearsoc_queue",
    "clearsoc_connectors",
    "clearsoc_api",
    "clearsoc_agents",
]


def test_python_version() -> None:
    assert sys.version_info[:2] == (3, 12)


@pytest.mark.parametrize("name", PACKAGES)
def test_package_imports_and_is_typed(name: str) -> None:
    module = importlib.import_module(name)
    assert module.__doc__, f"{name} doit expliquer son rôle dans sa docstring"
    assert module.__file__ is not None
    assert (Path(module.__file__).parent / "py.typed").is_file()

"""Catalogue CISA KEV : instantané local, et « activement exploitée » réservé aux CVE qui y sont."""

import json
import re
import socket
from datetime import UTC, datetime
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from clearsoc_agents.llm.kev import SNAPSHOT_PATH, KevCatalog, load_kev
from clearsoc_agents.llm.templates import render_text
from clearsoc_agents.llm.templates._facts import Facts
from templates_support import alert_of, context_of, vuln_event

EXPLOITED = re.compile(r"(?i)activement exploitée|exploitée par des attaquants|attaques réelles")


def test_snapshot_is_versioned_with_its_date() -> None:
    data = json.loads(SNAPSHOT_PATH.read_text(encoding="utf-8"))
    assert data["source"].startswith("https://www.cisa.gov/")
    assert data["catalogVersion"]
    assert data["dateReleased"]
    assert data["retrievedAt"]
    assert data["count"] == len(data["vulnerabilities"]) > 1000
    # Sous la limite de taille du pre-commit (512 Ko).
    assert SNAPSHOT_PATH.stat().st_size < 512 * 1024


def test_known_entries() -> None:
    kev = load_kev()
    assert kev.get("CVE-2023-4863") is not None  # libwebp, ajoutée le 13 sept. 2023
    assert kev.get("CVE-2021-44228") is not None
    assert kev.get("CVE-2021-44228").ransomware
    assert kev.get("CVE-2024-6387") is None  # regreSSHion : absente de l'instantané


def test_loading_makes_no_network_call(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError("appel réseau pendant le fonctionnement")

    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket.socket, "connect", refuse)
    copy = tmp_path / "kev.json"
    copy.write_text(SNAPSHOT_PATH.read_text(encoding="utf-8"), encoding="utf-8")
    load_kev.cache_clear()
    try:
        assert load_kev(copy).get("CVE-2023-4863") is not None
    finally:
        load_kev.cache_clear()


def _render(cve: str, kev: KevCatalog) -> str:
    context = context_of(alert_of(vuln_event(cvss=9.8, cve=cve)))
    return " ".join(render_text(Facts(context, kev)).text.strings())


EMPTY = KevCatalog("test", datetime(2026, 11, 6, tzinfo=UTC), {})


def test_a_kev_cve_is_called_actively_exploited() -> None:
    text = _render("CVE-2023-4863", load_kev())
    assert "activement exploitées depuis le 13 sept. 2023" in text


@settings(max_examples=200, deadline=None)
@given(year=st.integers(1999, 2030), number=st.integers(1000, 9_999_999))
def test_a_cve_absent_from_the_snapshot_is_never_called_exploited(year: int, number: int) -> None:
    cve = f"CVE-{year}-{number:04d}"
    kev = load_kev()
    if kev.get(cve) is not None:
        return
    text = _render(cve, kev)
    assert not EXPLOITED.search(text)
    assert "ne figure pas au catalogue CISA" in text


def test_the_same_cve_is_exploited_only_if_the_snapshot_says_so() -> None:
    assert EXPLOITED.search(_render("CVE-2023-4863", load_kev()))
    assert not EXPLOITED.search(_render("CVE-2023-4863", EMPTY))

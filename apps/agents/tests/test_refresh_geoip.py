"""Script de mise à jour de la base de géolocalisation (3.3).

Le seul appel réseau de la fonctionnalité : lancé à la main, vers un hôte écrit en dur, jamais
avec une adresse de client. Ces tests n'utilisent aucun réseau.
"""

import gzip
import io
import json
from datetime import date
from pathlib import Path
from urllib.parse import urlparse

import pytest
from mmdb_writer import MMDBWriter
from netaddr import IPSet

from scripts import refresh_geoip

RECORD = {
    "country": {"iso_code": "FR", "names": {"fr": "France"}},
    "location": {"latitude": 48.85, "longitude": 2.35},
}


def city_db(
    path: Path, *, database_type: str = "DBIP-City-Lite", network: str = "8.8.8.0/24"
) -> Path:
    writer = MMDBWriter(ip_version=6, ipv4_compatible=True, database_type=database_type)
    writer.insert_network(IPSet([network]), RECORD)
    writer.to_db_file(str(path))
    return path


def test_candidate_urls_are_the_official_host_this_month_then_the_previous_one() -> None:
    urls = refresh_geoip.candidate_urls(date(2026, 11, 24))
    assert urls == [
        "https://download.db-ip.com/free/dbip-city-lite-2026-11.mmdb.gz",
        "https://download.db-ip.com/free/dbip-city-lite-2026-10.mmdb.gz",
    ]
    assert {urlparse(u).hostname for u in urls} == {"download.db-ip.com"}
    assert refresh_geoip.candidate_urls(date(2027, 1, 3))[1].endswith("2026-12.mmdb.gz")


def test_a_valid_city_database_is_accepted(tmp_path: Path) -> None:
    meta = refresh_geoip.validate(city_db(tmp_path / "ok.mmdb"))
    assert meta["database_type"] == "DBIP-City-Lite"


def test_a_database_of_the_wrong_kind_is_refused(tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        refresh_geoip.validate(city_db(tmp_path / "asn.mmdb", database_type="DBIP-ASN-Lite"))


def test_a_database_that_cannot_resolve_a_known_address_is_refused(tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        refresh_geoip.validate(city_db(tmp_path / "empty.mmdb", network="9.9.9.0/24"))


def test_garbage_is_refused(tmp_path: Path) -> None:
    junk = tmp_path / "junk.mmdb"
    junk.write_bytes(b"<html>erreur</html>" * 50)
    with pytest.raises(SystemExit):
        refresh_geoip.validate(junk)


def test_decompression_is_bounded(tmp_path: Path) -> None:
    bomb = gzip.compress(b"\0" * 5_000_000)
    with pytest.raises(SystemExit):
        refresh_geoip.gunzip_bounded(io.BytesIO(bomb), tmp_path / "out", max_bytes=1_000_000)
    ok = gzip.compress(b"abc")
    assert refresh_geoip.gunzip_bounded(io.BytesIO(ok), tmp_path / "ok", max_bytes=10) == 3
    assert (tmp_path / "ok").read_bytes() == b"abc"


def test_install_replaces_the_database_and_writes_the_attribution(tmp_path: Path) -> None:
    target = tmp_path / "geoip" / "dbip-city-lite.mmdb"
    fresh = city_db(tmp_path / "fresh.mmdb")
    refresh_geoip.install(fresh, target, source_url="https://download.db-ip.com/free/x.mmdb.gz")
    assert target.exists()
    notice = json.loads((tmp_path / "geoip" / "dbip-city-lite.json").read_text(encoding="utf-8"))
    assert notice["license"] == "CC BY 4.0"
    assert notice["attribution"] == "IP Geolocation by DB-IP"
    assert notice["attribution_url"] == "https://db-ip.com"
    assert notice["source"].startswith("https://download.db-ip.com/")


def test_a_failed_download_leaves_the_current_database_untouched(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "dbip-city-lite.mmdb"
    city_db(target)
    before = target.read_bytes()

    def broken(_url: str, _dest: Path) -> int:
        raise SystemExit("hors ligne")

    monkeypatch.setattr(refresh_geoip, "fetch", broken)
    with pytest.raises(SystemExit):
        refresh_geoip.main(["--target", str(target)])
    assert target.read_bytes() == before


def test_the_script_is_the_only_place_that_knows_the_download_host() -> None:
    agents = Path(__file__).resolve().parents[1] / "clearsoc_agents"
    offenders = [
        p.name for p in agents.rglob("*.py") if "download.db-ip.com" in p.read_text("utf-8")
    ]
    assert offenders == []

"""Géolocalisation locale (3.3) : base .mmdb ouverte une fois, lecture bornée, données non fiables.

La base est fabriquée par le test (`mmdb_writer`) : aucun téléchargement, aucun réseau.
"""

import logging
import math
from pathlib import Path
from typing import Any

import maxminddb
import pytest
from mmdb_writer import MMDBWriter
from netaddr import IPSet

from clearsoc_agents import geoip
from clearsoc_agents.attacks import GeoPoint
from clearsoc_agents.geoip import COUNTRY_NAME_MAX, GeoIpDatabase, load_geolocator

PARIS = {
    "country": {"iso_code": "FR", "names": {"en": "France", "fr": "France"}},
    "location": {"latitude": 48.8566, "longitude": 2.3522},
}
NL = {
    "country": {"iso_code": "NL", "names": {"en": "Netherlands", "fr": "Pays-Bas"}},
    "location": {"latitude": 52.37, "longitude": 4.9},
}
PARIS_POINT = GeoPoint("FR", "France", 2.3522, 48.8566)


def build(path: Path, networks: dict[str, dict[str, Any]]) -> Path:
    writer = MMDBWriter(ip_version=6, ipv4_compatible=True, database_type="DBIP-City-Lite")
    for network, record in networks.items():
        writer.insert_network(IPSet([network]), record)
    writer.to_db_file(str(path))
    return path


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    return build(
        tmp_path / "city.mmdb",
        {
            "185.220.101.0/24": NL,
            "2a01:4f8::/32": PARIS,
            "8.8.8.0/24": PARIS,
            # La base prétend connaître ces plages : elle ne doit JAMAIS être interrogée.
            "10.0.0.0/8": PARIS,
            "127.0.0.0/8": PARIS,
            "192.168.0.0/16": PARIS,
            "169.254.0.0/16": PARIS,
            "224.0.0.0/4": PARIS,
            "100.64.0.0/10": PARIS,
            "192.0.2.0/24": PARIS,
            "198.51.100.0/24": PARIS,
            "203.0.113.0/24": PARIS,
        },
    )


@pytest.fixture
def database(db_path: Path) -> GeoIpDatabase:
    return GeoIpDatabase.open(db_path)


# --- Résolution -----------------------------------------------------------------------


def test_a_public_address_gets_country_and_coordinates(database: GeoIpDatabase) -> None:
    assert database.lookup("8.8.8.8") == PARIS_POINT
    assert database.lookup("2a01:4f8::1") == PARIS_POINT


def test_the_french_country_name_is_preferred(database: GeoIpDatabase) -> None:
    point = database.lookup("185.220.101.34")
    assert point == GeoPoint("NL", "Pays-Bas", 4.9, 52.37)


@pytest.mark.parametrize(
    "ip",
    [
        "10.1.2.3",
        "127.0.0.1",
        "192.168.1.10",
        "169.254.169.254",
        "224.0.0.1",
        "100.64.0.1",
        "192.0.2.1",  # RFC 5737
        "198.51.100.7",  # RFC 5737
        "203.0.113.42",  # RFC 5737
        "pas-une-ip",
        "",
        "8.8.8.8/24",
        "::1",
        "fe80::1",
    ],
)
def test_non_public_addresses_have_no_country_and_never_reach_the_database(
    database: GeoIpDatabase, ip: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    def forbidden(*_: object) -> None:
        raise AssertionError("la base ne doit pas être interrogée")

    monkeypatch.setattr(database, "_get", forbidden)
    assert database.lookup(ip) is None


def test_an_unknown_public_address_has_no_location(database: GeoIpDatabase) -> None:
    assert database.lookup("1.1.1.1") is None


async def test_the_async_geolocator_is_the_same_lookup(database: GeoIpDatabase) -> None:
    assert await database("8.8.8.8") == PARIS_POINT
    assert await database("10.0.0.1") is None


# --- Données non fiables --------------------------------------------------------------


@pytest.mark.parametrize(
    "record",
    [
        pytest.param({"country": {"iso_code": "fr"}, **{"location": PARIS["location"]}}, id="code"),
        pytest.param({"country": {"iso_code": "FRA"}, "location": PARIS["location"]}, id="long"),
        pytest.param({"country": {"iso_code": 33}, "location": PARIS["location"]}, id="entier"),
        pytest.param({"country": PARIS["country"], "location": {"latitude": 91, "longitude": 2}}),
        pytest.param({"country": PARIS["country"], "location": {"latitude": 1, "longitude": 181}}),
        pytest.param({"country": PARIS["country"], "location": {"latitude": "48", "longitude": 2}}),
        pytest.param({"country": PARIS["country"], "location": {"latitude": 48.0}}, id="sans-lon"),
        pytest.param({"country": PARIS["country"]}, id="sans-position"),
        pytest.param({"location": PARIS["location"]}, id="sans-pays"),
        pytest.param({"country": "FR", "location": PARIS["location"]}, id="pays-pas-un-dict"),
        pytest.param({"country": PARIS["country"], "location": [48, 2]}, id="position-liste"),
    ],
)
def test_a_malformed_record_gives_no_location(tmp_path: Path, record: dict[str, Any]) -> None:
    database = GeoIpDatabase.open(build(tmp_path / "bad.mmdb", {"8.8.8.0/24": record}))
    assert database.lookup("8.8.8.8") is None


def test_non_finite_coordinates_are_refused(tmp_path: Path) -> None:
    for bad in (math.nan, math.inf):
        record = {"country": PARIS["country"], "location": {"latitude": bad, "longitude": 2.0}}
        path = build(tmp_path / "nan.mmdb", {"8.8.8.0/24": record})
        assert GeoIpDatabase.open(path).lookup("8.8.8.8") is None


def test_names_are_cleaned_bounded_and_fall_back(tmp_path: Path) -> None:
    hostile = "Pays" + chr(0x202E) + chr(0x200B) + chr(10) + chr(9) + "x" * 500
    path = build(
        tmp_path / "names.mmdb",
        {
            "8.8.8.0/24": {
                "country": {"iso_code": "FR", "names": {"fr": hostile}},
                "location": PARIS["location"],
            },
            "8.8.9.0/24": {
                "country": {"iso_code": "FR", "names": {"en": "France"}},
                "location": PARIS["location"],
            },
            "8.8.10.0/24": {
                "country": {"iso_code": "FR", "names": {"fr": 12}},
                "location": PARIS["location"],
            },
            "8.8.11.0/24": {"country": {"iso_code": "FR"}, "location": PARIS["location"]},
        },
    )
    database = GeoIpDatabase.open(path)
    point = database.lookup("8.8.8.8")
    assert point is not None
    assert len(point.country_name) <= COUNTRY_NAME_MAX
    assert not any(c in point.country_name for c in map(chr, (0x202E, 0x200B, 10, 9)))
    assert database.lookup("8.8.9.1") == GeoPoint("FR", "France", 2.3522, 48.8566)  # anglais
    assert database.lookup("8.8.10.1") == GeoPoint("FR", "FR", 2.3522, 48.8566)  # code seul
    assert database.lookup("8.8.11.1") == GeoPoint("FR", "FR", 2.3522, 48.8566)


def test_a_lookup_error_gives_no_location_and_does_not_leak(
    database: GeoIpDatabase, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def broken(*_: object) -> None:
        raise maxminddb.InvalidDatabaseError("secret interne 8.8.8.8")

    monkeypatch.setattr(database, "_get", broken)
    with caplog.at_level(logging.WARNING):
        assert database.lookup("8.8.8.8") is None
    assert "8.8.8.8" not in caplog.text
    assert "secret interne" not in caplog.text


# --- Chargement -----------------------------------------------------------------------


def test_the_database_is_memory_mapped_and_opened_once(
    db_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    opened: list[int] = []
    real = maxminddb.open_database

    def spy(path: Any, mode: int = 0) -> Any:
        opened.append(mode)
        return real(path, mode)

    monkeypatch.setattr(geoip.maxminddb, "open_database", spy)
    database = GeoIpDatabase.open(db_path)
    for _ in range(50):
        database.lookup("8.8.8.8")
    assert opened == [maxminddb.MODE_MMAP]  # jamais MODE_MEMORY : pas de copie en mémoire


def test_a_missing_database_leaves_the_product_working(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING):
        _, close = load_geolocator(tmp_path / "absente.mmdb")
    assert close is None
    assert "absente" in caplog.text or "introuvable" in caplog.text
    assert "refresh_geoip" in caplog.text  # dit comment l'installer


async def test_a_missing_database_resolves_nothing(tmp_path: Path) -> None:
    locator, _ = load_geolocator(tmp_path / "absente.mmdb")
    assert await locator("8.8.8.8") is None


def test_no_configured_path_resolves_nothing_without_failing(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level(logging.WARNING):
        locator, close = load_geolocator(None)
    assert close is None
    assert locator is not None


async def test_a_corrupt_database_is_refused_without_stopping_the_agents(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    corrupt = tmp_path / "corrupt.mmdb"
    corrupt.write_bytes(b"ce n'est pas une base" * 100)
    with caplog.at_level(logging.WARNING):
        locator, close = load_geolocator(corrupt)
    assert close is None
    assert await locator("8.8.8.8") is None
    assert "illisible" in caplog.text


def test_a_database_that_is_not_a_city_database_is_refused(tmp_path: Path) -> None:
    writer = MMDBWriter(ip_version=6, ipv4_compatible=True, database_type="Some-ASN-Db")
    writer.insert_network(IPSet(["8.8.8.0/24"]), PARIS)
    path = tmp_path / "asn.mmdb"
    writer.to_db_file(str(path))
    _, close = load_geolocator(path)
    assert close is None


def test_a_valid_database_is_loaded_and_closable(db_path: Path) -> None:
    _, close = load_geolocator(db_path)
    assert close is not None
    close()


def test_the_geolocation_module_never_touches_the_network() -> None:
    source = Path(geoip.__file__).read_text(encoding="utf-8")
    for forbidden in ("urllib", "httpx", "requests", "socket", "aiohttp", "http.client"):
        assert forbidden not in source, forbidden

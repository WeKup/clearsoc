"""Mapping du webhook : notation pointée, 4 champs facultatifs, aucune évaluation de code.

Un chemin absent ou une valeur inutilisable donne une valeur nulle (ou la valeur par
défaut), jamais une erreur : un émetteur qui change son format ne doit pas perdre ses
événements.
"""

from datetime import UTC, datetime

import pytest

from clearsoc_connectors.webhook import (
    DEFAULT_MESSAGE,
    FieldMapping,
    InvalidFieldMapping,
    normalize_webhook,
    resolve,
)
from clearsoc_shared.ocsf import MAX_MESSAGE_LENGTH

RECEIVED = datetime(2027, 1, 15, 8, 0, tzinfo=UTC)
GRAFANA = {
    "event": {
        "created_at": "2027-01-15T07:58:12+01:00",
        "level": "Critical",
        "summary": "Taux d'erreurs 5xx > 5 % sur api-prod",
    },
    "client": {"ip": "198.51.100.23"},
    "targets": [{"host": "api-prod-1"}, {"host": "api-prod-2"}],
}
MAPPING = FieldMapping.parse(
    {
        "time": "event.created_at",
        "severity": "event.level",
        "ip": "client.ip",
        "message": "event.summary",
    }
)


def test_dotted_paths_fill_the_four_fields() -> None:
    event = normalize_webhook(GRAFANA, MAPPING, RECEIVED)
    assert event.time == datetime(2027, 1, 15, 6, 58, 12, tzinfo=UTC)
    assert event.severity_id == 5
    assert event.src_endpoint is not None
    assert event.src_endpoint.ip == "198.51.100.23"
    assert event.message == "Taux d'erreurs 5xx > 5 % sur api-prod"
    assert event.metadata.service == "webhook"


def test_list_index_is_a_path_segment() -> None:
    assert resolve(GRAFANA, ("targets", "1", "host")) == "api-prod-2"
    assert resolve(GRAFANA, ("targets", "9", "host")) is None
    assert resolve(GRAFANA, ("targets", "host")) is None


@pytest.mark.parametrize(
    "path",
    [
        ("absent",),
        ("event", "absent"),
        ("event", "summary", "trop", "loin"),
        ("client", "ip", "0"),
    ],
)
def test_missing_path_resolves_to_none(path: tuple[str, ...]) -> None:
    assert resolve(GRAFANA, path) is None


def test_no_mapping_at_all_still_produces_an_event() -> None:
    event = normalize_webhook({"anything": 1}, FieldMapping(), RECEIVED)
    assert event.time == RECEIVED
    assert event.severity_id == 0
    assert event.src_endpoint is None
    assert event.message == DEFAULT_MESSAGE


def test_mapped_paths_absent_from_payload_give_defaults() -> None:
    event = normalize_webhook({"other": "shape"}, MAPPING, RECEIVED)
    assert (event.time, event.severity_id, event.src_endpoint, event.message) == (
        RECEIVED,
        0,
        None,
        DEFAULT_MESSAGE,
    )


@pytest.mark.parametrize(
    "value",
    [
        1_768_000_000,  # epoch : ambigu (secondes ou millisecondes), refusé
        "2027-01-15T07:58:12",  # sans fuseau
        "demain",
        "x" * 10_000,
        {"nested": "2027-01-15T07:58:12Z"},
        True,
    ],
)
def test_unusable_time_falls_back_to_reception_time(value: object) -> None:
    event = normalize_webhook({"t": value}, FieldMapping.parse({"time": "t"}), RECEIVED)
    assert event.time == RECEIVED


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("critical", 5),
        (" HIGH ", 4),
        ("warning", 3),
        ("critique", 5),
        ("élevé", 4),
        ("info", 1),
        (5, 5),
        (0, 0),
        (7, 0),
        (-1, 0),
        (True, 0),
        (4.0, 0),
        ("p1", 0),
        ("c" * 1_000, 0),
        (["critical"], 0),
    ],
)
def test_severity_is_mapped_to_ocsf_or_unknown(value: object, expected: int) -> None:
    event = normalize_webhook({"s": value}, FieldMapping.parse({"severity": "s"}), RECEIVED)
    assert event.severity_id == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("198.51.100.23", "198.51.100.23"),
        ("2001:DB8::1", "2001:db8::1"),
        ("not-an-ip", None),
        ("198.51.100.23; DROP TABLE", None),
        ("1" * 500, None),
        (3_325_256_727, None),
    ],
)
def test_ip_is_validated_and_canonical(value: object, expected: str | None) -> None:
    event = normalize_webhook({"ip": value}, FieldMapping.parse({"ip": "ip"}), RECEIVED)
    actual = event.src_endpoint.ip if event.src_endpoint else None
    assert actual == expected


def test_message_is_truncated_and_cleaned() -> None:
    mapping = FieldMapping.parse({"message": "m"})
    long = normalize_webhook({"m": "a" * 50_000}, mapping, RECEIVED)
    assert len(long.message) == MAX_MESSAGE_LENGTH
    assert long.message.endswith("…")

    dirty = normalize_webhook({"m": "ligne 1\nligne 2\x1b[31m\x00"}, mapping, RECEIVED)
    assert dirty.message == "ligne 1\nligne 2[31m"

    assert normalize_webhook({"m": 404}, mapping, RECEIVED).message == "404"
    assert normalize_webhook({"m": {"o": 1}}, mapping, RECEIVED).message == DEFAULT_MESSAGE
    assert normalize_webhook({"m": "   "}, mapping, RECEIVED).message == DEFAULT_MESSAGE


@pytest.mark.parametrize(
    "raw",
    [
        {"time": ""},
        {"time": None},
    ],
)
def test_empty_paths_mean_unmapped(raw: dict[str, object]) -> None:
    assert FieldMapping.parse(raw) == FieldMapping()


@pytest.mark.parametrize(
    "raw",
    [
        pytest.param({"password": "a"}, id="champ-non-mappable"),
        pytest.param({"organization_id": "org"}, id="organisation-non-mappable"),
        pytest.param({"time": "a..b"}, id="segment-vide"),
        pytest.param({"time": ".a"}, id="point-initial"),
        pytest.param({"time": "__import__('os').system('id')"}, id="code"),
        pytest.param({"time": "{{ event.time }}"}, id="template"),
        pytest.param({"time": "event[0]"}, id="crochets"),
        pytest.param({"time": "a b"}, id="espace"),
        pytest.param({"time": ".".join(["a"] * 7)}, id="trop-profond"),
        pytest.param({"time": "a" * 65}, id="segment-trop-long"),
        pytest.param({"time": 42}, id="pas-une-chaine"),
        pytest.param({"time": ["event", "created_at"]}, id="liste"),
    ],
)
def test_invalid_mapping_is_refused_at_creation(raw: dict[str, object]) -> None:
    with pytest.raises(InvalidFieldMapping):
        FieldMapping.parse(raw)


def test_mapping_error_does_not_echo_the_value() -> None:
    secret_like = "ghp_" + "A" * 36
    with pytest.raises(InvalidFieldMapping) as excinfo:
        FieldMapping.parse({"time": secret_like + " x"})
    assert secret_like not in str(excinfo.value)


def test_mapping_round_trips_through_storage() -> None:
    assert FieldMapping.parse(MAPPING.to_json()) == MAPPING
    assert MAPPING.to_json() == {
        "time": "event.created_at",
        "severity": "event.level",
        "ip": "client.ip",
        "message": "event.summary",
    }

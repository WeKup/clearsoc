"""Bornes OCSF : un événement hors bornes est rejeté avec une erreur claire, sans valeur."""

import contextlib
import copy
import json
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from clearsoc_shared.ocsf import (
    MAX_DEPTH,
    MAX_EVENT_BYTES,
    MAX_KEYS,
    MAX_MESSAGE_LENGTH,
    MAX_NAME_LENGTH,
    MAX_NODES,
    MAX_STRING_LENGTH,
    OcsfEvent,
    OcsfValidationError,
    parse_ocsf,
    parse_ocsf_json,
)

VALID: dict[str, Any] = {
    "class_uid": 2001,
    "category_uid": 2,
    "activity_id": 1,
    "severity_id": 4,
    "time": "2026-11-01T02:14:07Z",
    "message": "Clé d'accès AWS détectée dans un commit public",
    "actor": {"user": "deploy-bot", "ip": "203.0.113.45"},
    "src_endpoint": {
        "ip": "198.51.100.23",
        "geo": {"country_code": "DE", "country_name": "Allemagne", "lat": 50.11, "lon": 8.68},
    },
    "resource": {"type": "repository", "name": "acme/api", "uid": "R_kgDOH1"},
    "finding": {"title": "CVE", "types": ["vulnerability"], "cvss_score": 9.8, "cve_uids": []},
    "metadata": {"service": "github", "product": "Dependabot", "original_event_id": "a-1"},
}


def event(**changes: Any) -> dict[str, Any]:
    data = copy.deepcopy(VALID)
    data.update(changes)
    return data


def rejected(data: object) -> OcsfValidationError:
    with pytest.raises(OcsfValidationError) as info:
        parse_ocsf(data)
    return info.value


def test_valid_event_round_trips() -> None:
    parsed = parse_ocsf(VALID)
    assert parsed.time.isoformat() == "2026-11-01T02:14:07+00:00"
    assert parse_ocsf(parsed.to_json_dict()) == parsed


def test_json_entry_point_accepts_bytes_and_text() -> None:
    raw = json.dumps(VALID)
    assert parse_ocsf_json(raw) == parse_ocsf_json(raw.encode())


def test_minimal_event_is_valid() -> None:
    minimal = {k: VALID[k] for k in ("class_uid", "category_uid", "activity_id", "severity_id")}
    minimal |= {"time": VALID["time"], "message": "x", "metadata": {"service": "webhook"}}
    assert isinstance(parse_ocsf(minimal), OcsfEvent)


# --- Longueur des chaînes -----------------------------------------------------


def test_message_at_limit_is_accepted_and_over_limit_rejected() -> None:
    assert parse_ocsf(event(message="a" * MAX_MESSAGE_LENGTH))
    error = rejected(event(message="a" * (MAX_MESSAGE_LENGTH + 1)))
    assert "message" in str(error)
    assert "string_too_long" in str(error)


def test_name_fields_are_bounded() -> None:
    too_long = event(resource={"name": "a" * (MAX_NAME_LENGTH + 1)})
    assert "resource.name" in str(rejected(too_long))


def test_absurdly_long_string_is_rejected_before_validation() -> None:
    error = rejected(event(message="a" * (MAX_STRING_LENGTH + 1)))
    assert "caractères" in str(error)


def test_control_characters_are_rejected_in_identifiers_but_newlines_allowed_in_message() -> None:
    assert "control_characters" in str(rejected(event(actor={"user": "bob\x1b[31m"})))
    assert "control_characters" in str(rejected(event(message="a\x00b")))
    assert parse_ocsf(event(message="ligne 1\nligne 2\tfin"))


# --- Profondeur, clés, nœuds, taille -------------------------------------------


def nested(depth: int) -> Any:
    value: Any = "x"
    for _ in range(depth):
        value = {"k": value}
    return value


def test_excessive_depth_is_rejected() -> None:
    error = rejected(event(unknown=nested(MAX_DEPTH + 5)))
    assert "profondeur" in str(error)


def test_extreme_depth_does_not_crash_with_recursion_error() -> None:
    error = rejected(event(unknown=nested(50_000)))
    assert "profondeur" in str(error)


def test_extreme_depth_in_json_text_does_not_crash() -> None:
    raw = '{"a":' * 100_000 + "1" + "}" * 100_000
    with pytest.raises(OcsfValidationError) as info:
        parse_ocsf_json(raw)
    assert "profondeur" in str(info.value) or "octets" in str(info.value)
    deep_but_small = "[" * 20_000 + "]" * 20_000
    with pytest.raises(OcsfValidationError):
        parse_ocsf_json(deep_but_small)


def test_too_many_keys_is_rejected() -> None:
    wide = {f"k{i}": 1 for i in range(MAX_KEYS + 1)}
    assert "clés" in str(rejected(event(unknown=wide)))


def test_too_many_nodes_is_rejected() -> None:
    many = [[1] * 10 for _ in range(MAX_NODES // 5)]
    assert rejected(event(unknown={"a": many, "b": many, "c": many}))


def test_oversized_json_is_rejected_before_decoding() -> None:
    raw = '{"message": "' + "a" * (MAX_EVENT_BYTES + 1) + '"}'
    with pytest.raises(OcsfValidationError) as info:
        parse_ocsf_json(raw)
    assert "octets" in str(info.value)


def test_total_size_is_bounded_even_with_many_medium_strings() -> None:
    chunk = "a" * MAX_STRING_LENGTH
    many = {f"k{i}": chunk for i in range(MAX_KEYS)}  # 64 clés de 2 Ko = 128 Ko
    assert "octets" in str(rejected(event(unknown=many)))


# --- Contenu ------------------------------------------------------------------


def test_unknown_fields_are_rejected() -> None:
    assert "extra_forbidden" in str(rejected(event(password="hunter2")))


@pytest.mark.parametrize(
    "bad",
    [
        {"time": "2026-11-01T02:14:07"},  # sans fuseau
        {"time": 1_793_000_000},  # epoch ambigu
        {"time": True},
        {"severity_id": 9},
        {"severity_id": "4"},
        {"severity_id": True},
        {"class_uid": -1},
        {"actor": {"ip": "999.1.1.1"}},
        {"actor": {"ip": "not an ip"}},
        {"src_endpoint": {"geo": {"lat": 120}}},
        {"src_endpoint": {"geo": {"country_code": "de"}}},
        {"finding": {"cvss_score": 11}},
        {"finding": {"cvss_score": float("nan")}},
        {"finding": {"cve_uids": ["not-a-cve"]}},
        {"metadata": {"service": "slack"}},
        {"metadata": {}},
    ],
)
def test_invalid_values_are_rejected(bad: dict[str, Any]) -> None:
    data = event()
    data.update(bad)
    rejected(data)


@pytest.mark.parametrize("not_an_object", [None, [], "texte", 42, [VALID]])
def test_non_object_is_rejected(not_an_object: object) -> None:
    rejected(not_an_object)


@pytest.mark.parametrize("raw", ["", "not json", "{", b"\xff\xfe", '{"a": NaN}', '{"a": Infinity}'])
def test_malformed_json_is_rejected_cleanly(raw: str | bytes) -> None:
    with pytest.raises(OcsfValidationError):
        parse_ocsf_json(raw)


def test_ip_is_normalised() -> None:
    parsed = parse_ocsf(event(actor={"ip": "2001:0DB8:0000:0000:0000:0000:0000:0001"}))
    assert parsed.actor is not None
    assert parsed.actor.ip == "2001:db8::1"


def test_time_is_converted_to_utc() -> None:
    parsed = parse_ocsf(event(time="2026-11-01T03:14:07+01:00"))
    assert parsed.to_json_dict()["time"] == "2026-11-01T02:14:07Z"


# --- L'erreur ne recopie jamais la valeur --------------------------------------

SECRET = "AKIAIOSFODNN7EXAMPLE-wJalrXUtnFEMI"  # clé d'exemple de la documentation AWS


@pytest.mark.parametrize(
    "bad",
    [
        {"message": SECRET * 200},
        {"actor": {"user": SECRET + "\x00"}},
        {"actor": {"ip": SECRET}},
        {"time": SECRET},
        {"severity_id": SECRET},
        {SECRET: 1},
        {"metadata": {"service": SECRET}},
        {"unknown": {SECRET: nested(MAX_DEPTH + 3)}},
    ],
)
def test_error_messages_never_contain_the_offending_value(bad: dict[str, Any]) -> None:
    data = event()
    data.update(bad)
    error = rejected(data)
    assert SECRET not in str(error)
    assert "wJalrXUtnFEMI" not in " ".join(error.problems)


@settings(max_examples=150, deadline=None)
@given(
    st.recursive(
        st.none() | st.booleans() | st.integers() | st.text(max_size=50),
        lambda c: st.lists(c, max_size=4) | st.dictionaries(st.text(max_size=8), c, max_size=4),
        max_leaves=40,
    )
)
def test_arbitrary_json_never_crashes_the_parser(value: object) -> None:
    """Quoi qu'on lui donne, le parseur renvoie un événement ou une OcsfValidationError."""
    with contextlib.suppress(OcsfValidationError):
        parse_ocsf(value)


# --- Vulnérabilités : la CVE dans son champ dédié (2.8, contrat des connecteurs 3.1) --------


def test_vulnerabilities_carry_the_cve_in_their_own_field() -> None:
    parsed = parse_ocsf(event(vulnerabilities=[{"cve": {"uid": "CVE-2023-4863"}}]))
    assert parsed.vulnerabilities is not None
    assert [v.cve.uid for v in parsed.vulnerabilities] == ["CVE-2023-4863"]
    assert parsed.to_json_dict()["vulnerabilities"] == [{"cve": {"uid": "CVE-2023-4863"}}]


def test_vulnerabilities_are_omitted_when_absent() -> None:
    assert "vulnerabilities" not in parse_ocsf(event()).to_json_dict()


@pytest.mark.parametrize(
    "bad",
    [
        [{"cve": {"uid": "GHSA-54xq-cgqr-rpm3"}}],
        [{"cve": {"uid": "CVE-2023-4863\n"}}],
        [{"cve": {"uid": "cve-2023-4863"}}],
        [{"cve": {}}],
        [{"cve": {"uid": "CVE-2023-4863", "title": "x"}}],
        [{"cve": {"uid": "CVE-2023-4863"}}] * 17,
    ],
)
def test_invalid_vulnerabilities_are_rejected(bad: list[Any]) -> None:
    rejected(event(vulnerabilities=bad))


# --- Identité d'un finding chez la source (3.2) : stable d'une mise à jour à l'autre ---------


def test_a_finding_carries_its_stable_identity_at_the_source() -> None:
    parsed = parse_ocsf(event(finding={"title": "x", "uid": "9b2c4e6f8a0d1e3f5a7c9e1b3d5f7a90"}))
    assert parsed.finding is not None
    assert parsed.finding.uid == "9b2c4e6f8a0d1e3f5a7c9e1b3d5f7a90"


@pytest.mark.parametrize("uid", ["", "a" + chr(10) + "b", "x" * 257])
def test_an_invalid_finding_identity_is_refused(uid: str) -> None:
    rejected(event(finding={"title": "x", "uid": uid}))

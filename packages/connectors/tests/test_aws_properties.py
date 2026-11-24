"""Connecteur AWS : propriétés de la normalisation, sur des réponses générées.

Pour toute réponse (findings GuardDuty, événements CloudTrail mutés, ou valeur JSON
quelconque), `raw_record` puis `normalize` refusent l'élément (`ValueError`) ou produisent un
événement que le schéma OCSF borné relit à l'identique ; et l'identifiant de clé complet, comme
tout secret planté, ne survit jamais en clair.
"""

import copy
import json
from datetime import UTC, datetime
from typing import Any

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from aws_support import cloudtrail_events, findings, global_events
from clearsoc_connectors.aws import Feed, normalize_record, raw_record
from clearsoc_shared.ocsf import check_raw_payload, parse_ocsf

SALT = "f" * 64
KEYS = ["AKIAIOSFODNN7EXAMPLE", "AKIAI44QH8DHBEXAMPLE"]
PLANTED = ["gh" + "p_" + "Pl4nted" * 5 + "X", "xox" + "b-" + "1234567890-planted"]

TEMPLATES: dict[Feed, list[dict[str, Any]]] = {
    Feed.GUARDDUTY: findings(),
    Feed.CLOUDTRAIL: cloudtrail_events(),
    Feed.CLOUDTRAIL_GLOBAL: global_events(),
}

hostile_text = st.one_of(
    st.text(max_size=40),
    st.text(alphabet=st.characters(codec="utf-8"), min_size=200, max_size=3_000),
    st.sampled_from(PLANTED).map(lambda s: f"nom {s} fin"),
    st.sampled_from(["\x00", "\x1b[2J", "\ud800", "../../etc/passwd", "a\nb", "s3.amazonaws.com"]),
)
scalar = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-(2**70), max_value=2**70),
    st.floats(allow_nan=True, allow_infinity=True),
    st.datetimes(timezones=st.just(UTC)),
    st.datetimes(),  # sans fuseau
    hostile_text,
)
anything = st.recursive(
    scalar,
    lambda children: st.one_of(
        st.lists(children, max_size=4), st.dictionaries(st.text(max_size=8), children, max_size=4)
    ),
    max_leaves=12,
)


def _paths(value: Any, prefix: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
    found = [prefix] if prefix else []
    if isinstance(value, dict):
        for key, child in value.items():
            found += _paths(child, (*prefix, key))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            found += _paths(child, (*prefix, index))
    return found


def _set(target: Any, path: tuple[Any, ...], value: Any) -> None:
    """Remplace la valeur au bout de `path`, si le chemin existe encore (une mutation
    précédente a pu le faire disparaître)."""
    for key in path:
        container = target
        try:
            target = container[key]
        except (KeyError, IndexError, TypeError):
            return
    try:
        container[path[-1]] = value
    except TypeError:  # une chaîne se lit par indice mais ne se modifie pas
        return


@st.composite
def mutated(draw: st.DrawFn) -> tuple[Feed, dict[str, Any]]:
    feed = draw(st.sampled_from(list(Feed)))
    item = copy.deepcopy(draw(st.sampled_from(TEMPLATES[feed])))
    if feed is not Feed.GUARDDUTY and draw(st.booleans()):
        # Muter aussi le détail, qui arrive sous forme de texte JSON.
        inner = json.loads(item["CloudTrailEvent"])
        for path in draw(st.lists(st.sampled_from(_paths(inner)), max_size=4)):
            _set(inner, path, draw(anything))
        item["CloudTrailEvent"] = json.dumps(inner, default=str)
    for path in draw(st.lists(st.sampled_from(_paths(item)), max_size=6)):
        _set(item, path, draw(anything))
    return feed, item


def _no_secret(text: str) -> None:
    for secret in [*KEYS, *PLANTED]:
        assert secret not in text
        assert secret[4:-4] not in text


@settings(max_examples=400, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(mutated())
def test_normalize_either_refuses_or_yields_a_bounded_event_without_secrets(
    case: tuple[Feed, dict[str, Any]],
) -> None:
    feed, item = case
    record = raw_record(feed, item, SALT)
    check_raw_payload(record.payload)
    _no_secret(json.dumps(record.payload, ensure_ascii=False, default=str))
    try:
        event = normalize_record(record)
    except ValueError:
        return
    data = event.to_json_dict()
    assert parse_ocsf(data) == event
    _no_secret(json.dumps(data, ensure_ascii=False))


@settings(max_examples=200, deadline=None)
@given(st.sampled_from(list(Feed)), anything)
def test_any_value_is_handled_without_crashing(feed: Feed, value: Any) -> None:
    record = raw_record(feed, value, SALT)
    check_raw_payload(record.payload)
    try:
        event = normalize_record(record)
    except ValueError:
        return
    assert parse_ocsf(event.to_json_dict()) == event


@settings(max_examples=200, deadline=None)
@given(st.text(min_size=0, max_size=200))
def test_any_access_key_value_is_kept_masked_only(key: str) -> None:
    item = copy.deepcopy(TEMPLATES[Feed.GUARDDUTY][0])
    item["Resource"]["AccessKeyDetails"]["AccessKeyId"] = key
    record = raw_record(Feed.GUARDDUTY, item, SALT)
    masked = record.payload.get("access_key_masked")
    assert masked is None or "••••" in masked
    if masked is not None:
        assert len(masked.replace("••••", "")) <= 8
    assert "AccessKeyId" not in json.dumps(record.payload)


def test_the_cloudtrail_template_dates_are_real_datetimes() -> None:
    assert all(isinstance(e["EventTime"], datetime) for e in TEMPLATES[Feed.CLOUDTRAIL])

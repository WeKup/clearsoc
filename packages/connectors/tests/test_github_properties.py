"""Connecteur GitHub : propriétés de la normalisation, sur des réponses générées.

Les données de GitHub sont non fiables (noms de dépôt, chemins, titres, et la forme même des
objets). Pour toute réponse, `raw_record` puis `normalize` doivent :
- soit refuser l'élément par `ValueError` (il est alors écarté et compté par le socle),
- soit produire un événement que le schéma OCSF borné relit à l'identique ;
et dans les deux cas, aucun secret planté dans la réponse ne doit survivre en clair, ni dans
le payload conservé, ni dans l'événement.
"""

import copy
import json
from typing import Any

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from clearsoc_connectors.github import Feed, normalize_record, raw_record
from clearsoc_shared.ocsf import check_raw_payload, parse_ocsf
from github_support import fixture

# Secrets plantés : formats reconnus par `redact.py`, assemblés à l'exécution.
PLANTED = [
    "gh" + "p_" + "Pl4nted" * 5 + "X",
    "AKIA" + "PLANTED0" * 2,
    "xox" + "b-" + "1234567890-planted",
    "sk" + "_live_" + "Planted" * 3,
]

TEMPLATES: dict[Feed, list[dict[str, Any]]] = {
    Feed.DEPENDABOT: fixture("dependabot_open.json") + fixture("dependabot_closed.json"),
    Feed.SECRET_SCANNING: fixture("secret_scanning_open.json")
    + fixture("secret_scanning_resolved.json"),
    Feed.AUDIT_LOG: fixture("audit_log.json"),
}

hostile_text = st.one_of(
    st.text(max_size=40),
    st.text(alphabet=st.characters(codec="utf-8"), min_size=200, max_size=3_000),
    st.sampled_from(PLANTED).map(lambda s: f"config {s} fin"),
    st.sampled_from(["\x00", "\x1b[2J", "\u202e", "\ud800", "../../etc/passwd", "a\nb"]),
)
scalar = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-(2**70), max_value=2**70),
    st.floats(allow_nan=True, allow_infinity=True),
    hostile_text,
)
anything = st.recursive(
    scalar,
    lambda children: st.one_of(
        st.lists(children, max_size=4), st.dictionaries(st.text(max_size=8), children, max_size=4)
    ),
    max_leaves=12,
)


def _paths(value: Any, prefix: tuple[str, ...] = ()) -> list[tuple[str, ...]]:
    found = [prefix] if prefix else []
    if isinstance(value, dict):
        for key, child in value.items():
            found += _paths(child, (*prefix, key))
    return found


def _set(target: dict[str, Any], path: tuple[str, ...], value: Any) -> None:
    for key in path[:-1]:
        nxt = target.get(key)
        if not isinstance(nxt, dict):
            return
        target = nxt
    target[path[-1]] = value


@st.composite
def mutated_items(draw: st.DrawFn) -> tuple[Feed, dict[str, Any]]:
    feed = draw(st.sampled_from(list(Feed)))
    item = copy.deepcopy(draw(st.sampled_from(TEMPLATES[feed])))
    paths = _paths(item)
    for path in draw(st.lists(st.sampled_from(paths), max_size=6)):
        _set(item, path, draw(anything))
    # Toujours au moins un secret planté quelque part, souvent dans le champ `secret`.
    target = draw(st.sampled_from([("secret",), *paths]))
    _set(item, target, draw(st.sampled_from(PLANTED)))
    return feed, item


def _no_planted_secret(text: str) -> None:
    for secret in PLANTED:
        assert secret not in text
        assert secret[4:-4] not in text


@settings(max_examples=400, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(mutated_items())
def test_normalize_either_refuses_or_yields_a_bounded_event_without_secrets(
    case: tuple[Feed, dict[str, Any]],
) -> None:
    feed, item = case
    record = raw_record(feed, item)
    check_raw_payload(record.payload)
    _no_planted_secret(json.dumps(record.payload, ensure_ascii=False))
    try:
        event = normalize_record(record)
    except ValueError:
        return
    data = event.to_json_dict()
    assert parse_ocsf(data) == event
    _no_planted_secret(json.dumps(data, ensure_ascii=False))


@settings(max_examples=200, deadline=None)
@given(st.sampled_from(list(Feed)), anything)
def test_any_json_value_is_handled_without_crashing(feed: Feed, value: Any) -> None:
    record = raw_record(feed, value)
    check_raw_payload(record.payload)
    try:
        event = normalize_record(record)
    except ValueError:
        return
    assert parse_ocsf(event.to_json_dict()) == event


@settings(max_examples=300, deadline=None)
@given(st.text(min_size=0, max_size=300))
def test_any_secret_value_is_stored_masked(secret: str) -> None:
    item = copy.deepcopy(TEMPLATES[Feed.SECRET_SCANNING][0])
    item["secret"] = secret
    record = raw_record(Feed.SECRET_SCANNING, item)
    assert "secret" not in record.payload
    masked = record.payload.get("secret_masked")
    assert masked is None or "••••" in masked
    if len(secret) >= 16 and secret.isprintable():
        assert masked == secret[:4] + "••••" + secret[-4:]
    if masked is not None:
        # Jamais plus de 8 caractères du secret : 4 au début, 4 à la fin.
        assert len(masked.replace("••••", "")) <= 8

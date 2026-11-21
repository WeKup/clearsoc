"""Fonctionnalités indisponibles d'une source : un message clair, la source reste en ligne.

Une source GitHub sans Secret Protection ou sans Enterprise Cloud fonctionne (Dependabot est
lu), mais une partie de ce qu'elle pourrait surveiller manque (D-12). `feature_notice` rassemble
les messages des fonctionnalités indisponibles, que l'API publie dans `ApiSource.notice`.
"""

from typing import Any

import pytest

from clearsoc_connectors.base import feature_notice


def test_no_notice_when_everything_is_available() -> None:
    assert feature_notice({}) is None
    assert feature_notice({"features": {"a": {"available": True, "message": None}}}) is None


def test_notices_of_unavailable_features_are_joined_in_a_stable_order() -> None:
    state = {
        "features": {
            "secret_scanning": {"available": False, "message": "Secret scanning indisponible."},
            "dependabot": {"available": True, "message": None},
            "audit_log": {"available": False, "message": "Journal d'audit indisponible."},
        }
    }
    assert feature_notice(state) == "Journal d'audit indisponible. Secret scanning indisponible."


@pytest.mark.parametrize(
    "state",
    [
        {"features": "x"},
        {"features": {"a": "x"}},
        {"features": {"a": {"available": "no", "message": "m"}}},
        {"features": {"a": {"available": False, "message": 42}}},
        {"features": {"a": {"available": False}}},
        {"features": {"a": {"available": False, "message": "m" * 5_000}}},
    ],
)
def test_malformed_state_gives_no_notice(state: dict[str, Any]) -> None:
    assert feature_notice(state) is None

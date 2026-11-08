"""R-BRUTEFORCE-SUCCESS : connexion réussie depuis une IP qui dépasse le seuil de brute force.

La règle lit le nombre d'échecs de la même IP sur les 5 minutes qui précèdent, fourni par le
Triage. La fenêtre, l'organisation et l'IP sont testées sur le vrai compteur Redis dans
`triage/test_bruteforce_success.py`.
"""

from agents_support import auth_failure, event
from clearsoc_agents.rules import (
    R_BRUTEFORCE,
    R_BRUTEFORCE_SUCCESS,
    R_SECRET_EXPOSED,
    RULES,
    Signals,
    bruteforce_success,
    classify,
)
from clearsoc_shared.enums import Severity


def _success(**fields: object) -> object:
    return auth_failure(status_id=1, severity_id=1, **fields)


def test_positive_success_after_eleven_failures_is_critical() -> None:
    result = classify(_success(), Signals(auth_failures_in_window=11))  # type: ignore[arg-type]
    assert result.severity == Severity.CRITICAL
    assert result.rule_ids == (R_BRUTEFORCE_SUCCESS,)


def test_negative_success_without_failures_is_info() -> None:
    assert classify(_success(), Signals()).severity == Severity.INFO  # type: ignore[arg-type]


def test_negative_a_failure_never_triggers_it() -> None:
    assert not bruteforce_success(auth_failure(), Signals(auth_failures_in_window=500))
    assert classify(auth_failure(), Signals(auth_failures_in_window=11)).rule_ids == (R_BRUTEFORCE,)


def test_negative_success_without_ip() -> None:
    ev = event(class_uid=3002, category_uid=3, activity_id=1, status_id=1, actor={"user": "root"})
    assert not bruteforce_success(ev, Signals(auth_failures_in_window=500))


def test_limit_ten_failures_are_not_enough() -> None:
    assert not bruteforce_success(_success(), Signals(auth_failures_in_window=10))  # type: ignore[arg-type]
    assert bruteforce_success(_success(), Signals(auth_failures_in_window=11))  # type: ignore[arg-type]


def test_it_comes_right_after_secret_exposed() -> None:
    assert [r.id for r in RULES][:2] == [R_SECRET_EXPOSED, R_BRUTEFORCE_SUCCESS]

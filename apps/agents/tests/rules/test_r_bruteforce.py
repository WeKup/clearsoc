"""R-BRUTEFORCE : plus de 10 échecs d'authentification depuis la même IP en 5 minutes.

La règle lit le compte fourni par le Triage ; la fenêtre glissante elle-même (bornes à la
milliseconde, par organisation) est testée sur le vrai compteur Redis, dans
`triage/test_bruteforce.py`.
"""

from agents_support import auth_failure, event
from clearsoc_agents.rules import (
    BRUTEFORCE_THRESHOLD,
    R_BRUTEFORCE,
    Signals,
    bruteforce,
    classify,
)
from clearsoc_shared.enums import Severity


def test_positive_eleven_failures() -> None:
    result = classify(auth_failure(), Signals(auth_failures_in_window=11))
    assert result.severity == Severity.WARNING
    assert result.rule_ids == (R_BRUTEFORCE,)


def test_negative_successful_logins_never_count() -> None:
    assert not bruteforce(auth_failure(status_id=1), Signals(auth_failures_in_window=500))


def test_negative_failure_without_ip() -> None:
    ev = event(class_uid=3002, category_uid=3, activity_id=1, status_id=2, actor={"user": "root"})
    assert not bruteforce(ev, Signals(auth_failures_in_window=500))


def test_limit_ten_is_not_more_than_ten() -> None:
    assert BRUTEFORCE_THRESHOLD == 10
    assert not bruteforce(auth_failure(), Signals(auth_failures_in_window=10))
    assert bruteforce(auth_failure(), Signals(auth_failures_in_window=11))


def test_limit_actor_ip_is_used_when_there_is_no_endpoint() -> None:
    ev = auth_failure(src_endpoint={"ip": None}, actor={"user": "root", "ip": "198.51.100.9"})
    assert bruteforce(ev, Signals(auth_failures_in_window=11))

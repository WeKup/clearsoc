"""R-SECRET-EXPOSED : finding de secret ou de credential exposé → critique."""

from agents_support import event, secret_finding
from clearsoc_agents.rules import R_SECRET_EXPOSED, Signals, classify, secret_exposed
from clearsoc_shared.enums import Severity


def test_positive_secret_finding_is_critical() -> None:
    result = classify(secret_finding())
    assert result.severity == Severity.CRITICAL
    assert result.primary_rule == R_SECRET_EXPOSED


def test_positive_even_when_the_source_says_low() -> None:
    # Un secret dans un dépôt privé reste critique (D-2) : la sévérité de la source n'y fait rien.
    assert classify(secret_finding(severity_id=1)).severity == Severity.CRITICAL


def test_negative_finding_without_the_secret_type() -> None:
    ev = secret_finding(finding={"types": ["misconfiguration"]})
    assert not secret_exposed(ev, Signals())


def test_limit_type_outside_a_finding_does_not_count() -> None:
    # Le type « secret-exposed » n'a de sens que sur un finding (catégorie 2).
    ev = event(class_uid=6003, category_uid=6, finding={"title": "x", "types": ["secret-exposed"]})
    assert not secret_exposed(ev, Signals())


def test_limit_type_is_matched_exactly() -> None:
    for near_miss in ("Secret-Exposed", "secret-exposed ", "secret", "exposed-secret"):
        assert not secret_exposed(secret_finding(finding={"types": [near_miss]}), Signals())

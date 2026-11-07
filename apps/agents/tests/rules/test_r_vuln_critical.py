"""R-VULN-CRITICAL : finding de vulnérabilité avec CVSS ≥ 9 → warning."""

from agents_support import event, vuln_finding
from clearsoc_agents.rules import R_VULN_CRITICAL, Signals, classify, vuln_critical
from clearsoc_shared.enums import Severity


def test_positive_cvss_9_8() -> None:
    result = classify(vuln_finding(9.8))
    assert result.severity == Severity.WARNING
    assert result.rule_ids == (R_VULN_CRITICAL,)


def test_negative_without_score() -> None:
    assert not vuln_critical(vuln_finding(None), Signals())


def test_negative_score_on_another_class() -> None:
    ev = event(class_uid=2004, category_uid=2, finding={"cvss_score": 9.8})
    assert not vuln_critical(ev, Signals())


def test_limit_exactly_9_matches_and_just_below_does_not() -> None:
    assert vuln_critical(vuln_finding(9.0), Signals())
    assert not vuln_critical(vuln_finding(8.9), Signals())
    assert vuln_critical(vuln_finding(10.0), Signals())

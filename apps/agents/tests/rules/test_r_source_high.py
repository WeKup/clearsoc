"""R-SOURCE-HIGH : sévérité fournie par la source ≥ High → critique, hors vulnérabilités."""

from agents_support import event, vuln_finding
from clearsoc_agents.rules import R_SOURCE_HIGH, Signals, classify, source_high
from clearsoc_shared.enums import Severity


def test_positive_high_detection_finding() -> None:
    ev = event(class_uid=2004, category_uid=2, severity_id=4, message="Appel API anormal")
    result = classify(ev)
    assert result.severity == Severity.CRITICAL
    assert result.rule_ids == (R_SOURCE_HIGH,)


def test_negative_vulnerability_findings_are_excluded() -> None:
    # Une vulnérabilité « critical » côté source est jugée sur son CVSS (D-2).
    assert not source_high(vuln_finding(5.0, severity_id=5), Signals())
    assert classify(vuln_finding(5.0, severity_id=5)).severity == Severity.INFO


def test_limit_medium_does_not_match_high_and_fatal_do() -> None:
    assert not source_high(event(severity_id=3), Signals())
    assert source_high(event(severity_id=4), Signals())
    assert source_high(event(severity_id=6), Signals())

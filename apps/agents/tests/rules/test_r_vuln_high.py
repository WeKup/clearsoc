"""R-VULN-HIGH : finding de vulnérabilité avec 7 ≤ CVSS < 9 → warning (D-2)."""

from agents_support import vuln_finding
from clearsoc_agents.rules import R_VULN_HIGH, Signals, classify, vuln_high
from clearsoc_shared.enums import Severity


def test_positive_cvss_8_8() -> None:
    # CVE-2023-4863 (libwebp), inc-4811 de la démo.
    result = classify(vuln_finding(8.8))
    assert result.severity == Severity.WARNING
    assert result.rule_ids == (R_VULN_HIGH,)


def test_negative_low_score_is_info() -> None:
    assert not vuln_high(vuln_finding(5.3), Signals())
    assert classify(vuln_finding(5.3)).severity == Severity.INFO


def test_limit_bounds() -> None:
    assert vuln_high(vuln_finding(7.0), Signals())
    assert not vuln_high(vuln_finding(6.9), Signals())
    assert vuln_high(vuln_finding(8.99), Signals())
    assert not vuln_high(vuln_finding(9.0), Signals())  # domaine de R-VULN-CRITICAL

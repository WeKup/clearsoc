"""R-PUBLIC-EXPOSURE : finding de configuration exposant une ressource à Internet → warning."""

from agents_support import event, exposure_finding
from clearsoc_agents.rules import (
    R_PUBLIC_EXPOSURE,
    R_SOURCE_HIGH,
    Signals,
    classify,
    public_exposure,
)
from clearsoc_shared.enums import Severity


def test_positive_public_bucket() -> None:
    result = classify(exposure_finding())
    assert result.severity == Severity.WARNING
    assert result.rule_ids == (R_PUBLIC_EXPOSURE,)


def test_negative_other_finding_type() -> None:
    ev = exposure_finding(finding={"types": ["misconfiguration"]})
    assert not public_exposure(ev, Signals())


def test_limit_outside_a_finding_does_not_count() -> None:
    ev = event(class_uid=4001, category_uid=4, finding={"types": ["public-exposure"]})
    assert not public_exposure(ev, Signals())


def test_limit_high_severity_from_the_source_wins() -> None:
    # Une exposition que la source juge elle-même élevée reste critique (R-SOURCE-HIGH d'abord).
    result = classify(exposure_finding(severity_id=4))
    assert result.severity == Severity.CRITICAL
    assert result.rule_ids == (R_SOURCE_HIGH, R_PUBLIC_EXPOSURE)

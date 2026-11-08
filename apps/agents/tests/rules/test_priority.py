"""Priorité des règles (D-2) et règle d'or : la source n'a aucune influence."""

import itertools

import pytest

from agents_support import auth_failure, event, exposure_finding, secret_finding, vuln_finding
from clearsoc_agents.rules import (
    R_BRUTEFORCE,
    R_BRUTEFORCE_SUCCESS,
    R_PUBLIC_EXPOSURE,
    R_SECRET_EXPOSED,
    R_SOURCE_HIGH,
    R_VULN_CRITICAL,
    R_VULN_HIGH,
    RULE_IDS,
    RULES,
    Signals,
    classify,
)
from clearsoc_shared.enums import Service, Severity
from clearsoc_shared.ocsf import OcsfEvent


def test_priority_order_is_the_one_decided() -> None:
    assert [r.id for r in RULES] == [
        R_SECRET_EXPOSED,
        R_BRUTEFORCE_SUCCESS,
        R_VULN_CRITICAL,
        R_VULN_HIGH,
        R_SOURCE_HIGH,
        R_PUBLIC_EXPOSURE,
        R_BRUTEFORCE,
    ]


def test_identifiers_are_stable_and_unique() -> None:
    assert len(RULE_IDS) == len(RULES)
    assert all(rule_id.startswith("R-") and rule_id.upper() == rule_id for rule_id in RULE_IDS)


def test_nothing_matched_is_info_with_no_reason() -> None:
    result = classify(event())
    assert result.severity == Severity.INFO
    assert result.rule_ids == ()
    assert result.primary_rule is None


def test_first_rule_wins_and_every_match_is_kept_in_order() -> None:
    # Secret exposé ET sévérité élevée : critique par R-SECRET-EXPOSED, les deux gardées.
    result = classify(secret_finding(severity_id=5))
    assert result.severity == Severity.CRITICAL
    assert result.rule_ids == (R_SECRET_EXPOSED, R_SOURCE_HIGH)


def test_high_severity_bruteforce_is_critical() -> None:
    result = classify(auth_failure(severity_id=4), Signals(auth_failures_in_window=20))
    assert result.severity == Severity.CRITICAL
    assert result.rule_ids == (R_SOURCE_HIGH, R_BRUTEFORCE)


def test_critical_vulnerability_from_the_source_is_judged_on_cvss() -> None:
    # I-7 : une vulnérabilité « critical » côté source, CVSS 9,8 → warning, une seule règle.
    result = classify(vuln_finding(9.8, severity_id=5))
    assert result.severity == Severity.WARNING
    assert result.rule_ids == (R_VULN_CRITICAL,)


SAMPLES: list[tuple[OcsfEvent, Signals]] = [
    (secret_finding(), Signals()),
    (vuln_finding(9.5), Signals()),
    (vuln_finding(7.5), Signals()),
    (event(class_uid=2004, category_uid=2, severity_id=5), Signals()),
    (exposure_finding(), Signals()),
    (auth_failure(), Signals(auth_failures_in_window=11)),
    (auth_failure(), Signals(auth_failures_in_window=3)),
    (event(), Signals()),
]


@pytest.mark.parametrize(
    ("sample", "service"), list(itertools.product(range(len(SAMPLES)), Service))
)
def test_classification_does_not_depend_on_the_source(sample: int, service: Service) -> None:
    """Règle d'or, vérifiée par le comportement : changer de service ne change rien."""
    ev, signals = SAMPLES[sample]
    metadata = ev.metadata.model_copy(update={"service": service, "product": None})
    assert classify(ev.model_copy(update={"metadata": metadata}), signals) == classify(ev, signals)


def test_rules_are_pure() -> None:
    """Même entrée, même sortie, autant de fois qu'on veut : aucune mémoire cachée."""
    for ev, signals in SAMPLES:
        assert len({classify(ev, signals) for _ in range(5)}) == 1

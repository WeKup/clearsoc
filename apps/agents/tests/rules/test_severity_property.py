"""Propriété de l'ordre des règles : la gagnante n'est jamais moins grave qu'une autre déclenchée.

L'ordre de D-2 fait passer R-VULN-CRITICAL (warning) avant R-SOURCE-HIGH (critique). Il n'est
sûr que parce que les deux ne peuvent pas déclencher ensemble (les vulnérabilités sont exclues
de R-SOURCE-HIGH). Ce test le vérifie sur des événements générés, combinaisons improbables
comprises. S'il échouait, la règle deviendrait « la sévérité maximale gagne ».
"""

from datetime import UTC, datetime
from typing import Any

from hypothesis import given, settings
from hypothesis import strategies as st

from clearsoc_agents.rules import RULES, Signals, classify
from clearsoc_shared.enums import Severity
from clearsoc_shared.ocsf import FindingType, OcsfClass, OcsfEvent, parse_ocsf

RANK = {Severity.INFO: 0, Severity.SAFE: 1, Severity.WARNING: 2, Severity.CRITICAL: 3}
RULE_SEVERITY = {rule.id: rule.severity for rule in RULES}

_CATEGORY = {cls: cls.value // 1000 for cls in OcsfClass}


@st.composite
def events(draw: st.DrawFn) -> OcsfEvent:
    class_uid = draw(st.sampled_from([*OcsfClass, 1234]))
    # La catégorie suit en général la classe, mais pas toujours : un connecteur peut se tromper.
    category = draw(st.one_of(st.just(_CATEGORY.get(class_uid, 0)), st.integers(0, 6)))
    data: dict[str, Any] = {
        "class_uid": int(class_uid),
        "category_uid": category,
        "activity_id": draw(st.integers(0, 99)),
        "severity_id": draw(st.integers(0, 6)),
        "time": datetime(2026, 11, 1, 3, 0, tzinfo=UTC).isoformat(),
        "message": "événement généré",
        "metadata": {"service": "webhook"},
    }
    status = draw(st.sampled_from([None, 0, 1, 2]))
    if status is not None:
        data["status_id"] = status
    if draw(st.booleans()):
        data["src_endpoint"] = {"ip": draw(st.sampled_from(["203.0.113.5", "2001:db8::1"]))}
    if draw(st.booleans()):
        finding: dict[str, Any] = {
            "types": draw(
                st.lists(
                    st.sampled_from([*(t.value for t in FindingType), "misconfiguration"]),
                    max_size=3,
                )
            )
        }
        cvss = draw(st.one_of(st.none(), st.floats(0, 10, allow_nan=False)))
        if cvss is not None:
            finding["cvss_score"] = cvss
        data["finding"] = finding
    return parse_ocsf(data)


@settings(max_examples=2_000, deadline=None)
@given(event=events(), failures=st.integers(0, 40))
def test_winning_rule_is_never_less_severe_than_another_triggered_rule(
    event: OcsfEvent, failures: int
) -> None:
    result = classify(event, Signals(auth_failures_in_window=failures))
    for rule_id in result.rule_ids:
        assert RANK[result.severity] >= RANK[RULE_SEVERITY[rule_id]], (result, rule_id)

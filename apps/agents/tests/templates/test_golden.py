"""Tests golden : le texte de chaque incident de chaque scénario, figé et relu.

Les instantanés sont dans `__snapshots__/test_golden.ambr`. Après une modification voulue d'un
template : `uv run pytest apps/agents/tests/templates/test_golden.py --snapshot-update`, puis
relire le diff (et `docs/phase1/preview-textes.md`, régénéré par `scripts.preview_texts`).

Le catalogue KEV utilisé est l'instantané du dépôt : le rafraîchir peut changer un golden
(une CVE ajoutée au catalogue devient « activement exploitée »), et c'est voulu.
"""

from typing import Any

import pytest
from syrupy.assertion import SnapshotAssertion

from scripts.scenarios import SCENARIOS, load_scenario
from scripts.scenarios.offline import OfflineIncident, replay


def _golden(item: OfflineIncident) -> dict[str, Any]:
    text = item.rendered.text
    return {
        "id": item.public_id,
        "severity": item.context.severity.value,
        "title": text.title,
        "source_title": item.context.trigger.title,
        "template": item.rendered.template,
        "rules": list(item.context.rule_ids),
        "alerts": item.context.alert_count,
        "summary": text.summary_json(),
        "reasoning": [
            f"[{basis}] {reason}"
            for basis, reason in zip(item.rendered.reason_basis, text.reasoning, strict=True)
        ],
        "playbook": [f"{s.title} — {s.description}" for s in text.playbook],
    }


@pytest.mark.parametrize("name", SCENARIOS)
def test_scenario_texts(name: str, snapshot: SnapshotAssertion) -> None:
    assert [_golden(item) for item in replay(load_scenario(name))] == snapshot

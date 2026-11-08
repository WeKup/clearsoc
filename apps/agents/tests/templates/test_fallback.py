"""Repli : un champ requis manque → `generic` ; un template qui échoue → `generic` → `minimal`."""

from datetime import timedelta

import pytest

from agents_support import T0
from clearsoc_agents.llm import templates
from clearsoc_agents.llm.context import AlertFacts
from clearsoc_agents.llm.templates import GENERIC, SPECIALIZED, choose, render_text
from clearsoc_agents.rules import R_BRUTEFORCE
from clearsoc_shared.enums import Severity
from templates_support import (
    alert_of,
    exfiltration_event,
    exposure_event,
    facts_of,
    failure_event,
    secret_event,
    usage_event,
    vuln_event,
)


def test_each_specialized_template_is_chosen_when_complete() -> None:
    cases = {
        "exposed_secret": facts_of(alert_of(secret_event())),
        "vuln_critical": facts_of(alert_of(vuln_event())),
        "mass_download": facts_of(alert_of(exfiltration_event())),
        "suspicious_login": facts_of(alert_of(usage_event())),
        "public_exposure": facts_of(alert_of(exposure_event())),
        "ssh_bruteforce": facts_of(alert_of(failure_event(), failures=40)),
    }
    assert {name: choose(f).name for name, f in cases.items()} == {n: n for n in cases}
    assert {t.name for t in SPECIALIZED} == set(cases)


def _no_ip_bruteforce() -> AlertFacts:
    """Alerte de brute force dont l'événement a été purgé et sans IP : cas dégénéré."""
    return AlertFacts(
        title="Échecs d'authentification répétés depuis la même adresse IP",
        severity=Severity.WARNING,
        rule_ids=(R_BRUTEFORCE,),
        occurred_at=T0,
        last_occurred_at=T0 + timedelta(minutes=4),
        event_count=40,
        source_ip=None,
        source_name="prod-eu-west-3",
        event=None,
    )


MISSING = {
    "exposed_secret sans emplacement": alert_of(
        secret_event(resource=None, finding={"file_path": None})
    ),
    "vuln_critical sans CVE": alert_of(vuln_event(finding={"cve_uids": []})),
    "vuln_critical sans composant": alert_of(vuln_event(resource=None, finding={"package": None})),
    "mass_download sans ressource": alert_of(exfiltration_event(resource=None)),
    "mass_download sans auteur": alert_of(exfiltration_event(actor=None, src_endpoint=None)),
    "suspicious_login sans adresse": alert_of(
        failure_event(status_id=1, severity_id=4, src_endpoint=None)
    ),
    "public_exposure sans ressource": alert_of(exposure_event(resource=None)),
    "ssh_bruteforce sans adresse": _no_ip_bruteforce(),
}


@pytest.mark.parametrize("case", sorted(MISSING))
def test_a_missing_required_field_gives_generic(case: str) -> None:
    facts = facts_of(MISSING[case])
    template = next((t for t in SPECIALIZED if t.applies(facts)), None)
    if template is not None:  # le template s'applique, mais il lui manque un champ requis
        assert template.missing(facts)
    assert choose(facts) is GENERIC
    rendered = render_text(facts)
    assert rendered.template == "generic"
    assert len(rendered.text.reasoning) >= 2


def test_a_failing_template_falls_back_to_generic(monkeypatch: pytest.MonkeyPatch) -> None:
    facts = facts_of(alert_of(secret_event()))
    broken = choose(facts)

    def explode(_: object) -> object:
        raise KeyError("défaut de template")

    patched = type(broken)(broken.name, broken.required, broken.applies, explode)  # type: ignore[arg-type]
    monkeypatch.setattr(
        templates, "SPECIALIZED", tuple(patched if t is broken else t for t in SPECIALIZED)
    )
    assert render_text(facts).template == "generic"


def test_a_failing_generic_falls_back_to_fixed_sentences(monkeypatch: pytest.MonkeyPatch) -> None:
    def explode(_: object) -> object:
        raise ValueError("défaut de template")

    broken = templates.Template("generic", {}, lambda f: True, explode)  # type: ignore[arg-type]
    monkeypatch.setattr(templates, "GENERIC", broken)
    monkeypatch.setattr(templates, "SPECIALIZED", ())
    rendered = render_text(facts_of(alert_of(secret_event())))
    assert rendered.template == "minimal"
    assert len(rendered.text.playbook) == 4


def test_a_purged_event_still_gives_a_text() -> None:
    """Événement purgé (7 jours) : l'alerte seule suffit à un texte `generic`."""
    alert = alert_of(usage_event()).model_copy(update={"event": None})
    rendered = render_text(facts_of(alert))
    assert rendered.template == "generic"
    assert "198.51.100.23" in rendered.text.summary.happened

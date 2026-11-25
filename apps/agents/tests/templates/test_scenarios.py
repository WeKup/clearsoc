"""Scénarios de démo (`scripts/scenarios/`) : données valides, sûres, et résultats attendus."""

import ipaddress
from collections import Counter

import pytest

from clearsoc_agents.llm.context import IncidentContext
from scripts.preview_texts import render
from scripts.scenarios import SCENARIOS, all_scenarios, load_scenario
from scripts.scenarios.offline import replay

DOCUMENTATION = [
    ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
]


def test_every_scenario_loads_as_valid_ocsf() -> None:
    scenarios = all_scenarios()
    assert [s.name for s in scenarios] == list(SCENARIOS)
    assert all(s.events for s in scenarios)


def test_scenarios_only_use_documentation_addresses() -> None:
    """RFC 5737 : aucun scénario ne vise une vraie machine."""
    for scenario in all_scenarios():
        for item in scenario.events:
            for endpoint in (item.event.src_endpoint, item.event.actor):
                if endpoint is not None and endpoint.ip is not None:
                    address = ipaddress.ip_address(endpoint.ip)
                    assert any(address in n for n in DOCUMENTATION), (scenario.name, endpoint.ip)


def test_repeat_gives_distinct_original_ids_and_spaced_times() -> None:
    events = [i.event for i in load_scenario("ssh-bruteforce").events]
    ids = [e.metadata.original_event_id for e in events]
    assert len(ids) == len(set(ids)) == 413
    assert (events[1].time - events[0].time).total_seconds() == 2.5


def _severities(incidents: list[IncidentContext]) -> Counter[str]:
    return Counter(i.severity.value for i in incidents)


def test_night_gives_two_critical_and_five_warnings() -> None:
    incidents = [i.context for i in replay(load_scenario("night"))]
    assert _severities(incidents) == {"critical": 2, "warning": 5}


def test_night_leaves_two_sources_without_incident() -> None:
    """« RAS sur 2 sources » (D-6) : staging et Grafana n'ont que des informations."""
    scenario = load_scenario("night")
    touched = {a.source_name for i in replay(scenario) for a in i.context.alerts}
    assert {s.name for s in scenario.sources.values()} - touched == {
        "staging-eu-west-1",
        "grafana-alerts",
    }


def test_quiet_gives_no_incident() -> None:
    assert replay(load_scenario("quiet")) == []


@pytest.mark.parametrize(
    ("name", "templates"),
    [
        ("ssh-bruteforce", ["ssh_bruteforce"]),
        ("exposed-key", ["exposed_secret"]),
        ("hostile", ["exposed_secret"]),
        ("mass-download", ["mass_download"]),
        ("cve-critical", ["vuln_critical"]),
        (
            "night",
            [
                "vuln_critical",
                "public_exposure",
                "ssh_bruteforce",
                "public_exposure",
                "vuln_critical",
                "ssh_bruteforce",
                "exposed_secret",
            ],
        ),
    ],
)
def test_each_scenario_uses_the_expected_templates(name: str, templates: list[str]) -> None:
    assert [i.rendered.template for i in replay(load_scenario(name))] == templates


def test_brute_force_then_success_is_one_critical_incident() -> None:
    [item] = replay(load_scenario("ssh-bruteforce"))
    assert item.context.severity.value == "critical"
    assert item.context.rule_ids == ("R-BRUTEFORCE-SUCCESS", "R-BRUTEFORCE")
    assert "Une connexion a ensuite réussi" in item.rendered.text.summary.happened
    assert item.rendered.reason_basis[0] == "R-BRUTEFORCE-SUCCESS"
    # Un seul point explique à la fois le lien et le niveau.
    assert item.rendered.text.reasoning[0].endswith("d'où le niveau Critique.")
    assert sum("niveau Critique" in r for r in item.rendered.text.reasoning) == 1


def test_exposed_key_then_used_is_one_critical_incident() -> None:
    """Corrélation sur l'empreinte de la clé : le secret et son usage forment UN incident."""
    [item] = replay(load_scenario("exposed-key"))
    assert item.context.severity.value == "critical"
    assert item.context.alert_count == 2
    assert {a.source_name for a in item.context.alerts} == {"acme-corp", "prod-eu-west-3"}
    happened = item.rendered.text.summary.happened
    assert "Sept minutes plus tard, elle a été utilisée par le compte deploy-bot" in happened
    assert "fact:credential" in item.rendered.reason_basis


def test_preview_covers_every_scenario_and_incident() -> None:
    content = render()
    for name in SCENARIOS:
        assert f"## Scénario `{name}`" in content
    assert content.count("### inc-") == sum(len(replay(s)) for s in all_scenarios())
    assert "AKIAIOSFODNN7EXAMPLE" not in content


@pytest.mark.parametrize("name", SCENARIOS)
def test_incident_numbers_follow_the_detection_order(name: str) -> None:
    """Numéro croissant ⇒ date de détection (alerte déclencheuse) croissante."""
    items = replay(load_scenario(name))
    detected = [i.context.trigger.occurred_at for i in items]
    assert [i.public_id for i in items] == [f"inc-{1000 + n}" for n in range(len(items))]
    assert detected == sorted(detected)


def test_scenario_events_are_loaded_in_time_order() -> None:
    for scenario in all_scenarios():
        times = [e.event.time for e in scenario.events]
        assert times == sorted(times), scenario.name


@pytest.mark.parametrize("name", ["exposed-key", "night"])
def test_key_usage_delay_is_rounded_like_every_duration(name: str) -> None:
    """Délai entre l'exposition et le premier usage, arrondi à la minute la plus proche.
    exposed-key : usage (ListBuckets) à 03:47:52, soit 6 min 47 s → « Sept minutes ».
    night : pas de ListBuckets, premier usage = la lecture massive de 03:49:10 → « Huit »."""
    [item] = [i for i in replay(load_scenario(name)) if i.rendered.template == "exposed_secret"]
    expected = {"exposed-key": "Sept minutes plus tard", "night": "Huit minutes plus tard"}
    assert expected[name] in item.rendered.text.summary.happened

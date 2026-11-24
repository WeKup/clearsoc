"""Décision 3.3 : le pays sert UNIQUEMENT à l'affichage (carte, textes d'incident).

Il ne change jamais la sévérité, ni le déclenchement d'une règle. Deux garanties :
- comportementale : les mêmes événements, avec des pays différents (ou aucun), reçoivent la
  même classification ;
- structurelle : les modules qui décident (règles, Triage, corrélation) ne lisent aucun champ
  géographique et n'importent ni la géolocalisation ni les attaques.
"""

import ast
from pathlib import Path
from typing import Any

import pytest

from agents_support import auth_failure, event, exposure_finding, secret_finding, vuln_finding
from clearsoc_agents.rules import Signals, classify
from clearsoc_shared.ocsf import OcsfEvent

AGENTS = Path(__file__).resolve().parents[2] / "clearsoc_agents"

GEOS: list[dict[str, Any] | None] = [
    None,
    {"country_code": "FR", "country_name": "France", "lat": 48.86, "lon": 2.35},
    {"country_code": "KP", "country_name": "Corée du Nord", "lat": 39.0, "lon": 125.7},
    {"country_code": "RU", "country_name": "Russie", "lat": 55.75, "lon": 37.6},
]


def _with_geo(ev: OcsfEvent, geo: dict[str, Any] | None) -> OcsfEvent:
    data = ev.model_dump(mode="json", exclude_none=True)
    endpoint = {**data.get("src_endpoint", {}), "ip": "185.220.101.34"}
    if geo is not None:
        endpoint["geo"] = geo
    data["src_endpoint"] = endpoint
    return OcsfEvent.model_validate(data)


SAMPLES = {
    "echec-auth": auth_failure(),
    "secret": secret_finding(),
    "vulnerabilite": vuln_finding(9.8),
    "exposition": exposure_finding(),
    "neutre": event(),
}


@pytest.mark.parametrize("name", sorted(SAMPLES))
def test_the_same_event_is_classified_the_same_whatever_the_country(name: str) -> None:
    results = {
        (r.severity, r.rule_ids)
        for geo in GEOS
        for r in [classify(_with_geo(SAMPLES[name], geo), Signals())]
    }
    assert len(results) == 1


def test_the_bruteforce_threshold_ignores_the_country() -> None:
    signals = Signals(auth_failures_in_window=12)
    results = {
        (r.severity, r.rule_ids)
        for geo in GEOS
        for r in [classify(_with_geo(auth_failure(), geo), signals)]
    }
    assert len(results) == 1


# --- Structure ------------------------------------------------------------------------

DECIDING_MODULES = ("rules.py", "triage.py", "correlation.py")
GEO_FIELDS = {"geo", "country_code", "country_name", "lat", "lon", "GeoLocation", "GeoPoint"}
GEO_MODULES = ("clearsoc_agents.geoip", "clearsoc_agents.attacks")


def geo_references(source: str) -> list[str]:
    found = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Attribute) and node.attr in GEO_FIELDS:
            found.append(node.attr)
        elif isinstance(node, ast.Name) and node.id in GEO_FIELDS | {"geolocate", "Geolocator"}:
            found.append(node.id)
        elif isinstance(node, ast.ImportFrom) and node.module in GEO_MODULES:
            found.append(node.module)
        elif isinstance(node, ast.Import):
            found += [a.name for a in node.names if a.name in GEO_MODULES]
    return found


def test_the_geo_detector_finds_what_it_looks_for() -> None:
    assert geo_references("x = event.src_endpoint.geo") == ["geo"]
    assert {"geo", "country_code"} <= set(geo_references("if geo.country_code == 'KP': pass"))
    assert geo_references("from clearsoc_agents.attacks import origin_from_event") == [
        "clearsoc_agents.attacks"
    ]
    assert geo_references("severity = alert.severity") == []


@pytest.mark.parametrize("module", DECIDING_MODULES)
def test_modules_that_decide_never_read_geography(module: str) -> None:
    path = AGENTS / module
    assert path.exists(), module
    assert geo_references(path.read_text(encoding="utf-8")) == []


def test_the_analyst_only_uses_geography_to_place_and_display() -> None:
    """Dans l'Analyst, la géographie n'apparaît que dans les fonctions de localisation ; ni la
    sévérité de l'incident, ni la corrélation, ni la création ne la lisent."""
    allowed = {"__init__", "_record_attack", "_localize"}
    tree = ast.parse((AGENTS / "analyst.py").read_text(encoding="utf-8"))
    offenders = []
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and node.name not in allowed:
            refs = geo_references(ast.unparse(node))
            if refs:
                offenders.append((node.name, refs))
    assert offenders == []


def test_the_severity_of_an_incident_is_never_assigned_from_a_geographic_value() -> None:
    tree = ast.parse((AGENTS / "analyst.py").read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Attribute) and t.attr == "severity" for t in node.targets
        ):
            assert geo_references(ast.unparse(node.value)) == []

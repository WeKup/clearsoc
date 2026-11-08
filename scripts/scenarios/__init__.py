"""Scénarios de démo : des événements OCSF, partagés par `preview_texts` et le simulateur (3.4).

Un scénario est un fichier JSON de ce dossier (`night.json`…) :

- `sources` : les sources de démo qu'il utilise (service, nom, compte, région), par clé ;
- `events` : des événements **déjà normalisés en OCSF**. Au chargement, ils sont triés par
  heure (tri stable) : c'est l'ordre d'ingestion, et donc l'ordre des numéros d'incident. Un
  événement peut porter `repeat` (`count`, `every_seconds`, `vary`) pour décrire une rafale
  sans recopier 412 fois le même objet : l'expansion est déterministe, chaque copie reçoit un
  `original_event_id` distinct (suffixe `-0001`…) et une heure décalée ;
- `anchor` : la fin de la nuit simulée. Les heures sont absolues ; le simulateur les décale pour
  que `anchor` tombe sur « ce matin ».

Les IP sont prises dans les blocs de documentation (RFC 5737) et la géolocalisation est fournie
dans `src_endpoint.geo` : aucun scénario ne vise une vraie machine.
"""

import copy
import json
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from clearsoc_shared.ocsf import OcsfEvent, parse_ocsf

SCENARIO_DIR = Path(__file__).parent
SCENARIOS = ("night", "quiet", "ssh-bruteforce", "exposed-key", "mass-download", "cve-critical")


@dataclass(frozen=True)
class ScenarioSource:
    key: str
    service: str
    name: str
    account: str
    region: str | None


@dataclass(frozen=True)
class ScenarioEvent:
    source: ScenarioSource
    event: OcsfEvent


@dataclass(frozen=True)
class Scenario:
    name: str
    description: str
    anchor: datetime
    sources: dict[str, ScenarioSource]
    events: list[ScenarioEvent]


def _set_path(data: dict[str, Any], dotted: str, value: object) -> None:
    *parents, leaf = dotted.split(".")
    for part in parents:
        data = data.setdefault(part, {})
    data[leaf] = value


def _expand(item: dict[str, Any]) -> list[dict[str, Any]]:
    event = item["event"]
    repeat = item.get("repeat")
    if repeat is None:
        return [event]
    count = int(repeat["count"])
    every = timedelta(seconds=float(repeat["every_seconds"]))
    start = datetime.fromisoformat(event["time"])
    base_id = event["metadata"]["original_event_id"]
    copies = []
    for index in range(count):
        copy_ = copy.deepcopy(event)
        copy_["time"] = (start + index * every).isoformat()
        copy_["metadata"]["original_event_id"] = f"{base_id}-{index + 1:04d}"
        for path, values in repeat.get("vary", {}).items():
            _set_path(copy_, path, values[index % len(values)])
        copies.append(copy_)
    return copies


def load_scenario(name: str) -> Scenario:
    if name not in SCENARIOS:
        raise ValueError(f"scénario inconnu : {name} (possibles : {', '.join(SCENARIOS)})")
    data = json.loads((SCENARIO_DIR / f"{name}.json").read_text(encoding="utf-8"))
    sources = {
        key: ScenarioSource(
            key=key,
            service=value["service"],
            name=value["name"],
            account=value["account"],
            region=value.get("region"),
        )
        for key, value in data["sources"].items()
    }
    events = sorted(
        (
            ScenarioEvent(sources[item["source"]], parse_ocsf(raw))
            for item in data["events"]
            for raw in _expand(item)
        ),
        key=lambda e: e.event.time,
    )
    return Scenario(
        name=data["name"],
        description=data["description"],
        anchor=datetime.fromisoformat(data["anchor"]),
        sources=sources,
        events=events,
    )


def all_scenarios() -> list[Scenario]:
    return [load_scenario(name) for name in SCENARIOS]

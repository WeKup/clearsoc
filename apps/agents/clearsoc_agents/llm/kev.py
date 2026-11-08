"""Catalogue CISA KEV : instantané local, versionné dans le dépôt (`data/cisa_kev.json`).

Aucun appel réseau : l'instantané est lu une fois, au premier usage. Il se rafraîchit à la main
avec `uv run python -m scripts.refresh_kev`.

Un template n'écrit « activement exploitée » (ou une formulation équivalente) que si la CVE
figure dans cet instantané. Il donne alors la date d'ajout au catalogue ; sinon, il dit
qu'elle n'y figure pas, à la date de l'instantané, sans rien affirmer de plus.
"""

import json
import re
from dataclasses import dataclass
from datetime import UTC, date, datetime
from functools import cache
from pathlib import Path

SNAPSHOT_PATH = Path(__file__).parent / "data" / "cisa_kev.json"
_CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$")


@dataclass(frozen=True)
class KevEntry:
    cve: str
    date_added: date
    ransomware: bool


@dataclass(frozen=True)
class KevCatalog:
    version: str
    released: datetime
    entries: dict[str, KevEntry]

    def get(self, cve: str) -> KevEntry | None:
        return self.entries.get(cve)


@cache
def load_kev(path: Path = SNAPSHOT_PATH) -> KevCatalog:
    data = json.loads(path.read_text(encoding="utf-8"))
    entries = {}
    for item in data["vulnerabilities"]:
        cve = item["cveID"]
        if not _CVE.match(cve):
            raise ValueError("instantané KEV invalide")
        entries[cve] = KevEntry(
            cve, date.fromisoformat(item["dateAdded"]), bool(item["ransomware"])
        )
    released = datetime.fromisoformat(data["dateReleased"].replace("Z", "+00:00")).astimezone(UTC)
    return KevCatalog(version=str(data["catalogVersion"]), released=released, entries=entries)

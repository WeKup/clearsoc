"""Rafraîchir l'instantané local du catalogue CISA KEV (vulnérabilités activement exploitées).

    uv run python -m scripts.refresh_kev            # télécharge et réécrit l'instantané
    uv run python -m scripts.refresh_kev --check    # dit seulement si l'instantané est à jour

C'est le SEUL appel réseau de la fonctionnalité, vers l'URL officielle de la CISA écrite en
dur, et il est lancé à la main. Les agents lisent l'instantané versionné dans le dépôt
(`apps/agents/clearsoc_agents/llm/data/cisa_kev.json`) et ne font jamais d'appel réseau.

L'instantané est réduit aux champs utiles aux templates (identifiant CVE, date d'ajout,
usage connu par des rançongiciels), ce qui le garde sous la limite de taille du pre-commit.
Le contenu téléchargé est validé avant d'être écrit : un document inattendu ne remplace pas
l'instantané existant.
"""

import argparse
import json
import re
import sys
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
SNAPSHOT = (
    Path(__file__).resolve().parents[1] / "apps/agents/clearsoc_agents/llm/data/cisa_kev.json"
)
MAX_BYTES = 20 * 1024 * 1024
TIMEOUT_SECONDS = 30

_CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def download() -> dict[str, Any]:
    request = urllib.request.Request(KEV_URL, headers={"User-Agent": "clearsoc-refresh-kev"})
    with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:  # noqa: S310
        raw = response.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise SystemExit("Catalogue KEV anormalement gros : instantané inchangé.")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise SystemExit("Catalogue KEV inattendu : instantané inchangé.")
    return data


def reduce(data: dict[str, Any]) -> dict[str, Any]:
    """Les champs utiles, validés un par un. Lève SystemExit si le format a changé."""
    version = data.get("catalogVersion")
    released = data.get("dateReleased")
    entries = data.get("vulnerabilities")
    if (
        not isinstance(version, str)
        or not isinstance(released, str)
        or not isinstance(entries, list)
    ):
        raise SystemExit("Format du catalogue KEV inconnu : instantané inchangé.")
    vulnerabilities = []
    for entry in entries:
        cve = entry.get("cveID") if isinstance(entry, dict) else None
        added = entry.get("dateAdded") if isinstance(entry, dict) else None
        if not (
            isinstance(cve, str)
            and _CVE.match(cve)
            and isinstance(added, str)
            and _DATE.match(added)
        ):
            raise SystemExit("Entrée KEV invalide : instantané inchangé.")
        vulnerabilities.append(
            {
                "cveID": cve,
                "dateAdded": added,
                "ransomware": entry.get("knownRansomwareCampaignUse") == "Known",
            }
        )
    if len(vulnerabilities) < 1000:
        raise SystemExit("Catalogue KEV incomplet : instantané inchangé.")
    vulnerabilities.sort(key=lambda v: v["cveID"])
    return {
        "source": KEV_URL,
        "catalogVersion": version,
        "dateReleased": released,
        "retrievedAt": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "count": len(vulnerabilities),
        "vulnerabilities": vulnerabilities,
    }


def write(snapshot: dict[str, Any]) -> None:
    lines = [json.dumps({k: v for k, v in snapshot.items() if k != "vulnerabilities"})[:-1]]
    body = ",\n".join(json.dumps(v, separators=(",", ":")) for v in snapshot["vulnerabilities"])
    SNAPSHOT.parent.mkdir(parents=True, exist_ok=True)
    SNAPSHOT.write_text(
        lines[0] + ', "vulnerabilities": [\n' + body + "\n]}\n", encoding="utf-8", newline="\n"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="comparer sans rien écrire")
    args = parser.parse_args(argv)
    fresh = reduce(download())
    current: dict[str, Any] = {}
    if SNAPSHOT.exists():
        current = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
    if args.check:
        same = current.get("catalogVersion") == fresh["catalogVersion"]
        print(
            f"Instantané : {current.get('catalogVersion', 'absent')} · "
            f"CISA : {fresh['catalogVersion']} · {'à jour' if same else 'à rafraîchir'}"
        )
        return 0 if same else 1
    write(fresh)
    print(f"Instantané KEV écrit : version {fresh['catalogVersion']}, {fresh['count']} CVE.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

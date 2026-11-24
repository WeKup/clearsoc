"""Installer ou rafraîchir la base de géolocalisation DB-IP Lite (City, format mmdb).

    uv run python -m scripts.refresh_geoip                     # télécharge, vérifie, installe
    uv run python -m scripts.refresh_geoip --target /srv/geo/city.mmdb

C'est le SEUL appel réseau de la fonctionnalité. Il télécharge le fichier mensuel public depuis
l'hôte officiel écrit en dur ci-dessous, à la main, hors du chemin des requêtes : aucune adresse
IP de client n'est jamais envoyée à un service externe (les agents ne lisent que le fichier
local). Les agents chargent la base au démarrage : les REDÉMARRER après une mise à jour.

Le fichier téléchargé n'est pas cru sur parole : taille bornée (compressée et décompressée),
type « City », lecture d'une adresse connue avec le même décodeur que les agents. Il est écrit
dans un fichier temporaire puis substitué d'un coup : un échec laisse la base actuelle intacte.

Licence : DB-IP Lite, CC BY 4.0. L'attribution « IP Geolocation by DB-IP » (https://db-ip.com)
est enregistrée à côté de la base (`dbip-city-lite.json`) et reprise par `docs/NOTICE.md`.
"""

import argparse
import json
import os
import shutil
import sys
import tempfile
import urllib.error
import urllib.request
import zlib
from datetime import UTC, date, datetime
from pathlib import Path
from typing import IO, Any, Protocol

import maxminddb

from clearsoc_agents.geoip import GeoIpDatabase, GeoIpUnavailableError

URL_TEMPLATE = "https://download.db-ip.com/free/dbip-city-lite-{year}-{month:02d}.mmdb.gz"
DEFAULT_TARGET = Path(__file__).resolve().parents[1] / "data/geoip/dbip-city-lite.mmdb"
MAX_DOWNLOAD_BYTES = 200 * 1024 * 1024
MAX_DATABASE_BYTES = 600 * 1024 * 1024
TIMEOUT_SECONDS = 60
CHUNK = 1024 * 1024
# Adresse publique connue : la base doit la localiser (contrôle de format, pas de géopolitique).
PROBE_ADDRESS = "8.8.8.8"

LICENSE = "CC BY 4.0"
ATTRIBUTION = "IP Geolocation by DB-IP"
ATTRIBUTION_URL = "https://db-ip.com"


class _Readable(Protocol):
    def read(self, size: int = -1, /) -> bytes: ...


def candidate_urls(today: date) -> list[str]:
    """Le fichier du mois, puis celui du mois précédent (publié en début de mois seulement)."""
    previous_year, previous_month = (
        (today.year, today.month - 1)
        if today.month > 1
        else (
            today.year - 1,
            12,
        )
    )
    return [
        URL_TEMPLATE.format(year=today.year, month=today.month),
        URL_TEMPLATE.format(year=previous_year, month=previous_month),
    ]


def gunzip_bounded(source: _Readable, destination: Path, *, max_bytes: int) -> int:
    """Décompresse `source` dans `destination`, sans jamais dépasser `max_bytes` (bombe gzip)."""
    inflater = zlib.decompressobj(wbits=zlib.MAX_WBITS | 16)
    written = 0
    pending = b""
    with destination.open("wb") as out:
        while True:
            if not pending:
                pending = source.read(CHUNK)
                if not pending:
                    break
            data = inflater.decompress(pending, CHUNK)
            pending = inflater.unconsumed_tail
            written += len(data)
            if written > max_bytes:
                raise SystemExit("Base décompressée anormalement grosse : base inchangée.")
            out.write(data)
        while data := inflater.decompress(b"", CHUNK):
            written += len(data)
            if written > max_bytes:
                raise SystemExit("Base décompressée anormalement grosse : base inchangée.")
            out.write(data)
    if not inflater.eof:
        raise SystemExit("Archive tronquée : base inchangée.")
    return written


def fetch(url: str, destination: Path) -> int:
    """Télécharge `url` (HTTPS, hôte officiel) et écrit la base décompressée."""
    request = urllib.request.Request(url, headers={"User-Agent": "clearsoc-refresh-geoip"})  # noqa: S310
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:  # noqa: S310
            length = response.headers.get("Content-Length")
            if length is not None and length.isdigit() and int(length) > MAX_DOWNLOAD_BYTES:
                raise SystemExit("Téléchargement anormalement gros : base inchangée.")
            bounded = _Bounded(response, MAX_DOWNLOAD_BYTES)
            return gunzip_bounded(bounded, destination, max_bytes=MAX_DATABASE_BYTES)
    except (urllib.error.URLError, OSError, zlib.error) as exc:
        raise SystemExit(f"Téléchargement impossible ({type(exc).__name__}).") from None


class _Bounded:
    """Lecture limitée : au-delà de `limit` octets compressés, on s'arrête."""

    def __init__(self, source: IO[bytes], limit: int) -> None:
        self._source = source
        self._left = limit

    def read(self, size: int = -1) -> bytes:
        size = self._left + 1 if size < 0 else min(size, self._left + 1)
        data = self._source.read(size)
        self._left -= len(data)
        if self._left < 0:
            raise SystemExit("Téléchargement anormalement gros : base inchangée.")
        return data


def validate(path: Path) -> dict[str, Any]:
    """Refuse tout fichier qui n'est pas une base City lisible par les agents."""
    try:
        database = GeoIpDatabase.open(path)
    except GeoIpUnavailableError as exc:
        raise SystemExit(f"Base refusée ({exc}) : base inchangée.") from None
    try:
        metadata = database.metadata()
        if metadata.ip_version != 6 or metadata.node_count < 1:
            raise SystemExit("Base refusée (structure inattendue) : base inchangée.")
        if database.lookup(PROBE_ADDRESS) is None:
            raise SystemExit("Base refusée (adresse connue non localisée) : base inchangée.")
        return {
            "database_type": metadata.database_type,
            "build_epoch": metadata.build_epoch,
            "node_count": metadata.node_count,
        }
    except maxminddb.InvalidDatabaseError:
        raise SystemExit("Base refusée (illisible) : base inchangée.") from None
    finally:
        database.close()


def install(fresh: Path, target: Path, *, source_url: str) -> None:
    """Substitue la base d'un coup et écrit la mention de licence à côté."""
    target.parent.mkdir(parents=True, exist_ok=True)
    staging = target.with_name(target.name + ".new")
    shutil.copyfile(fresh, staging)
    try:
        os.replace(staging, target)
    except OSError:
        staging.unlink(missing_ok=True)
        raise SystemExit(
            "Remplacement impossible (base utilisée ? arrêter les agents) : base inchangée."
        ) from None
    notice = {
        "source": source_url,
        "license": LICENSE,
        "attribution": ATTRIBUTION,
        "attribution_url": ATTRIBUTION_URL,
        "retrievedAt": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    target.with_suffix(".json").write_text(
        json.dumps(notice, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--target", type=Path, default=DEFAULT_TARGET, help="fichier à écrire")
    args = parser.parse_args(argv)
    last_error = "aucune adresse essayée"
    with tempfile.TemporaryDirectory(prefix="clearsoc-geoip-") as scratch:
        downloaded = Path(scratch) / "city.mmdb"
        for url in candidate_urls(datetime.now(UTC).date()):
            try:
                size = fetch(url, downloaded)
            except SystemExit as exc:
                last_error = str(exc)
                continue
            meta = validate(downloaded)
            install(downloaded, args.target, source_url=url)
            print(
                f"Base installée : {args.target} ({size // (1024 * 1024)} Mo, "
                f"{meta['database_type']}). Redémarrer les agents."
            )
            print(f"Licence {LICENSE} : afficher « {ATTRIBUTION} » ({ATTRIBUTION_URL}).")
            return 0
    raise SystemExit(f"{last_error} Base inchangée.")


if __name__ == "__main__":
    sys.exit(main())

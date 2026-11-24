"""Géolocalisation locale des adresses IP : base DB-IP Lite (mmdb), lue en mémoire projetée.

- **Aucun appel réseau, jamais** : les adresses IP des clients ne quittent pas ClearSOC. La base
  est mise à jour par `scripts/refresh_geoip.py`, à la main, hors du chemin des requêtes.
- **Chargement unique** : la base est ouverte une fois au démarrage, en `MODE_MMAP` (le système
  ne charge que les pages lues ; pas de copie des ~130 Mo dans le tas). Une lecture touche
  quelques pages et ne dépend pas de la taille de la base.
- **Aucun pays pour une adresse non publique** : privée, bouclage, lien local, CGNAT,
  multicast, documentation (RFC 5737). La base n'est même pas interrogée.
- **Données non fiables** : le code pays est validé (`^[A-Z]{2}$`), les coordonnées sont des
  nombres finis dans leurs bornes, les noms sont nettoyés et bornés. Un enregistrement douteux
  donne « pas de position », jamais une valeur approximative.
- **Absente ou illisible** : le produit fonctionne, les attaques n'ont simplement pas de
  position (un avertissement dit comment installer la base).

Licence : DB-IP Lite est publiée sous CC BY 4.0. L'attribution « IP Geolocation by DB-IP »
(lien https://db-ip.com) est exigée là où les résultats sont affichés : voir `docs/NOTICE.md`.
"""

import ipaddress
import logging
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any, Self

import maxminddb

from clearsoc_agents.attacks import Geolocator, GeoPoint, is_mappable_ip, no_geolocation
from clearsoc_agents.text import bounded

log = logging.getLogger("clearsoc.agents.geoip")

COUNTRY_NAME_MAX = 40
_COUNTRY_CODE = re.compile(r"^[A-Z]{2}$")
_NAME_LANGUAGES = ("fr", "en")
_HOW_TO_INSTALL = "Installer la base : uv run python -m scripts.refresh_geoip"


class GeoIpUnavailableError(Exception):
    """La base n'a pas pu être ouverte (absente, illisible ou d'un autre type)."""


def _coordinate(value: object, limit: float) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    number = float(value)
    # `abs(nan) <= limit` est faux : un NaN ou un infini est refusé par la même comparaison.
    return number if abs(number) <= limit else None


def _country_name(country: dict[str, Any], code: str) -> str:
    names = country.get("names")
    if isinstance(names, dict):
        for language in _NAME_LANGUAGES:
            name = names.get(language)
            if isinstance(name, str):
                cleaned = bounded(name, COUNTRY_NAME_MAX)
                if cleaned:
                    return cleaned
    return code


def point_from_record(record: object) -> GeoPoint | None:
    """Un enregistrement de la base devient un point, ou rien. Tout le reste est ignoré."""
    if not isinstance(record, dict):
        return None
    country = record.get("country")
    location = record.get("location")
    if not isinstance(country, dict) or not isinstance(location, dict):
        return None
    code = country.get("iso_code")
    if not isinstance(code, str) or not _COUNTRY_CODE.fullmatch(code):
        return None
    lat = _coordinate(location.get("latitude"), 90.0)
    lon = _coordinate(location.get("longitude"), 180.0)
    if lat is None or lon is None:
        return None
    return GeoPoint(country_code=code, country_name=_country_name(country, code), lon=lon, lat=lat)


class GeoIpDatabase:
    def __init__(self, reader: maxminddb.Reader) -> None:
        self._reader = reader

    @classmethod
    def open(cls, path: Path) -> Self:
        try:
            reader = maxminddb.open_database(path, maxminddb.MODE_MMAP)
        except FileNotFoundError:
            raise GeoIpUnavailableError("absente") from None
        except (maxminddb.InvalidDatabaseError, ValueError, OSError):
            raise GeoIpUnavailableError("illisible") from None
        metadata = reader.metadata()
        if "city" not in metadata.database_type.lower():
            reader.close()
            raise GeoIpUnavailableError("type inattendu (base City attendue)")
        return cls(reader)

    def _get(self, address: str) -> object:
        return self._reader.get(address)

    def lookup(self, ip: str) -> GeoPoint | None:
        if not is_mappable_ip(ip, demo=False):
            return None
        try:
            address = str(ipaddress.ip_address(ip))
            return point_from_record(self._get(address))
        except (maxminddb.InvalidDatabaseError, ValueError, OSError) as exc:
            # Seulement le type : le message pourrait citer l'adresse d'un client.
            log.warning("Lecture de la base de géolocalisation en échec (%s)", type(exc).__name__)
            return None

    async def __call__(self, ip: str) -> GeoPoint | None:
        # Lecture en mémoire projetée : microsecondes, pas d'attente à confier à un thread.
        return self.lookup(ip)

    def metadata(self) -> maxminddb.reader.Metadata:
        return self._reader.metadata()

    def close(self) -> None:
        self._reader.close()


def load_geolocator(path: Path | str | None) -> tuple[Geolocator, Callable[[], None] | None]:
    """Le géolocaliseur et de quoi le fermer. Sans base : aucun pays, un avertissement."""
    if path is None or not str(path).strip():
        log.warning("Géolocalisation désactivée (aucun chemin de base). %s", _HOW_TO_INSTALL)
        return no_geolocation, None
    try:
        database = GeoIpDatabase.open(Path(path))
    except GeoIpUnavailableError as exc:
        reason = str(exc)
        if reason == "absente":
            log.warning(
                "Base de géolocalisation introuvable : les attaques n'auront pas de position. %s",
                _HOW_TO_INSTALL,
            )
        elif reason == "illisible":
            log.warning(
                "Base de géolocalisation illisible : les attaques n'auront pas de position. %s",
                _HOW_TO_INSTALL,
            )
        else:
            log.warning("Base de géolocalisation refusée (%s). %s", reason, _HOW_TO_INSTALL)
        return no_geolocation, None
    log.info("Base de géolocalisation chargée")
    return database, database.close

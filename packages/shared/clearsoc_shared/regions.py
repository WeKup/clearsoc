"""Régions cloud → ville et coordonnées, pour placer la cible d'une attaque sur la carte (D-16).

Table statique, hors ligne : aucune résolution réseau. La clé est l'identifiant de région tel
que le fournisseur l'écrit (`eu-west-3` chez AWS, `europe-west9` chez GCP) ; les deux
nommages ne se recouvrent pas. Une région absente de la table ne place rien sur la carte :
mieux vaut aucune ligne qu'une ligne fausse. Coordonnées de la ville de la région, à 0,01°.

Ce module vit dans `clearsoc_shared` et non dans les agents : il nomme des fournisseurs, ce
que la règle d'or interdit aux agents. Les agents ne font que le consulter par identifiant.
"""

from dataclasses import dataclass
from types import MappingProxyType


@dataclass(frozen=True)
class RegionLocation:
    city: str
    lon: float
    lat: float


_PARIS = RegionLocation("Paris", 2.35, 48.86)
_FRANKFURT = RegionLocation("Francfort", 8.68, 50.11)
_LONDON = RegionLocation("Londres", -0.13, 51.51)
_ZURICH = RegionLocation("Zurich", 8.54, 47.37)
_ASHBURN = RegionLocation("Ashburn", -77.49, 39.04)
_TOKYO = RegionLocation("Tokyo", 139.69, 35.69)
_SINGAPORE = RegionLocation("Singapour", 103.82, 1.35)
_SYDNEY = RegionLocation("Sydney", 151.21, -33.87)
_SAO_PAULO = RegionLocation("São Paulo", -46.63, -23.55)

REGIONS = MappingProxyType(
    {
        # AWS
        "us-east-1": _ASHBURN,
        "us-east-2": RegionLocation("Columbus", -82.99, 39.96),
        "us-west-1": RegionLocation("San Francisco", -122.42, 37.77),
        "us-west-2": RegionLocation("Portland", -122.68, 45.52),
        "ca-central-1": RegionLocation("Montréal", -73.57, 45.50),
        "eu-west-1": RegionLocation("Dublin", -6.26, 53.35),
        "eu-west-2": _LONDON,
        "eu-west-3": _PARIS,
        "eu-central-1": _FRANKFURT,
        "eu-central-2": _ZURICH,
        "eu-north-1": RegionLocation("Stockholm", 18.07, 59.33),
        "eu-south-1": RegionLocation("Milan", 9.19, 45.46),
        "eu-south-2": RegionLocation("Saragosse", -0.88, 41.65),
        "ap-northeast-1": _TOKYO,
        "ap-northeast-2": RegionLocation("Séoul", 126.98, 37.57),
        "ap-northeast-3": RegionLocation("Osaka", 135.50, 34.69),
        "ap-southeast-1": _SINGAPORE,
        "ap-southeast-2": _SYDNEY,
        "ap-south-1": RegionLocation("Mumbai", 72.88, 19.08),
        "sa-east-1": _SAO_PAULO,
        "me-south-1": RegionLocation("Manama", 50.59, 26.07),
        "af-south-1": RegionLocation("Le Cap", 18.42, -33.92),
        # GCP
        "us-central1": RegionLocation("Council Bluffs", -95.86, 41.26),
        "us-east1": RegionLocation("Moncks Corner", -80.01, 33.20),
        "us-east4": _ASHBURN,
        "us-west1": RegionLocation("The Dalles", -121.18, 45.59),
        "europe-west1": RegionLocation("Saint-Ghislain", 3.82, 50.45),
        "europe-west2": _LONDON,
        "europe-west3": _FRANKFURT,
        "europe-west4": RegionLocation("Eemshaven", 6.83, 53.44),
        "europe-west6": _ZURICH,
        "europe-west9": _PARIS,
        "europe-north1": RegionLocation("Hamina", 27.20, 60.57),
        "asia-east1": RegionLocation("Changhua", 120.54, 24.07),
        "asia-northeast1": _TOKYO,
        "asia-southeast1": _SINGAPORE,
        "australia-southeast1": _SYDNEY,
        "southamerica-east1": _SAO_PAULO,
    }
)


def region_location(region: str | None) -> RegionLocation | None:
    if not region:
        return None
    return REGIONS.get(region.strip().lower())


# Régions AWS acceptées pour une source (partition commerciale `aws` seulement : la Chine et
# GovCloud ont d'autres endpoints et d'autres comptes). Liste blanche : l'utilisateur choisit une
# région, jamais un endpoint, et botocore en déduit l'endpoint officiel.
AWS_REGIONS = frozenset(
    {
        "us-east-1", "us-east-2", "us-west-1", "us-west-2",
        "ca-central-1", "ca-west-1", "mx-central-1", "sa-east-1",
        "eu-west-1", "eu-west-2", "eu-west-3", "eu-central-1", "eu-central-2",
        "eu-north-1", "eu-south-1", "eu-south-2",
        "il-central-1", "me-south-1", "me-central-1", "af-south-1",
        "ap-east-1", "ap-east-2", "ap-south-1", "ap-south-2",
        "ap-northeast-1", "ap-northeast-2", "ap-northeast-3",
        "ap-southeast-1", "ap-southeast-2", "ap-southeast-3", "ap-southeast-4",
        "ap-southeast-5", "ap-southeast-6", "ap-southeast-7",
    }
)  # fmt: skip

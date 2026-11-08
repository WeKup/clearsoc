"""Choix déterministe d'une formulation.

Deux incidents semblables ne doivent pas se lire à l'identique, mais un incident donné garde
toujours le même texte : le choix dépend d'un hash de son identifiant et du nom de la phrase
(`slot`), jamais du hasard ni de l'heure. Deux phrases d'un même incident varient
indépendamment l'une de l'autre.
"""

import hashlib
from collections.abc import Sequence


def pick[T](incident_id: str, slot: str, options: Sequence[T]) -> T:
    if not options:
        raise ValueError("au moins une formulation")
    digest = hashlib.sha256(f"{slot}\x00{incident_id}".encode()).digest()
    return options[int.from_bytes(digest[:8], "big") % len(options)]

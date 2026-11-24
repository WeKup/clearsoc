"""Protège les credentials d'un payload reçu par webhook, AVANT tout stockage.

Règles, communes à toutes les sources webhook (de démo ou réelles) :

- une empreinte (`credential_fingerprint`) présente dans le payload est SUPPRIMÉE : un client ne
  fournit jamais l'empreinte d'un identifiant, sinon il pourrait corréler (ou séparer) des
  incidents à sa guise ;
- une valeur complète (`finding.credential_uid`, `actor.credential_uid`) devient son masque
  4 + 4 et son empreinte, calculée PAR LA BASE (`webhook_protect_credential`) avec le sel de
  l'organisation : l'API ne lit jamais le sel, et la valeur ne voyage qu'en paramètre lié (le
  serveur ne la journalise pas, voir 0013) ;
- toute autre occurrence de cette valeur dans le payload est remplacée par le même masque, et
  tout secret reconnu par un motif connu (`clearsoc_shared.redact`) est masqué où qu'il soit.

Il ne reste donc, dans `raw_events`, les alertes, les incidents et les flux, que des masques et
des empreintes. Une valeur déjà masquée ou trop courte pour identifier quoi que ce soit n'a pas
d'empreinte : aucune corrélation pour elle.
"""

import copy
from collections.abc import Mapping
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from clearsoc_shared.fingerprint import FINGERPRINT_PATTERN, is_complete, protect_credential
from clearsoc_shared.redact import is_masked, scrub_secrets

HOLDERS = ("finding", "actor")
_FINGERPRINT = text("SELECT webhook_protect_credential(:value)")


async def _fingerprint(session: AsyncSession, value: str) -> str | None:
    found = (await session.execute(_FINGERPRINT, {"value": value})).scalar_one_or_none()
    return found if isinstance(found, str) and FINGERPRINT_PATTERN.fullmatch(found) else None


def _rewrite(node: Any, replacements: Mapping[str, str]) -> Any:
    if isinstance(node, str):
        for full, masked in replacements.items():
            node = node.replace(full, masked)
        return scrub_secrets(node)
    if isinstance(node, list):
        return [_rewrite(item, replacements) for item in node]
    if isinstance(node, dict):
        return {key: _rewrite(value, replacements) for key, value in node.items()}
    return node


async def protect_payload(session: AsyncSession, payload: Mapping[str, Any]) -> dict[str, Any]:
    """Une copie du payload sans empreinte reçue ni valeur complète. `session` porte
    l'organisation de la source (`tenant_session`) : c'est son sel qui sert."""
    result: dict[str, Any] = copy.deepcopy(dict(payload))
    replacements: dict[str, str] = {}
    identities: dict[str, tuple[str, str | None]] = {}
    for name in HOLDERS:
        holder = result.get(name)
        if not isinstance(holder, dict):
            continue
        holder.pop("credential_fingerprint", None)
        value = holder.get("credential_uid")
        if not isinstance(value, str) or is_masked(value):
            continue
        if value not in identities:
            masked = protect_credential(value, None).masked
            fingerprint = await _fingerprint(session, value) if is_complete(value) else None
            identities[value] = (masked, fingerprint)
            if is_complete(value):
                replacements[value] = masked
        masked, fingerprint = identities[value]
        holder["credential_uid"] = masked
        if fingerprint is not None:
            holder["credential_fingerprint"] = fingerprint
    # Les plus longues d'abord : une valeur qui en contient une autre ne se masque pas à moitié.
    ordered = dict(sorted(replacements.items(), key=lambda item: -len(item[0])))
    return dict(_rewrite(result, ordered))

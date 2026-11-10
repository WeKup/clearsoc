"""Verrouillage progressif des connexions, par e-mail SAISI et par IP (Redis).

- Compté sur l'e-mail tel que saisi (normalisé), qu'un compte existe ou non : un e-mail
  inconnu se verrouille exactement comme un vrai compte, le verrou ne dit rien de
  l'existence du compte. La clé Redis porte une EMPREINTE de l'e-mail (HMAC), jamais l'e-mail.
- Par IP aussi, avec un seuil plus haut : une IP qui essaie beaucoup d'e-mails (credential
  stuffing) est bloquée, sans bloquer la vraie personne depuis sa propre IP.
- Au seuil : verrou de `base_lock_seconds`, puis le double à chaque nouvel échec, plafonné.
  Une tentative pendant un verrou est refusée SANS vérifier le mot de passe, et ne compte pas.
- Les heures viennent de l'horloge de l'application (testable) ; l'expiration Redis ne sert
  qu'au ménage.
"""

import math
from dataclasses import dataclass

import redis.asyncio as aioredis

from .settings import LockoutPolicy

# KEYS[1] : compteur. ARGV : maintenant, fenêtre, seuil, verrou de base, verrou max, TTL.
# Renvoie {compte, fin du verrou (0 si aucun nouveau verrou)}.
_RECORD_FAILURE = """
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local threshold = tonumber(ARGV[3])
local base = tonumber(ARGV[4])
local cap = tonumber(ARGV[5])
local last = tonumber(redis.call('HGET', KEYS[1], 'last') or '0')
local count = tonumber(redis.call('HGET', KEYS[1], 'count') or '0')
if now - last > window then count = 0 end
count = count + 1
local lock_until = 0
if count >= threshold then
  lock_until = now + math.min(base * 2 ^ (count - threshold), cap)
  redis.call('HSET', KEYS[1], 'lock_until', tostring(lock_until))
end
redis.call('HSET', KEYS[1], 'count', count, 'last', tostring(now))
redis.call('EXPIRE', KEYS[1], tonumber(ARGV[6]))
return {count, tostring(lock_until)}
"""


@dataclass(frozen=True)
class FailureOutcome:
    # Portée du verrou qui vient d'être posé : « email », « ip », ou None.
    locked_scope: str | None


class LoginLockout:
    def __init__(self, redis: aioredis.Redis, policy: LockoutPolicy) -> None:
        self._redis = redis
        self._policy = policy
        self._record = redis.register_script(_RECORD_FAILURE)

    @staticmethod
    def _keys(email_fingerprint: str, ip: str) -> dict[str, str]:
        return {
            "email": f"auth:lockout:email:{email_fingerprint}",
            "ip": f"auth:lockout:ip:{ip}",
        }

    async def retry_after(self, email_fingerprint: str, ip: str, *, now: float) -> int:
        """Secondes avant la fin du verrou le plus long ; 0 si aucun verrou."""
        wait = 0.0
        for key in self._keys(email_fingerprint, ip).values():
            until = await self._redis.hget(key, "lock_until")
            if until is not None:
                wait = max(wait, float(until) - now)
        return math.ceil(wait) if wait > 0 else 0

    async def record_failure(
        self, email_fingerprint: str, ip: str, *, now: float
    ) -> FailureOutcome:
        p = self._policy
        ttl = p.window_seconds + p.max_lock_seconds
        locked: str | None = None
        for scope, key in self._keys(email_fingerprint, ip).items():
            threshold = p.email_threshold if scope == "email" else p.ip_threshold
            _, lock_until = await self._record(
                keys=[key],
                args=[
                    now,
                    p.window_seconds,
                    threshold,
                    p.base_lock_seconds,
                    p.max_lock_seconds,
                    ttl,
                ],
            )
            if float(lock_until) > 0 and locked is None:
                locked = scope
        return FailureOutcome(locked_scope=locked)

    async def reset_email(self, email_fingerprint: str) -> None:
        await self._redis.delete(self._keys(email_fingerprint, "-")["email"])

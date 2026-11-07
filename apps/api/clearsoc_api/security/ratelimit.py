"""Limite de débit à fenêtre glissante, dans Redis (script Lua atomique).

Une requête est comptée sur PLUSIEURS clés à la fois (par exemple l'IP et la source) :
elle n'est acceptée que si aucune n'a atteint sa limite, et n'est alors comptée que sur
toutes ensemble. Une requête refusée n'est pas comptée : un client bloqué le reste le
temps de la fenêtre, sans prolonger lui-même son blocage indéfiniment.

Chaque clé est un ensemble trié (horodatage en millisecondes → requête), purgé des entrées
sorties de la fenêtre et expirant d'elle-même : un flot d'identifiants inventés ne laisse
rien derrière lui au-delà de la fenêtre.
"""

import math
import uuid
from collections.abc import Sequence
from dataclasses import dataclass

import redis.asyncio as aioredis

# KEYS : les clés. ARGV : maintenant (ms), identifiant de la requête, puis (limite, fenêtre ms)
# par clé. Renvoie {1, 0} si acceptée, {0, attente_ms} sinon.
_SCRIPT = """
local now = tonumber(ARGV[1])
local member = ARGV[2]
local wait = 0
for i, key in ipairs(KEYS) do
  local limit = tonumber(ARGV[1 + 2 * i])
  local window = tonumber(ARGV[2 + 2 * i])
  redis.call('ZREMRANGEBYSCORE', key, '-inf', now - window)
  if redis.call('ZCARD', key) >= limit then
    local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
    local until_free = window
    if oldest[2] then until_free = tonumber(oldest[2]) + window - now end
    if until_free > wait then wait = until_free end
  end
end
if wait > 0 then return {0, wait} end
for i, key in ipairs(KEYS) do
  redis.call('ZADD', key, now, member)
  redis.call('PEXPIRE', key, tonumber(ARGV[2 + 2 * i]))
end
return {1, 0}
"""


@dataclass(frozen=True)
class RateLimitRule:
    limit: int
    window_seconds: int

    def __post_init__(self) -> None:
        if self.limit < 1 or self.window_seconds < 1:
            raise ValueError("limite et fenêtre doivent être positives")


@dataclass(frozen=True)
class RateLimitDecision:
    allowed: bool
    retry_after_seconds: int = 0


class SlidingWindowLimiter:
    def __init__(self, redis: aioredis.Redis) -> None:
        self._script = redis.register_script(_SCRIPT)

    async def hit(
        self, checks: Sequence[tuple[str, RateLimitRule]], *, now: float
    ) -> RateLimitDecision:
        args: list[str | int] = [int(now * 1000), uuid.uuid4().hex]
        for _, rule in checks:
            args += [rule.limit, rule.window_seconds * 1000]
        allowed, wait_ms = await self._script(keys=[key for key, _ in checks], args=args)
        if int(allowed) == 1:
            return RateLimitDecision(allowed=True)
        return RateLimitDecision(
            allowed=False, retry_after_seconds=max(1, math.ceil(int(wait_ms) / 1000))
        )

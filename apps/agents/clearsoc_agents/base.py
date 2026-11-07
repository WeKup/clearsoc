"""`BaseAgent` : un agent est un consumer group sur un flux Redis.

La livraison, l'acquittement, la reprise des messages orphelins, le verrou d'idempotence et
la file des échecs sont ceux de `clearsoc_queue.streams.Consumer`. L'agent y ajoute :

- `process(delivery)`, la seule méthode à écrire ;
- un **retry avec backoff exponentiel** dans le processus, pour les erreurs passagères
  (connexion perdue, interblocage, sérialisation). Au-delà, l'erreur remonte au consumer :
  le message reste en attente, il sera repris (XAUTOCLAIM) puis, après `max_deliveries`
  tentatives, envoyé en dead letter ;
- aucun retry pour un échec définitif (`PermanentFailure`, événement OCSF invalide) :
  réessayer ne servirait à rien, le message part tout de suite en dead letter.

Un agent n'a aucune logique propre à une source : il ne lit que l'OCSF normalisé.
"""

import asyncio
import logging
import os
import random
import socket
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, ClassVar

import redis.asyncio as aioredis
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import TimeoutError as RedisTimeoutError
from sqlalchemy.exc import DBAPIError, InterfaceError, OperationalError

from clearsoc_queue.streams import Consumer, Delivery

log = logging.getLogger("clearsoc.agents")

# SQLSTATE réessayables : échec de sérialisation, interblocage.
_RETRYABLE_SQLSTATES = frozenset({"40001", "40P01"})


@dataclass(frozen=True)
class RetryPolicy:
    attempts: int = 3
    base_delay: float = 0.2
    max_delay: float = 2.0

    def delay(self, attempt: int) -> float:
        """Backoff exponentiel avec gigue « égale » : entre la moitié et la totalité du palier."""
        step = min(self.max_delay, self.base_delay * 2.0 ** (attempt - 1))
        return step / 2 + random.uniform(0, step / 2)  # noqa: S311 - gigue, pas de la crypto


def is_transient(exc: BaseException) -> bool:
    """Erreur passagère : un nouvel essai a une chance de réussir."""
    if isinstance(exc, RedisConnectionError | RedisTimeoutError | ConnectionError | TimeoutError):
        return True
    if isinstance(exc, OperationalError | InterfaceError):
        return True
    if isinstance(exc, DBAPIError):
        if exc.connection_invalidated:
            return True
        sqlstate = getattr(exc.orig, "sqlstate", None) or getattr(exc.orig, "pgcode", None)
        return sqlstate in _RETRYABLE_SQLSTATES
    return False


def consumer_name(agent: str) -> str:
    """Nom unique d'un consumer : machine, processus, agent."""
    return f"{socket.gethostname()}-{os.getpid()}-{agent}"


async def sleep_until_stopped(stop: asyncio.Event, seconds: float) -> bool:
    """Attend `seconds`, ou moins si l'arrêt est demandé.

    Renvoie True si l'arrêt a interrompu l'attente.
    """
    try:
        await asyncio.wait_for(stop.wait(), timeout=seconds)
    except TimeoutError:
        return False
    return True


class BaseAgent(ABC):
    name: ClassVar[str]
    stream: ClassVar[str]
    group: ClassVar[str]
    # False : agent prévu (stub), que le runner ne lance pas.
    enabled: ClassVar[bool] = True

    def __init__(self, *, retry: RetryPolicy | None = None) -> None:
        self.retry = retry or RetryPolicy()

    @abstractmethod
    async def process(self, delivery: Delivery) -> None:
        """Traite un message. Doit être idempotent : un message peut être livré deux fois."""

    async def handle(self, delivery: Delivery) -> None:
        """`process`, réessayé sur erreur passagère. Toute autre erreur remonte telle quelle."""
        for attempt in range(1, self.retry.attempts + 1):
            try:
                await self.process(delivery)
                return
            except Exception as exc:
                if not is_transient(exc) or attempt == self.retry.attempts:
                    raise
                delay = self.retry.delay(attempt)
                # Le type seulement : le texte d'une erreur SQL peut citer une valeur.
                log.warning(
                    "Erreur passagère, nouvel essai dans %.2f s. agent=%s entry=%s "
                    "essai=%d/%d erreur=%s",
                    delay,
                    self.name,
                    delivery.entry_id,
                    attempt,
                    self.retry.attempts,
                    type(exc).__name__,
                )
                await asyncio.sleep(delay)

    def consumer(self, redis: aioredis.Redis, name: str | None = None, **options: Any) -> Consumer:
        return Consumer(
            redis,
            stream=self.stream,
            group=self.group,
            name=name or consumer_name(self.name),
            handler=self.handle,
            **options,
        )

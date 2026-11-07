"""Agent Veille (phase 2) : surveillance des CVE publiées qui touchent les dépendances connues.

Stub : la classe existe pour fixer sa place dans l'architecture. Le runner ne la lance pas.
"""

from clearsoc_agents.base import BaseAgent
from clearsoc_queue.streams import Delivery


class VeilleAgent(BaseAgent):
    name = "veille"
    stream = "veille"
    group = "veille"
    enabled = False

    async def process(self, delivery: Delivery) -> None:
        pass

"""Agent Réponse (phase 2) : playbooks de réponse, actions réversibles et prédéfinies.

Stub : la classe existe pour fixer sa place dans l'architecture. Le runner ne la lance pas.
Aucune action ne passera jamais par un shell (test d'architecture).
"""

from clearsoc_agents.base import BaseAgent
from clearsoc_queue.streams import STREAM_ALERTS_CLASSIFIED, Delivery


class ResponseAgent(BaseAgent):
    name = "response"
    stream = STREAM_ALERTS_CLASSIFIED
    group = "response"
    enabled = False

    async def process(self, delivery: Delivery) -> None:
        pass

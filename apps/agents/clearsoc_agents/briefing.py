"""Agent Briefing (phase 2) : synthèse adaptative (résumé du matin, hebdomadaire).

Stub : la classe existe pour fixer sa place dans l'architecture. Le runner ne la lance pas.
"""

from clearsoc_agents.base import BaseAgent
from clearsoc_queue.streams import STREAM_ALERTS_CLASSIFIED, Delivery


class BriefingAgent(BaseAgent):
    name = "briefing"
    stream = STREAM_ALERTS_CLASSIFIED
    group = "briefing"
    enabled = False

    async def process(self, delivery: Delivery) -> None:
        pass

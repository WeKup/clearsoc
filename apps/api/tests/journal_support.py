"""Lignes de journal DATÉES, pour les tests des métriques (importable par nom).

En production, le trigger de `incident_activity` (0002) fixe `created_at` à l'horloge de la
base, et un test ne peut pas la déplacer. Ici, le superuser de test désactive les triggers le
temps d'une transaction (`session_replication_role = replica`) et écrit lui-même la ligne, en
calculant son maillon avec la VRAIE fonction de la chaîne (`activity_row_hash`) : la chaîne
reste vérifiable (`verify_activity_journal`), ce que les tests contrôlent.
"""

import uuid
from datetime import datetime

from sqlalchemy import insert, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from clearsoc_db.models import Incident

Sessions = async_sessionmaker[AsyncSession]

DATED_ROW = """
INSERT INTO incident_activity (
  seq, organization_id, incident_id, is_demo, actor_type, actor_id, action, metadata,
  created_at, prev_hash, row_hash
)
SELECT s.seq, i.organization_id, i.id, i.is_demo, :actor_type, :actor_id, :action,
       '{}'::jsonb, CAST(:at AS timestamptz), p.prev,
       activity_row_hash(
         p.prev, i.organization_id, i.id, i.is_demo, s.seq, :actor_type, :actor_id, :action,
         '{}'::jsonb, CAST(:at AS timestamptz)
       )
FROM incidents i
CROSS JOIN (SELECT nextval('incident_activity_seq') AS seq) s
CROSS JOIN LATERAL (
  SELECT (
    SELECT a.row_hash FROM incident_activity a
    WHERE a.organization_id = i.organization_id AND a.is_demo = i.is_demo
    ORDER BY a.seq DESC LIMIT 1
  ) AS prev
) p
WHERE i.id = :incident
"""


async def dated_activity(
    seed: Sessions,
    incident_id: uuid.UUID,
    action: str,
    at: datetime,
    *,
    actor_type: str = "user",
    actor_id: str | None = None,
) -> None:
    async with seed() as session, session.begin():
        await session.execute(text("SET LOCAL session_replication_role = replica"))
        result = await session.execute(
            text(DATED_ROW),
            {
                "incident": incident_id,
                "action": action,
                "at": at,
                "actor_type": actor_type,
                "actor_id": actor_id,
            },
        )
        assert result.rowcount == 1  # type: ignore[attr-defined]


async def chain_problems(seed: Sessions, org: uuid.UUID) -> list[tuple[object, ...]]:
    async with seed() as session:
        rows = await session.execute(
            text("SELECT seq, problem FROM verify_activity_journal(:o)"), {"o": org}
        )
        return [tuple(r) for r in rows]


async def add_incident(
    seed: Sessions,
    org: uuid.UUID,
    source_id: uuid.UUID,
    number: int,
    created_at: datetime,
    *,
    severity: str = "warning",
    status: str = "open",
) -> uuid.UUID:
    incident_id = uuid.uuid4()
    async with seed() as session, session.begin():
        await session.execute(
            insert(Incident).values(
                id=incident_id,
                organization_id=org,
                number=number,
                title=f"Connexion inhabituelle n°{number}",
                severity=severity,
                status=status,
                summary_json={
                    "happened": "Une connexion depuis un pays inhabituel a réussi.",
                    "impact": "Le compte a accès au dépôt principal.",
                },
                reasoning=["Le pays n'a jamais été vu.", "La connexion a réussi."],
                playbook_json=[],
                text_source="template",
                alert_count=1,
                first_seen=created_at,
                last_seen=created_at,
                trigger_source_id=source_id,
                created_at=created_at,
            )
        )
        await session.execute(
            text("UPDATE organizations SET next_incident_number = :n WHERE id = :o"),
            {"n": number + 1, "o": org},
        )
    return incident_id

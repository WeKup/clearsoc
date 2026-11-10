"""Rejeu depuis Postgres : republie dans le flux les `raw_events` qui n'ont pas été traités.

Pourquoi : Redis est une file, pas un stockage. MAXLEN tronque le flux, et un Redis
redémarré sans persistance le vide. `raw_events` (7 jours) est la source de vérité :
un message perdu se republie, il n'est jamais perdu pour de bon.

Par défaut, seuls les événements SANS alerte sont republiés (ceux que Triage n'a pas
traités). `--all` republie tout. Dans les deux cas c'est sans danger : le traitement est
idempotent (clé par message + dédup en base), un doublon est reconnu et ignoré.

Le rejeu se fait organisation par organisation (`--organization-id`, répétable) : la RLS
interdit à l'application de lire plusieurs organisations en une seule requête, et c'est
voulu.

    uv run python -m clearsoc_queue.replay --organization-id <uuid> --since 2026-11-06T00:00:00Z
    uv run python -m clearsoc_queue.replay --organization-id <uuid> --since … --dry-run

Variables d'environnement : DATABASE_AGENTS_URL (rôle des agents) et REDIS_URL.
"""

import argparse
import asyncio
import logging
import os
import sys
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime

import redis.asyncio as aioredis
from sqlalchemy import and_, exists, select, tuple_
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from clearsoc_db.models import Alert, RawEvent
from clearsoc_db.session import create_engine, create_sessionmaker
from clearsoc_db.tenancy import tenant_session
from clearsoc_queue.streams import (
    DEFAULT_MAXLEN,
    GROUP_TRIAGE,
    STREAM_RAW_EVENTS,
    Redis,
    StreamMessage,
    backlog,
    publish,
)

log = logging.getLogger("clearsoc.queue.replay")

# Le rejeu ne doit pas saturer le flux qu'il cherche à sauver : on attend que le consumer
# ait écoulé son retard avant de publier la suite.
MAX_BACKLOG_RATIO_DURING_REPLAY = 0.5


class ReplayStalledError(RuntimeError):
    """Le consumer n'avance plus : on s'arrête plutôt que de déborder MAXLEN."""


@dataclass(frozen=True)
class ReplayReport:
    organization_id: uuid.UUID
    published: int
    resume_after: datetime | None  # à passer à --since pour reprendre après un arrêt


async def replay_raw_events(
    sessions: async_sessionmaker[AsyncSession],
    redis: Redis,
    organization_id: uuid.UUID,
    *,
    since: datetime,
    until: datetime | None = None,
    only_unprocessed: bool = True,
    dry_run: bool = False,
    batch_size: int = 500,
    stream: str = STREAM_RAW_EVENTS,
    group: str = GROUP_TRIAGE,
    maxlen: int = DEFAULT_MAXLEN,
    wait_timeout: float = 300.0,
    poll_interval: float = 1.0,
) -> ReplayReport:
    if since.tzinfo is None or (until is not None and until.tzinfo is None):
        raise ValueError("since et until doivent porter un fuseau horaire (UTC conseillé)")
    published = 0
    cursor: tuple[datetime, uuid.UUID] | None = None
    while True:
        query = (
            select(RawEvent.received_at, RawEvent.id)
            .where(RawEvent.received_at >= since)
            .order_by(RawEvent.received_at, RawEvent.id)
            .limit(batch_size)
        )
        if until is not None:
            query = query.where(RawEvent.received_at < until)
        if only_unprocessed:
            has_alert = exists().where(
                and_(
                    Alert.organization_id == RawEvent.organization_id,
                    Alert.raw_event_id == RawEvent.id,
                )
            )
            query = query.where(~has_alert)
        if cursor is not None:
            query = query.where(tuple_(RawEvent.received_at, RawEvent.id) > tuple_(*cursor))
        async with tenant_session(sessions, organization_id) as session:
            rows = (await session.execute(query)).all()
        if not rows:
            return ReplayReport(organization_id, published, cursor[0] if cursor else None)

        if not dry_run:
            await _wait_for_capacity(
                redis, stream, group, maxlen, max_wait=wait_timeout, interval=poll_interval
            )
            for _received_at, raw_event_id in rows:
                await publish(
                    redis,
                    stream,
                    StreamMessage(organization_id=organization_id, raw_event_id=raw_event_id),
                    maxlen=maxlen,
                )
        published += len(rows)
        cursor = (rows[-1][0], rows[-1][1])


async def _wait_for_capacity(
    redis: Redis, stream: str, group: str, maxlen: int, *, max_wait: float, interval: float
) -> None:
    waited = 0.0
    while (
        await backlog(redis, stream, group, maxlen=maxlen)
    ).ratio >= MAX_BACKLOG_RATIO_DURING_REPLAY:
        if waited >= max_wait:
            raise ReplayStalledError(
                f"Le groupe « {group} » n'écoule plus son retard depuis {max_wait:.0f} s : "
                "vérifiez que les agents tournent, puis relancez avec --since = point de reprise."
            )
        await asyncio.sleep(interval)
        waited += interval


# --- Ligne de commande ----------------------------------------------------------


def _parse_instant(text: str) -> datetime:
    value = datetime.fromisoformat(text.replace("Z", "+00:00"))
    if value.tzinfo is None:
        raise argparse.ArgumentTypeError(
            "la date doit porter un fuseau, par ex. 2026-11-06T00:00:00Z"
        )
    return value.astimezone(UTC)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m clearsoc_queue.replay",
        description="Republie des raw_events de Postgres dans le flux Redis.",
    )
    parser.add_argument(
        "--organization-id", type=uuid.UUID, action="append", required=True, dest="orgs"
    )
    parser.add_argument("--since", type=_parse_instant, required=True)
    parser.add_argument("--until", type=_parse_instant)
    parser.add_argument(
        "--all", action="store_true", help="republier aussi les événements déjà traités"
    )
    parser.add_argument("--dry-run", action="store_true", help="compter sans publier")
    parser.add_argument("--maxlen", type=int, default=DEFAULT_MAXLEN)
    return parser


async def _main(args: argparse.Namespace) -> int:
    database_url = os.environ.get("DATABASE_AGENTS_URL")
    redis_url = os.environ.get("REDIS_URL")
    if not database_url or not redis_url:
        sys.stderr.write("DATABASE_AGENTS_URL et REDIS_URL doivent être définies.\n")
        return 2
    engine = create_engine(database_url, pool_size=2, max_overflow=0)
    redis = aioredis.from_url(redis_url, decode_responses=True)
    try:
        sessions = create_sessionmaker(engine)
        for org in args.orgs:
            report = await replay_raw_events(
                sessions,
                redis,
                org,
                since=args.since,
                until=args.until,
                only_unprocessed=not args.all,
                dry_run=args.dry_run,
                maxlen=args.maxlen,
            )
            verb = "à republier" if args.dry_run else "republié(s)"
            sys.stdout.write(f"organisation {org} : {report.published} événement(s) {verb}\n")
    except ReplayStalledError as exc:
        sys.stderr.write(f"{exc}\n")
        return 1
    finally:
        await redis.aclose()
        await engine.dispose()
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO)
    return asyncio.run(_main(build_parser().parse_args(argv)))


if __name__ == "__main__":
    raise SystemExit(main())

"""Temps de réponse comparable entre les refus du webhook (anti-énumération).

Hors suite par défaut (sensible à la charge de la machine) : `uv run pytest -m timing`.

Mesure : requêtes alternées « source inconnue » / « source connue, mauvaise signature » /
« source désactivée », sur la vraie pile. On compare les médianes : l'écart doit rester
sous `MAX_GAP` (relatif) ou `MAX_GAP_MS` (absolu, pour les très petits temps).
"""

import statistics
import time
import uuid

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from api_support import NOW, SourceFactory
from clearsoc_db.repositories.sources import set_source_enabled
from connectors_support import encode, signed_headers

pytestmark = [pytest.mark.docker, pytest.mark.timing]

ROUNDS = 400
WARMUP = 50
MAX_GAP = 0.10
MAX_GAP_MS = 0.3


async def test_rejections_take_comparable_time(
    client: httpx.AsyncClient,
    make_source: SourceFactory,
    seed_sessions: async_sessionmaker[AsyncSession],
) -> None:
    known = await make_source()
    disabled = await make_source()
    await set_source_enabled(seed_sessions, disabled.organization_id, disabled.source_id, False)

    cases = {
        "source inconnue": f"/api/v1/ingest/webhook/{uuid.uuid4()}",
        "mauvaise signature": known.url,
        "source désactivée": disabled.url,
    }
    samples: dict[str, list[float]] = {name: [] for name in cases}

    for i in range(WARMUP + ROUNDS):
        for name, url in cases.items():
            body = encode({"i": i, "case": name})
            headers = signed_headers("whsec_wrong-secret-for-every-case", body, NOW)
            start = time.perf_counter()
            response = await client.post(url, content=body, headers=headers)
            elapsed = time.perf_counter() - start
            assert response.status_code == 401
            if i >= WARMUP:
                samples[name].append(elapsed)

    medians = {name: statistics.median(values) * 1000 for name, values in samples.items()}
    reference = medians["mauvaise signature"]
    report = ", ".join(f"{name} {ms:.3f} ms" for name, ms in medians.items())
    print(f"\nmédianes : {report}")  # noqa: T201 - résultat de mesure affiché avec -s
    for name, ms in medians.items():
        gap = abs(ms - reference)
        assert gap <= max(MAX_GAP * reference, MAX_GAP_MS), (
            f"{name} : écart {gap:.3f} ms ({report})"
        )

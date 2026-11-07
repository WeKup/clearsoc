"""Garde-fous d'architecture : tout événement entre par `ingest()`, sans raccourci.

Analyse statique du code : seul `clearsoc_connectors/ingest.py` crée des `RawEvent` ou
publie sur le flux `raw_events`. Exception documentée : `clearsoc_queue/replay.py`, qui
REpublie des événements déjà écrits par `ingest()` (il ne crée rien).
"""

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PRODUCT = [
    *ROOT.glob("packages/*/clearsoc_*/**/*.py"),
    *ROOT.glob("apps/*/clearsoc_*/**/*.py"),
]
SOURCES = [*PRODUCT, *ROOT.glob("scripts/**/*.py")]
INGEST = ROOT / "packages/connectors/clearsoc_connectors/ingest.py"
REPLAY = ROOT / "packages/queue/clearsoc_queue/replay.py"
MIGRATIONS = "migrations"


def _names(tree: ast.AST) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            found.add(node.id)
        elif isinstance(node, ast.Attribute):
            found.add(node.attr)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            found.add(node.value)
    return found


def _calls_constructor(tree: ast.AST, name: str) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            called = func.id if isinstance(func, ast.Name) else getattr(func, "attr", None)
            if called == name:
                return True
        # insert(RawEvent) / RawEvent.__table__.insert()
        if (
            isinstance(node, ast.Call)
            and getattr(node.func, "id", getattr(node.func, "attr", None)) == "insert"
            and any(isinstance(a, ast.Name) and a.id == name for a in node.args)
        ):
            return True
    return False


def test_scan_covers_the_code() -> None:
    assert INGEST in SOURCES
    assert len(SOURCES) > 20
    # Témoin positif : la détection trouve bien la création de RawEvent dans ingest.py.
    assert _calls_constructor(ast.parse(INGEST.read_text(encoding="utf-8")), "RawEvent")
    assert "STREAM_RAW_EVENTS" in _names(ast.parse(INGEST.read_text(encoding="utf-8")))


def test_only_ingest_creates_raw_events() -> None:
    offenders = [
        str(path.relative_to(ROOT))
        for path in SOURCES
        if path != INGEST
        and MIGRATIONS not in path.parts
        and _calls_constructor(ast.parse(path.read_text(encoding="utf-8")), "RawEvent")
    ]
    assert offenders == []


def _publishes_raw_events(tree: ast.AST) -> bool:
    """Un appel `publish(…)` ou `xadd(…)` dont un argument désigne le flux `raw_events`.

    Consommer le flux (l'Agent Triage le nomme pour s'y abonner) n'est pas publier.
    """
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        called = getattr(node.func, "id", getattr(node.func, "attr", None))
        if called not in {"publish", "xadd"}:
            continue
        for arg in [*node.args, *(k.value for k in node.keywords)]:
            if (isinstance(arg, ast.Name) and arg.id == "STREAM_RAW_EVENTS") or (
                isinstance(arg, ast.Constant) and arg.value == "raw_events"
            ):
                return True
    return False


def test_publication_detector_finds_what_it_looks_for() -> None:
    assert _publishes_raw_events(ast.parse(INGEST.read_text(encoding="utf-8")))
    assert _publishes_raw_events(ast.parse("redis.xadd('raw_events', fields)"))
    assert not _publishes_raw_events(ast.parse("Consumer(r, stream=STREAM_RAW_EVENTS)"))


def test_only_ingest_publishes_on_the_raw_events_stream() -> None:
    allowed = {INGEST, REPLAY, ROOT / "packages/queue/clearsoc_queue/streams.py"}
    offenders = [
        str(path.relative_to(ROOT))
        for path in SOURCES
        if path not in allowed and _publishes_raw_events(ast.parse(path.read_text("utf-8")))
    ]
    assert offenders == []


def test_webhook_route_goes_through_ingest() -> None:
    route = ROOT / "apps/api/clearsoc_api/routers/webhook.py"
    names = _names(ast.parse(route.read_text(encoding="utf-8")))
    assert "ingest" in names
    assert "RawEvent" not in names


def test_no_subprocess_in_product_code() -> None:
    """Aucune action de réponse par shell (plan, section 6.4). Les scripts lancés à la main
    (`scripts/audit.py` lance pip-audit et npm audit) ne font pas partie du produit."""
    offenders = [
        str(path.relative_to(ROOT))
        for path in PRODUCT
        if {"subprocess", "os.system", "system", "popen"}
        & {
            n.names[0].name if isinstance(n, ast.Import) else (n.module or "")
            for n in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
            if isinstance(n, ast.Import | ast.ImportFrom)
        }
    ]
    assert offenders == []

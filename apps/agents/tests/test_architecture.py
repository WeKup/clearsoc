"""Garde-fous d'architecture, vérifiés par analyse statique.

1. **Règle d'or des agents** : aucun fichier d'agent ne contient un nom de source, ni ne lit
   `metadata.service` / `metadata.product`. Une règle s'écrit sur les champs OCSF.
2. **Aucune exécution de code ou de commande** dans tout le dépôt : ni `eval`, `exec`,
   `compile`, `__import__`, ni `os.system`, `os.popen`, `os.exec*`, `os.spawn*`,
   `asyncio.create_subprocess_*`, `pickle`/`marshal`. `subprocess` n'est permis que dans
   les outils de développement listés, qui lancent des commandes fixes, sans `shell=True`.
3. **Aucune valeur de log interprétée** dans les agents : ni `str.format`, ni `format_map`,
   ni `%` sur une chaîne, ni `string.Template`, et un appel de log a toujours un message
   littéral (une valeur passée en premier argument serait lue comme un format `%`).

Chaque détecteur a son témoin positif : un test qui ne trouve jamais rien ne prouve rien.
"""

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
AGENTS = ROOT / "apps/agents/clearsoc_agents"
_EXCLUDED_DIRS = {".venv", "node_modules", ".git", "__pycache__", "web", ".next", ".mypy_cache"}

# Outils lancés à la main par un développeur, avec des commandes fixes (pip-audit, npm audit).
SUBPROCESS_ALLOWED = {
    ROOT / "scripts/audit.py",
    # Tests de déploiement (3.6) : git et docker, arguments fixes, jamais une entrée externe.
    ROOT / "tests/deploy/test_images.py",
    ROOT / "tests/deploy/test_build_context.py",
    ROOT / "tests/deploy/test_stack.py",
    # Lance scripts/init_env.py sous une version de Python simulée (code fixe, sans shell).
    ROOT / "tests/deploy/test_init_env.py",
}

SOURCE_NAMES = (
    "github",
    "aws",
    "gcp",
    "google",
    "amazon",
    "azure",
    "webhook",
    "guardduty",
    "dependabot",
    "cloudtrail",
    "grafana",
)
_SOURCE_NAME = re.compile("|".join(SOURCE_NAMES), re.IGNORECASE)


def _python_files(base: Path) -> list[Path]:
    return sorted(
        p for p in base.rglob("*.py") if not _EXCLUDED_DIRS & set(p.relative_to(ROOT).parts)
    )


REPO = _python_files(ROOT)
AGENT_FILES = _python_files(AGENTS)


def _tree(path: Path) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def _dotted(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{_dotted(node.value)}.{node.attr}"
    return ""


# --- 1. Règle d'or -----------------------------------------------------------------


def source_names_in(text: str) -> list[str]:
    return sorted({m.group(0).lower() for m in _SOURCE_NAME.finditer(text)})


def service_reads(tree: ast.AST) -> list[str]:
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr in {"service", "product"}:
            found.append(node.attr)
        if isinstance(node, ast.Name) and node.id == "Service":
            found.append("Service")
        if isinstance(node, ast.ImportFrom):
            found += [a.name for a in node.names if a.name == "Service"]
    return found


def test_scan_covers_the_agents_and_the_repository() -> None:
    names = {p.name for p in AGENT_FILES}
    assert {"base.py", "rules.py", "triage.py"} <= names
    assert ROOT / "packages/queue/clearsoc_queue/streams.py" in REPO
    assert ROOT / "scripts/audit.py" in REPO
    assert ROOT / "apps/agents/tests/test_architecture.py" in REPO
    assert not any("node_modules" in p.parts or ".venv" in p.parts for p in REPO)


def test_detectors_find_what_they_look_for() -> None:
    assert source_names_in('if source == "GitHub" or svc == Service.AWS:') == ["aws", "github"]
    assert service_reads(ast.parse("x = event.metadata.service")) == ["service"]
    assert service_reads(ast.parse("from clearsoc_shared.enums import Service"))


def test_no_agent_file_names_a_source() -> None:
    offenders = {
        str(p.relative_to(ROOT)): names
        for p in AGENT_FILES
        if (names := source_names_in(p.read_text(encoding="utf-8")))
    }
    assert offenders == {}


# Seule exception : l'Analyst recopie le service de la source dans la chronologie de l'incident
# (`incident_timeline.source_service`, affiché par le front). Il le LIT, il ne le COMPARE
# jamais : vérifié par `service_decisions`.
SERVICE_DISPLAY_ONLY = {AGENTS / "analyst.py"}


def service_decisions(tree: ast.AST) -> list[str]:
    """Le service utilisé pour décider : comparaison, `match`, condition, clé de dictionnaire."""
    found = []
    for node in ast.walk(tree):
        tested: list[ast.AST] = []
        if isinstance(node, ast.Compare):
            tested = [node.left, *node.comparators]
        elif isinstance(node, ast.Match):
            tested = [node.subject]
        elif isinstance(node, ast.If | ast.While | ast.IfExp):
            tested = [node.test]
        elif isinstance(node, ast.Subscript):
            tested = [node.slice]
        for part in tested:
            if any(
                isinstance(n, ast.Attribute) and n.attr in {"service", "product"}
                for n in ast.walk(part)
            ):
                found.append(type(node).__name__)
    return found


def test_service_decision_detector_finds_what_it_looks_for() -> None:
    assert service_decisions(ast.parse("if source.service == 'x': pass")) == ["If", "Compare"]
    assert service_decisions(ast.parse("rules[source.service]")) == ["Subscript"]
    assert service_decisions(ast.parse("match row.service:\n    case _: pass")) == ["Match"]
    assert service_decisions(ast.parse("Timeline(source_service=source.service)")) == []


def test_no_agent_logic_reads_the_source_service() -> None:
    offenders = {
        str(p.relative_to(ROOT)): reads
        for p in AGENT_FILES
        if p not in SERVICE_DISPLAY_ONLY and (reads := service_reads(_tree(p)))
    }
    assert offenders == {}


def test_the_service_is_only_copied_for_display_never_used_to_decide() -> None:
    for path in SERVICE_DISPLAY_ONLY:
        tree = _tree(path)
        assert "Service" not in service_reads(tree), path  # pas l'énumération des services
        assert service_decisions(tree) == [], path


# --- Purge : uniquement le rôle de maintenance ---------------------------------------


def test_only_the_maintenance_task_purges_and_it_never_uses_the_app_url() -> None:
    purgers = [
        p.name
        for p in AGENT_FILES
        if "purge_raw_events"
        in {getattr(n, "id", getattr(n, "attr", None)) for n in ast.walk(_tree(p))}
    ]
    assert purgers == ["maintenance.py"]
    names = {getattr(n, "attr", None) for n in ast.walk(_tree(AGENTS / "maintenance.py"))}
    assert "database_maintenance_url" in names
    assert "database_url" not in names


# --- 2. Exécution de code ou de commandes -------------------------------------------

_FORBIDDEN_BUILTINS = {"eval", "exec", "compile", "__import__"}
_FORBIDDEN_CALLS = re.compile(
    r"^(os\.(system|popen|exec\w*|spawn\w*|posix_spawn\w*|fork\w*)"
    r"|asyncio\.create_subprocess_\w+|pty\.spawn"
    r"|(c?pickle|marshal|shelve)\.\w+)$"
)
_FORBIDDEN_MODULES = {"subprocess", "commands", "pty", "pickle", "cPickle", "marshal", "shelve"}


def code_execution(tree: ast.AST) -> list[str]:
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _dotted(node.func)
            if (
                (isinstance(node.func, ast.Name) and name in _FORBIDDEN_BUILTINS)
                or name in {f"builtins.{b}" for b in _FORBIDDEN_BUILTINS}
                or _FORBIDDEN_CALLS.match(name)
            ):
                found.append(name)
            elif (
                # EVAL de Redis : seul un script constant est admis, jamais un texte construit.
                isinstance(node.func, ast.Attribute)
                and node.func.attr in {"eval", "evalsha"}
                and node.args
                and isinstance(node.args[0], ast.JoinedStr | ast.BinOp | ast.Call)
            ):
                found.append(f"{name} (script construit)")
            if any(k.arg == "shell" for k in node.keywords):
                found.append(f"{name}(shell=…)")
        elif isinstance(node, ast.Import):
            found += [a.name for a in node.names if a.name.split(".")[0] in _FORBIDDEN_MODULES]
        elif isinstance(node, ast.ImportFrom) and node.module:
            if node.module.split(".")[0] in _FORBIDDEN_MODULES:
                found.append(node.module)
            if node.module in {"os", "builtins"}:
                found += [
                    a.name
                    for a in node.names
                    if a.name in _FORBIDDEN_BUILTINS or _FORBIDDEN_CALLS.match(f"os.{a.name}")
                ]
    return found


def test_execution_detector_finds_what_it_looks_for() -> None:
    sample = """
import subprocess, pickle
from os import system
eval(data); exec(code); __import__(name)
os.system(cmd); os.popen(cmd); os.execvp(a, b)
asyncio.create_subprocess_shell(cmd)
subprocess.run(cmd, shell=True)
redis.eval(f"return {x}", 0)
"""
    found = code_execution(ast.parse(sample))
    for expected in (
        "subprocess",
        "pickle",
        "system",
        "eval",
        "exec",
        "__import__",
        "os.system",
        "os.popen",
        "os.execvp",
        "asyncio.create_subprocess_shell",
        "subprocess.run(shell=…)",
        "redis.eval (script construit)",
    ):
        assert expected in found, expected
    # Le script Lua constant de Redis n'est pas une exécution d'entrée externe.
    assert code_execution(ast.parse("await self._redis.eval(SCRIPT, 1, key, token)")) == []


def test_nothing_in_the_repository_executes_code_or_commands() -> None:
    offenders = {
        str(p.relative_to(ROOT)): found
        for p in REPO
        if p not in SUBPROCESS_ALLOWED and (found := code_execution(_tree(p)))
    }
    assert offenders == {}


# Actions de réponse (2.8 B) : préparées, jamais exécutées en Phase 1. Ce module ne doit
# rien importer qui puisse agir hors du processus (shell, réseau, SDK des fournisseurs).
RESPONSE_ACTIONS = ROOT / "apps/api/clearsoc_api/services/actions.py"
_ACTING_MODULES = {
    "os",
    "subprocess",
    "socket",
    "ssl",
    "http",
    "urllib",
    "httpx",
    "requests",
    "aiohttp",
    "boto3",
    "botocore",
    "aiobotocore",
    "github",
    "googleapiclient",
    "google",
    "asyncssh",
    "paramiko",
    "shutil",
    "ctypes",
    "multiprocessing",
}


def test_the_response_actions_are_covered_by_the_scan() -> None:
    assert RESPONSE_ACTIONS in REPO
    tree = _tree(RESPONSE_ACTIONS)
    assert code_execution(tree) == []
    imported = {
        (a.name if isinstance(n, ast.Import) else (n.module or "")).split(".")[0]
        for n in ast.walk(tree)
        if isinstance(n, ast.Import | ast.ImportFrom)
        for a in n.names
    }
    assert imported & _ACTING_MODULES == set()
    # Témoin : le détecteur d'import voit bien un import interdit.
    sample = ast.parse("import subprocess; from boto3 import client")
    assert {
        (a.name if isinstance(n, ast.Import) else (n.module or "")).split(".")[0]
        for n in ast.walk(sample)
        if isinstance(n, ast.Import | ast.ImportFrom)
        for a in n.names
    } & _ACTING_MODULES == {"subprocess", "boto3"}


PRODUCT = [
    p for p in REPO if p.is_relative_to(ROOT / "packages") or p.is_relative_to(ROOT / "apps")
]
PRODUCT = [p for p in PRODUCT if "tests" not in p.relative_to(ROOT).parts]


def test_product_code_never_imports_a_module_by_name() -> None:
    """Un nom de module construit à l'exécution chargerait du code choisi par une donnée. Le
    registre des connecteurs est une table statique (les tests importent une liste fixe)."""
    offenders = [
        str(p.relative_to(ROOT))
        for p in PRODUCT
        for node in ast.walk(_tree(p))
        if isinstance(node, ast.Call) and _dotted(node.func).endswith("import_module")
    ]
    assert PRODUCT
    assert offenders == []


def test_development_tools_run_fixed_commands_without_a_shell() -> None:
    """`scripts/audit.py` lance pip-audit et npm audit : `subprocess` seul, sans shell, et
    aucune autre forme d'exécution."""
    for path in SUBPROCESS_ALLOWED:
        found = code_execution(_tree(path))
        assert found == ["subprocess"], (path, found)


# --- 3. Aucune valeur interprétée comme un format -----------------------------------

_LOG_METHODS = {"debug", "info", "warning", "error", "exception", "critical", "log"}
_LOGGERS = {"log", "logger", "logging"}


def interpreted_strings(tree: ast.AST) -> list[str]:
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            attr = node.func.attr
            if attr in {"format", "format_map"}:
                found.append(f".{attr}()")
            elif attr == "Template" or _dotted(node.func) == "string.Template":
                found.append("Template")
            elif attr in _LOG_METHODS and _dotted(node.func.value) in _LOGGERS:
                message = node.args[1 if attr == "log" else 0] if node.args else None
                if not (isinstance(message, ast.Constant) and isinstance(message.value, str)):
                    found.append(f"log.{attr}(message non littéral)")
        elif (
            isinstance(node, ast.BinOp)
            and isinstance(node.op, ast.Mod)
            and isinstance(node.left, ast.Constant)
            and isinstance(node.left.value, str)
        ):
            found.append("'…' % valeur")
    return found


def test_format_detector_finds_what_it_looks_for() -> None:
    sample = """
title = event.message.format(x)
text = "{a}".format_map(values)
line = "%s" % value
log.info(event.message)
log.warning(f"titre {title}")
logger.error("ok %s", value)
"""
    assert interpreted_strings(ast.parse(sample)) == [
        ".format()",
        ".format_map()",
        "'…' % valeur",
        "log.info(message non littéral)",
        "log.warning(message non littéral)",
    ]


# --- 4. Code source lisible ----------------------------------------------------------

# Caractères invisibles ou qui réordonnent l'affichage : une ligne relue n'est plus celle qui
# s'exécute (« Trojan Source », CVE-2021-42574). Un fichier qui en a besoin les écrit en
# points de code (`chr(0x202E)`), comme `clearsoc_agents/text.py`.
_HIDDEN_CODEPOINTS = frozenset(
    [
        *range(0x7F, 0xA0),
        *range(0x200B, 0x2010),
        0x2028,
        0x2029,
        *range(0x202A, 0x202F),
        *range(0x2060, 0x2065),
        *range(0x2066, 0x206A),
        0xFEFF,
    ]
)


def hidden_characters(text: str) -> list[str]:
    return sorted({f"U+{ord(c):04X}" for c in text if ord(c) in _HIDDEN_CODEPOINTS})


def test_hidden_character_detector_finds_what_it_looks_for() -> None:
    assert hidden_characters("a" + chr(0x202E) + "b" + chr(0x200B)) == ["U+200B", "U+202E"]
    assert hidden_characters("« guillemets », accents, … et œ") == []


def test_no_python_file_contains_hidden_characters() -> None:
    offenders = {
        str(p.relative_to(ROOT)): found
        for p in REPO
        if (found := hidden_characters(p.read_text(encoding="utf-8")))
    }
    assert offenders == {}


def test_agents_never_interpret_a_value_as_a_format() -> None:
    offenders = {
        str(p.relative_to(ROOT)): found
        for p in AGENT_FILES
        if (found := interpreted_strings(_tree(p)))
    }
    assert offenders == {}

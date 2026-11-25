"""compose.yml (3.6) : réseau, rôles, secrets, démo, santé et mémoire.

Le fichier est lu tel quel (YAML, sans interpolation) : ce qui est vérifié ici est ce que
reçoit chaque conteneur, et rien d'autre.
"""

import re
from collections.abc import Iterator
from typing import Any

import pytest

from deploy_support import (
    COMPOSE,
    DEFAULT_SERVICES,
    DEMO_SERVICES,
    ONE_SHOT,
    SECRET_RECIPIENTS,
    VARIABLE_RECIPIENTS,
    environment,
)

# Rôle PostgreSQL attendu dans chaque URL de base.
URL_ROLES = {
    "DATABASE_ADMIN_URL": "clearsoc",
    "DATABASE_API_URL": "clearsoc_api",
    "DATABASE_AGENTS_URL": "clearsoc_agents",
    "DATABASE_MAINTENANCE_URL": "clearsoc_maintenance",
}

MAX_TOTAL_MEMORY = 3 * 1024**3
_UNITS = {"k": 1024, "m": 1024**2, "g": 1024**3}
_INTERPOLATION = re.compile(r"\$\{([A-Z0-9_]+)([^}]*)\}")


def _strings(node: Any) -> Iterator[str]:
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for key, value in node.items():
            yield str(key)
            yield from _strings(value)
    elif isinstance(node, list):
        for item in node:
            yield from _strings(item)


def _interpolated(service: dict[str, Any]) -> set[str]:
    return {m.group(1) for text in _strings(service) for m in _INTERPOLATION.finditer(text)}


def _memory(value: str) -> int:
    match = re.fullmatch(r"(\d+)([kmg])", value.strip().lower())
    assert match, f"mem_limit illisible : {value}"
    return int(match.group(1)) * _UNITS[match.group(2)]


# --- Services et profils -----------------------------------------------------


def test_expected_services(services: dict[str, dict[str, Any]]) -> None:
    assert set(services) == DEFAULT_SERVICES | DEMO_SERVICES


def test_demo_services_only_in_demo_profile(services: dict[str, dict[str, Any]]) -> None:
    for name in DEMO_SERVICES:
        assert services[name].get("profiles") == ["demo"], name
    for name in DEFAULT_SERVICES:
        assert "profiles" not in services[name], name


def test_demo_mode_never_outside_the_demo_profile(services: dict[str, dict[str, Any]]) -> None:
    for name, service in services.items():
        env = environment(service)
        if name == "api-demo":
            assert env["DEMO_MODE"] == "1"
            continue
        assert "DEMO_MODE" not in env, name
        assert not any("DEMO_MODE" in text for text in _strings(service)), name


def test_demo_api_is_reachable_by_the_simulator_only(
    services: dict[str, dict[str, Any]],
) -> None:
    demo = services["api-demo"]
    assert "ports" not in demo
    assert set(demo["networks"]) == {"data"}
    assert environment(services["simulate"])["CLEARSOC_API_URL"] == "http://api-demo:8000"


# --- Réseau ------------------------------------------------------------------


def test_only_the_entry_point_publishes_a_port_on_loopback(
    services: dict[str, dict[str, Any]],
) -> None:
    published = {name for name, service in services.items() if service.get("ports")}
    assert published == {"edge"}
    for port in services["edge"]["ports"]:
        assert isinstance(port, str)
        assert port.startswith("127.0.0.1:"), port


@pytest.mark.parametrize("name", ["postgres", "redis"])
def test_data_stores_publish_nothing_and_stay_internal(
    compose: dict[str, Any], services: dict[str, dict[str, Any]], name: str
) -> None:
    service = services[name]
    assert "ports" not in service
    assert service.get("network_mode") is None
    for network in service["networks"]:
        assert compose["networks"][network].get("internal") is True, network


def test_only_the_entry_point_and_the_agents_leave_the_internal_networks(
    compose: dict[str, Any], services: dict[str, dict[str, Any]]
) -> None:
    networks = compose["networks"]
    external = {
        name
        for name, service in services.items()
        if any(not networks[n].get("internal") for n in service["networks"])
    }
    # Le point d'entrée publie un port ; les agents appellent GitHub et AWS.
    assert external == {"edge", "agents"}


# --- Rôles et secrets --------------------------------------------------------


@pytest.mark.parametrize("variable", sorted(VARIABLE_RECIPIENTS))
def test_each_sensitive_variable_reaches_only_its_containers(
    services: dict[str, dict[str, Any]], variable: str
) -> None:
    receivers = {name for name, service in services.items() if variable in environment(service)}
    assert receivers == VARIABLE_RECIPIENTS[variable]


@pytest.mark.parametrize("secret", sorted(SECRET_RECIPIENTS))
def test_each_secret_is_interpolated_only_where_it_belongs(
    services: dict[str, dict[str, Any]], secret: str
) -> None:
    users = {name for name, service in services.items() if secret in _interpolated(service)}
    assert users == SECRET_RECIPIENTS[secret]


@pytest.mark.parametrize("variable", sorted(URL_ROLES))
def test_each_database_url_uses_its_own_role(
    services: dict[str, dict[str, Any]], variable: str
) -> None:
    for name in VARIABLE_RECIPIENTS[variable]:
        url = environment(services[name])[variable]
        assert url.startswith(f"postgresql://{URL_ROLES[variable]}:${{"), (name, url)
        assert url.endswith("@postgres:5432/clearsoc"), (name, url)


def test_secrets_are_required_and_have_no_default() -> None:
    text = COMPOSE.read_text(encoding="utf-8")
    for match in _INTERPOLATION.finditer(text):
        if match.group(1) in SECRET_RECIPIENTS:
            assert match.group(2).startswith(":?"), match.group(0)


def test_no_secret_value_in_clear(services: dict[str, dict[str, Any]]) -> None:
    for name, service in services.items():
        for text in _strings(service):
            bare = _INTERPOLATION.sub("", text)
            # Mot de passe d'une URL : toujours une interpolation.
            for userinfo in re.findall(r"://([^/@\s]*)@", text):
                if ":" in userinfo:
                    password = userinfo.split(":", 1)[1]
                    assert _INTERPOLATION.fullmatch(password), (name, text)
            # Aucune chaîne qui ressemble à une clé (longue, majuscules, minuscules, chiffres) ;
            # les secrets générés font au moins 43 caractères.
            for token in re.findall(r"[A-Za-z0-9+/=_-]{24,}", bare):
                classes = sum(bool(re.search(p, token)) for p in ("[a-z]", "[A-Z]", "[0-9]"))
                assert classes < 3, (name, token)


def test_no_env_file_hands_everything_to_a_container(
    services: dict[str, dict[str, Any]],
) -> None:
    for name, service in services.items():
        assert "env_file" not in service, name


# --- Durcissement ------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(DEFAULT_SERVICES | DEMO_SERVICES))
def test_every_container_is_unprivileged(services: dict[str, dict[str, Any]], name: str) -> None:
    service = services[name]
    user = str(service.get("user", ""))
    assert re.fullmatch(r"\d+:\d+", user), f"{name} : user « uid:gid » explicite"
    assert not user.startswith("0:")
    assert "no-new-privileges:true" in service.get("security_opt", [])
    assert service.get("cap_drop") == ["ALL"]
    assert "cap_add" not in service
    assert not service.get("privileged")
    assert service.get("read_only") is True
    assert service.get("pids_limit"), name


# --- Démarrage, santé, mémoire -----------------------------------------------


def _depends(service: dict[str, Any]) -> dict[str, str]:
    return {k: v["condition"] for k, v in service.get("depends_on", {}).items()}


def test_migrations_run_once_before_the_api_and_the_agents(
    services: dict[str, dict[str, Any]],
) -> None:
    assert _depends(services["migrate"]) == {"postgres": "service_healthy"}
    for name in ("api", "agents", "api-demo"):
        deps = _depends(services[name])
        assert deps["migrate"] == "service_completed_successfully", name
        assert deps["redis"] == "service_healthy", name


def test_start_order_of_the_front(services: dict[str, dict[str, Any]]) -> None:
    assert _depends(services["web"]) == {"api": "service_healthy"}
    assert _depends(services["edge"]) == {"api": "service_healthy", "web": "service_healthy"}
    assert _depends(services["simulate"]) == {
        "api-demo": "service_healthy",
        "agents": "service_started",
    }


def test_health_checks(services: dict[str, dict[str, Any]]) -> None:
    for name in ("postgres", "redis", "api", "api-demo", "agents", "web", "edge"):
        assert services[name]["healthcheck"]["test"], name
    # Agents : pulsation, et non un simple « le processus existe ».
    assert services["agents"]["healthcheck"]["test"] == [
        "CMD",
        "python",
        "-m",
        "clearsoc_agents.heartbeat",
    ]


def test_restart_policy(services: dict[str, dict[str, Any]]) -> None:
    for name, service in services.items():
        expected = "no" if name in ONE_SHOT else "unless-stopped"
        assert service.get("restart") == expected, name


def test_memory_budget(services: dict[str, dict[str, Any]]) -> None:
    limits = {name: _memory(str(service["mem_limit"])) for name, service in services.items()}
    # Toute la stack, démo comprise, tient dans 3 Go.
    assert sum(limits.values()) <= MAX_TOTAL_MEMORY, limits


# --- Réglages des services ---------------------------------------------------


def test_postgres_never_logs_query_parameters(
    compose: dict[str, Any], services: dict[str, dict[str, Any]]
) -> None:
    command = " ".join(services["postgres"]["command"])
    for setting in (
        "log_statement=none",
        "log_parameter_max_length=0",
        "log_parameter_max_length_on_error=0",
    ):
        assert setting in command
    # Aucune extension d'audit ni réglage qui journaliserait les paramètres (hors commentaires).
    assert not any("pgaudit" in text for text in _strings(compose))


def test_redis_requires_a_password(services: dict[str, dict[str, Any]]) -> None:
    command = " ".join(services["redis"]["command"])
    assert "requirepass" in command
    # Le mot de passe ne figure ni dans la commande ni dans la liste des processus.
    assert "${REDIS_PASSWORD" not in command
    assert "--requirepass" not in command


def test_client_ip_behind_the_entry_point(services: dict[str, dict[str, Any]]) -> None:
    # Le point d'entrée remplace X-Forwarded-For par l'adresse de son pair, et Next le recopie
    # sans rien ajouter : un seul proxy de confiance sur les deux chemins.
    assert environment(services["api"])["TRUSTED_PROXY_HOPS"] == "1"
    # L'API de démo n'est appelée que par le simulateur, sans proxy.
    assert environment(services["api-demo"])["TRUSTED_PROXY_HOPS"] == "0"


def test_front_settings(services: dict[str, dict[str, Any]]) -> None:
    web = services["web"]
    env = environment(web)
    # Réécritures figées au build : la même valeur au build et à l'exécution.
    assert web["build"]["args"]["API_INTERNAL_URL"] == "http://api:8000"
    assert env["API_INTERNAL_URL"] == "http://api:8000"
    origin = environment(services["api"])["APP_ORIGIN"]
    assert env["WEBHOOK_BASE_URL"] == origin
    for name in ("api-demo", "simulate"):
        assert environment(services[name])["APP_ORIGIN"] == origin
    # HSTS et upgrade-insecure-requests : désactivés par défaut (http local).
    assert env["CLEARSOC_HTTPS"] == "${CLEARSOC_HTTPS:-0}"


def test_agents_use_the_database_built_into_the_image(
    services: dict[str, dict[str, Any]],
) -> None:
    env = environment(services["agents"])
    assert env["GEOIP_DATABASE"] == "/app/data/geoip/dbip-city-lite.mmdb"


def test_simulator_replays_the_night_anchored_on_last_night(
    services: dict[str, dict[str, Any]],
) -> None:
    command = services["simulate"]["command"]
    assert command[:3] == ["python", "-m", "scripts.simulate"]
    assert "--anchor" in command
    assert command[command.index("--anchor") + 1] == "last-night"
    assert "--reset" in command


def test_each_local_image_is_built_by_one_service_only(
    services: dict[str, dict[str, Any]],
) -> None:
    # Deux services qui construisent la même image en parallèle : « image already exists ».
    local = {s["image"] for s in services.values() if s["image"].startswith("clearsoc/")}
    for image in local:
        users = [n for n, s in services.items() if s["image"] == image]
        builders = [n for n in users if "build" in services[n]]
        assert len(builders) == 1, (image, builders)
        for name in set(users) - set(builders):
            assert services[name]["pull_policy"] == "never", name

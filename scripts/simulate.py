r"""Simulateur d'événements : rejoue un scénario de `scripts/scenarios/` dans le vrai produit.

    uv run python -m scripts.simulate night                  # une nuit mixte, 3 600 fois plus vite
    uv run python -m scripts.simulate exposed-key --speed 60
    uv run python -m scripts.simulate night --reset          # efface la démo, puis rejoue

Scénarios : night, quiet, ssh-bruteforce, exposed-key, mass-download, cve-critical.

Le simulateur est un CLIENT comme un autre. Il n'écrit jamais en base et n'utilise ni le rôle
des agents ni le superuser. Il passe par l'API publique :

1. inscription du compte de démo (s'il existe déjà, rien ne change) puis connexion ;
2. création d'une source de démo par scénario-source (`POST /sources`, `demo: true`, refusée
   par un serveur qui n'est pas en mode démo `DEMO_MODE`) ; si elle existe déjà, son secret est
   renouvelé (`rotate-secret`) : le secret n'est jamais stocké nulle part ;
3. envoi de chaque événement par le webhook signé (HMAC-SHA256, fenêtre de ±5 minutes, anti-rejeu).

Aucune protection n'est contournée. Sur 429 (limite de débit) il attend `Retry-After` puis
renvoie le même événement : c'est lui qui ralentit, les limites ne bougent pas. Sur 401 ou toute
autre erreur il s'arrête.

Temps. Les événements gardent l'écart qu'ils ont dans le scénario, et sont recalés pour que la
fin de la nuit simulée (`anchor`) tombe sur « maintenant » : un événement n'est jamais daté dans
le futur. `--speed N` divise les ATTENTES entre deux envois par N (3 600 : une nuit en dix
secondes) ; les horodatages des événements, eux, ne sont pas compressés.

Rejouer. Les incidents de démo s'accumulent : rejouer sans `--reset` est REFUSÉ si des
incidents existent déjà. `--reset` supprime uniquement les données de démo du compte (sources et
incidents `is_demo`), jamais une donnée réelle, avec le rôle de maintenance
(`DATABASE_MAINTENANCE_URL`), puis les numéros d'incident repartent de 1000 : deux lancements
donnent les mêmes textes. Utilisez un compte dédié à la démo : une organisation qui a aussi de
vrais incidents ne peut pas rejouer sans conflit de numéros.

Configuration (variables d'environnement) :

    CLEARSOC_DEMO_PASSWORD   mot de passe du compte de démo, OBLIGATOIRE, jamais dans le dépôt
    CLEARSOC_DEMO_EMAIL      défaut demo@clearsoc.example
    CLEARSOC_API_URL         défaut http://127.0.0.1:8000
    APP_ORIGIN               origine du front (défaut http://localhost:3000), exigée par l'API
    DATABASE_MAINTENANCE_URL pour --reset seulement

Rien de secret n'est affiché ni écrit : ni le mot de passe, ni les cookies, ni le secret du
webhook. Le simulateur envoie les valeurs complètes du scénario (fausses clés de la documentation),
comme un vrai expéditeur, et ne calcule JAMAIS d'empreinte : le serveur masque et calcule
l'empreinte à l'ingestion, avec le sel de l'organisation.
"""

import argparse
import asyncio
import base64
import copy
import hashlib
import hmac
import json
import math
import os
import sys
import time
import uuid
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from http.cookies import SimpleCookie
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import httpx

from clearsoc_db.maintenance import DemoPurge, purge_demo_data
from clearsoc_db.session import create_engine, create_sessionmaker
from scripts.scenarios import SCENARIOS, Scenario, load_scenario

PASSWORD_ENV = "CLEARSOC_DEMO_PASSWORD"  # noqa: S105 - nom de variable, pas sa valeur
DEFAULT_EMAIL = "demo@clearsoc.example"
DEFAULT_API_URL = "http://127.0.0.1:8000"
DEFAULT_APP_ORIGIN = "http://localhost:3000"
DEFAULT_SPEED = 3600.0
SOURCE_PREFIX = "Démo · "
# Suffixes des cookies de session : leur préfixe (« __Host- ») dépend de AUTH_COOKIE_MODE.
ACCESS_COOKIE = "clearsoc_access"
CSRF_COOKIE = "clearsoc_csrf"
CSRF_HEADER = "X-CSRF-Token"
API = "/api/v1"
# Champs OCSF datés : décalés ensemble, pour que `start_time` / `end_time` suivent `time`.
TIME_FIELDS = ("time", "start_time", "end_time")
# Au plus 10 renvois d'un événement refusé par la limite de débit, 2 minutes d'attente chacun.
MAX_RATE_LIMIT_RETRIES = 10
MAX_RETRY_AFTER = 120.0
DEFAULT_RETRY_AFTER = 5.0
REQUEST_TIMEOUT = 20.0
# Fenêtre de « Pendant que tu dormais » (D-6) : 23h → 8h, heure locale du compte.
NIGHT_END_HOUR = 8
DEFAULT_TIMEZONE = "Europe/Paris"
# L'ancre « last-night » tombe ainsi avant la fin de la fenêtre : toute la nuit simulée y tient.
ANCHOR_MARGIN = timedelta(minutes=30)
ANCHORS = ("now", "last-night")


class SimulationError(RuntimeError):
    """Arrêt du simulateur. Le message ne contient jamais un secret ni un corps de réponse."""


class ScenarioNotAllowed(ValueError):  # noqa: N818 - lu comme un refus
    pass


def allowed_scenario(name: object) -> str:
    """Le nom d'un scénario de la liste blanche, sinon un refus.

    Le nom n'est JAMAIS utilisé pour construire un chemin avant ce contrôle : un chemin, une
    extension, un séparateur, un octet nul ou une autre casse ne figurent pas dans la liste.
    """
    if not isinstance(name, str) or name not in SCENARIOS:
        raise ScenarioNotAllowed(f"scénario inconnu (possibles : {', '.join(SCENARIOS)})")
    return name


@dataclass(frozen=True)
class DemoSettings:
    api_url: str
    app_origin: str
    email: str
    password: str = field(repr=False)

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "DemoSettings":
        env = os.environ if env is None else env
        password = env.get(PASSWORD_ENV, "").strip()
        if not password or password == "change-me":  # noqa: S105 - valeur d'exemple refusée
            raise SimulationError(
                f"Variable d'environnement manquante : {PASSWORD_ENV} (le mot de passe du compte"
                " de démo ; choisissez-le, il n'est écrit nulle part)"
            )
        return cls(
            api_url=(env.get("CLEARSOC_API_URL", "").strip() or DEFAULT_API_URL).rstrip("/"),
            app_origin=(env.get("APP_ORIGIN", "").strip() or DEFAULT_APP_ORIGIN).rstrip("/"),
            email=env.get("CLEARSOC_DEMO_EMAIL", "").strip() or DEFAULT_EMAIL,
            password=password,
        )


# --- Recalage des heures et rythme ---------------------------------------------------------


def _shift(value: object, delta: timedelta) -> object:
    if not isinstance(value, str):
        return value
    moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    # isoformat garde les fractions de seconde (rafales de 2,5 s) et n'en ajoute pas sinon.
    return (moment + delta).astimezone(UTC).isoformat().replace("+00:00", "Z")


def rebase(event: Mapping[str, Any], delta: timedelta) -> dict[str, Any]:
    """Une copie de l'événement OCSF dont `time`, `start_time` et `end_time` sont décalés."""
    shifted = copy.deepcopy(dict(event))
    for name in TIME_FIELDS:
        if name in shifted:
            shifted[name] = _shift(shifted[name], delta)
    return shifted


def last_night_anchor(now: datetime, timezone: str = DEFAULT_TIMEZONE) -> datetime:
    """Où poser la fin de la nuit simulée pour qu'elle tombe dans la dernière nuit ÉCOULÉE.

    La fenêtre court de 23h à 8h dans le fuseau du compte ; l'ancre est posée 30 minutes avant
    8h, pour que les événements du scénario (qui précèdent son ancre) restent dans la fenêtre.
    """
    try:
        zone = ZoneInfo(timezone)
    except (ZoneInfoNotFoundError, ValueError):
        raise SimulationError(f"fuseau horaire inconnu : {timezone}") from None
    local = now.astimezone(zone)
    day = local.date() if local.hour >= NIGHT_END_HOUR else local.date() - timedelta(days=1)
    end = datetime(day.year, day.month, day.day, NIGHT_END_HOUR, tzinfo=zone)
    return (end - ANCHOR_MARGIN).astimezone(UTC)


@dataclass(frozen=True)
class Step:
    source_key: str
    delay: float  # secondes à attendre AVANT l'envoi
    payload: dict[str, Any]


def plan(
    scenario: Scenario, *, now: datetime, speed: float, anchor_at: datetime | None = None
) -> list[Step]:
    """Les envois dans l'ordre du scénario (trié par heure), avec leur attente et leur corps.

    La fin de la nuit simulée (`anchor`) tombe sur `anchor_at` (par défaut `now`, à la seconde) :
    l'écart entre deux événements est conservé, et aucun n'est daté dans le futur. Seule l'heure
    de l'événement change : la signature et l'horodatage du webhook sont ceux de l'envoi.
    """
    delta = (anchor_at or now).replace(microsecond=0) - scenario.anchor
    steps: list[Step] = []
    previous: datetime | None = None
    for item in scenario.events:
        gap = 0.0 if previous is None else (item.event.time - previous).total_seconds()
        previous = item.event.time
        steps.append(
            Step(
                source_key=item.source.key,
                delay=max(gap, 0.0) / speed,
                payload=rebase(item.event.to_json_dict(), delta),
            )
        )
    return steps


# --- Client --------------------------------------------------------------------------------


@dataclass(frozen=True)
class Report:
    scenario: str
    sent: int
    sources: int


def _signature(secret: str, timestamp: str, body: bytes) -> str:
    digest = hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256)
    return "v1=" + digest.hexdigest()


def _organization_of(access_token: str) -> uuid.UUID | None:
    """L'organisation lue dans NOTRE jeton d'accès (le serveur l'a signé, on ne le vérifie pas)."""
    try:
        claims = json.loads(base64.urlsafe_b64decode(access_token.split(".")[1] + "=="))
        return uuid.UUID(str(claims["org"]))
    except (IndexError, KeyError, ValueError):
        return None


def _retry_after(response: httpx.Response) -> float:
    try:
        return min(max(float(response.headers.get("retry-after", "")), 0.0), MAX_RETRY_AFTER)
    except ValueError:
        return DEFAULT_RETRY_AFTER


class Simulator:
    def __init__(
        self,
        http: httpx.AsyncClient,
        settings: DemoSettings,
        *,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        log: Callable[[str], None] = print,
    ) -> None:
        self._http = http
        self._settings = settings
        self._clock = clock
        self._sleep = sleep
        self._log = log
        self._cookies: dict[str, str] = {}
        self.organization_id: uuid.UUID | None = None

    # --- API publique ---

    def _cookie(self, suffix: str) -> str:
        return next((v for k, v in self._cookies.items() if k.endswith(suffix)), "")

    def _headers(self, *, mutation: bool) -> dict[str, str]:
        headers = {"Cookie": "; ".join(f"{k}={v}" for k, v in self._cookies.items())}
        if mutation:
            headers["Origin"] = self._settings.app_origin
            headers[CSRF_HEADER] = self._cookie(CSRF_COOKIE)
        return headers

    async def _call(
        self, method: str, path: str, *, body: dict[str, Any] | None = None
    ) -> httpx.Response:
        mutation = method not in ("GET", "HEAD")
        response = await self._http.request(
            method,
            API + path,
            json=body,
            headers=self._headers(mutation=mutation),
            timeout=REQUEST_TIMEOUT,
        )
        if response.status_code == 401 and self._cookies:
            # Jeton d'accès expiré (15 min) : une seule reconnexion, puis on repart.
            await self.authenticate(force=True)
            response = await self._http.request(
                method,
                API + path,
                json=body,
                headers=self._headers(mutation=mutation),
                timeout=REQUEST_TIMEOUT,
            )
        return response

    async def authenticate(self, *, force: bool = False) -> uuid.UUID | None:
        """Inscrit le compte de démo (sans effet s'il existe), puis le connecte."""
        if self._cookies and not force:
            return self.organization_id
        self._cookies = {}
        credentials = {"email": self._settings.email, "password": self._settings.password}
        registered = await self._http.post(
            f"{API}/auth/register",
            json={
                **credentials,
                "name": "Démo",
                "organization": "ClearSOC Démo",
            },
            headers={"Origin": self._settings.app_origin},
            timeout=REQUEST_TIMEOUT,
        )
        if registered.status_code != 202:
            raise SimulationError(
                f"inscription du compte de démo refusée ({registered.status_code})"
            )
        logged = await self._http.post(
            f"{API}/auth/login",
            json=credentials,
            headers={"Origin": self._settings.app_origin},
            timeout=REQUEST_TIMEOUT,
        )
        if logged.status_code != 204:
            raise SimulationError(
                f"connexion du compte de démo refusée ({logged.status_code}) : le compte existe"
                f" peut-être avec un autre mot de passe ({PASSWORD_ENV})"
            )
        for header in logged.headers.get_list("set-cookie"):
            parsed: SimpleCookie = SimpleCookie()
            parsed.load(header)
            self._cookies.update({name: morsel.value for name, morsel in parsed.items()})
        access = self._cookie(ACCESS_COOKIE)
        if not access:
            raise SimulationError("connexion sans jeton d'accès")
        self.organization_id = _organization_of(access)
        return self.organization_id

    async def _refuse_if_incidents_exist(self) -> None:
        response = await self._call("GET", "/incidents?limit=1")
        if response.status_code != 200:
            raise SimulationError(f"lecture des incidents refusée ({response.status_code})")
        if response.json().get("items"):
            raise SimulationError(
                "Des incidents existent déjà dans ce compte : rejouer les doublerait. Relancez avec"
                " --reset (supprime uniquement les données de démo)."
            )

    async def _webhook_for(
        self, name: str, region: str | None, existing: Mapping[str, str]
    ) -> tuple[str, str]:
        """(chemin, secret) du webhook de la source de démo `name`, créée ou renouvelée."""
        if name in existing:
            response = await self._call("POST", f"/sources/{existing[name]}/rotate-secret")
            if response.status_code != 200:
                raise SimulationError(f"renouvellement du secret refusé ({response.status_code})")
            webhook = response.json()
        else:
            # La région du scénario place la cible sur la carte des attaques.
            body: dict[str, Any] = {"service": "webhook", "name": name, "demo": True}
            if region:
                body["region"] = region
            response = await self._call("POST", "/sources", body=body)
            if response.status_code == 422 and response.json().get("error") == "demo_disabled":
                raise SimulationError("le serveur n'est pas en mode démo (DEMO_MODE=1)")
            if response.status_code != 201:
                raise SimulationError(
                    f"création de la source de démo refusée ({response.status_code})"
                )
            webhook = response.json()["webhook"]
        return str(webhook["ingestPath"]), str(webhook["secret"])

    async def _existing_demo_sources(self) -> dict[str, str]:
        response = await self._call("GET", "/sources")
        if response.status_code != 200:
            raise SimulationError(f"lecture des sources refusée ({response.status_code})")
        return {
            str(item["name"]): str(item["id"])
            for item in response.json()["items"]
            if item["service"] == "webhook" and str(item["name"]).startswith(SOURCE_PREFIX)
        }

    async def _deliver(self, path: str, secret: str, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode()
        for attempt in range(MAX_RATE_LIMIT_RETRIES + 1):
            timestamp = str(int(self._clock()))
            response = await self._http.post(
                path,
                content=body,
                headers={
                    "Content-Type": "application/json",
                    "X-ClearSOC-Timestamp": timestamp,
                    "X-ClearSOC-Signature": _signature(secret, timestamp, body),
                },
                timeout=REQUEST_TIMEOUT,
            )
            if response.status_code == 202:
                return
            if response.status_code != 429:
                raise SimulationError(f"le webhook a refusé un événement ({response.status_code})")
            if attempt == MAX_RATE_LIMIT_RETRIES:
                break
            await self._sleep(_retry_after(response))
        raise SimulationError("le webhook refuse toujours les événements (429, limite de débit)")

    async def run(
        self,
        name: str,
        *,
        speed: float = DEFAULT_SPEED,
        anchor: str = "now",
        timezone: str = DEFAULT_TIMEZONE,
    ) -> Report:
        if anchor not in ANCHORS:
            raise SimulationError(f"ancrage inconnu (possibles : {', '.join(ANCHORS)})")
        scenario = load_scenario(allowed_scenario(name), protect=False)
        await self.authenticate()
        await self._refuse_if_incidents_exist()

        existing = await self._existing_demo_sources()
        webhooks: dict[str, tuple[str, str]] = {}
        for key, source in scenario.sources.items():
            webhooks[key] = await self._webhook_for(
                f"{SOURCE_PREFIX}{source.name}", source.region, existing
            )

        now = datetime.fromtimestamp(self._clock(), UTC)
        anchor_at = last_night_anchor(now, timezone) if anchor == "last-night" else None
        steps = plan(scenario, now=now, speed=speed, anchor_at=anchor_at)
        self._log(f"Scénario {name} : {len(steps)} événements, {len(webhooks)} sources de démo.")
        for sent, step in enumerate(steps, start=1):
            if step.delay > 0:
                await self._sleep(step.delay)
            path, secret = webhooks[step.source_key]
            await self._deliver(path, secret, step.payload)
            if sent % 100 == 0:
                self._log(f"  {sent}/{len(steps)} envoyés…")
        self._log("Terminé. Les agents traitent les événements : ouvrez le tableau de bord.")
        return Report(scenario=name, sent=len(steps), sources=len(webhooks))


# --- Reset ---------------------------------------------------------------------------------


async def reset_demo(organization_id: uuid.UUID | None) -> DemoPurge:
    """Supprime les données de démo de CE compte, avec le rôle de maintenance (jamais un autre)."""
    url = os.environ.get("DATABASE_MAINTENANCE_URL", "").strip()
    if not url or url == "change-me":
        raise SimulationError("--reset demande DATABASE_MAINTENANCE_URL (rôle de maintenance)")
    if organization_id is None:
        raise SimulationError("organisation du compte de démo introuvable")
    engine = create_engine(url, pool_size=1, max_overflow=0)
    try:
        return await purge_demo_data(create_sessionmaker(engine), organization_id)
    finally:
        await engine.dispose()


# --- Ligne de commande ---------------------------------------------------------------------


def _scenario_arg(value: str) -> str:
    try:
        return allowed_scenario(value)
    except ScenarioNotAllowed as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def _speed_arg(value: str) -> float:
    try:
        speed = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError("nombre attendu") from None
    if not math.isfinite(speed) or speed <= 0:
        raise argparse.ArgumentTypeError("la vitesse doit être un nombre fini supérieur à 0")
    return speed


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m scripts.simulate", description="Rejoue un scénario dans ClearSOC."
    )
    parser.add_argument(
        "scenario", type=_scenario_arg, metavar="scénario", help=", ".join(SCENARIOS)
    )
    parser.add_argument(
        "--speed",
        type=_speed_arg,
        default=DEFAULT_SPEED,
        help=f"divise les attentes entre événements (défaut {DEFAULT_SPEED:g})",
    )
    parser.add_argument(
        "--anchor",
        choices=ANCHORS,
        default="now",
        help=(
            "now (défaut) : la fin du scénario tombe sur maintenant ; last-night : les "
            "événements sont placés dans la nuit précédente (23h → 8h, fuseau du compte), "
            "avec leurs écarts. La signature du webhook reste celle de l'envoi."
        ),
    )
    parser.add_argument(
        "--timezone",
        default=DEFAULT_TIMEZONE,
        help=f"fuseau du compte pour --anchor last-night (défaut {DEFAULT_TIMEZONE})",
    )
    parser.add_argument(
        "--reset",
        action="store_true",
        help="supprime d'abord les données de démo du compte (jamais les données réelles)",
    )
    return parser


async def _main(scenario: str, speed: float, reset: bool, anchor: str, timezone: str) -> None:
    settings = DemoSettings.from_env()
    async with httpx.AsyncClient(base_url=settings.api_url) as http:
        simulator = Simulator(http, settings)
        if reset:
            organization = await simulator.authenticate()
            purged = await reset_demo(organization)
            print(
                f"Reset : {purged.incidents} incidents et {purged.sources} sources de démo"
                " supprimés."
            )
        await simulator.run(scenario, speed=speed, anchor=anchor, timezone=timezone)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        asyncio.run(_main(args.scenario, args.speed, args.reset, args.anchor, args.timezone))
    except SimulationError as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 1
    except httpx.HTTPError as exc:
        # Le type seulement : le message d'une erreur HTTP peut citer une URL ou un en-tête.
        print(f"Erreur réseau ({type(exc).__name__}) : l'API est-elle joignable ?", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

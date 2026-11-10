"""IP du client derrière un proxy : `TRUSTED_PROXY_HOPS` (défaut 0).

Avec 0, `X-Forwarded-For` est ignoré : l'IP est celle du pair TCP, que le client ne choisit
pas. Avec N > 0, l'IP retenue est la N-ième en partant de la droite de `X-Forwarded-For`
(chaque proxy de confiance ajoute l'adresse de son pair en fin de liste) : ce que le client
écrit lui-même à gauche n'est jamais lu. Un en-tête absent, trop court ou mal formé fait
retomber sur le pair TCP, jamais sur une valeur choisie par le client.

L'enjeu : la limite de débit et le verrouillage par IP. Si un en-tête falsifié changeait
l'IP retenue, un attaquant aurait une IP neuve à chaque requête.
"""

import dataclasses
from typing import Any

import pytest

from api_support import ClientFactory
from auth_support import login, new_email, register
from clearsoc_api.security.ratelimit import RateLimitRule
from clearsoc_api.security.settings import AuthSettings, AuthSettingsError

pytestmark = pytest.mark.docker

PEER = "198.51.100.60"


def _forged(n: int) -> dict[str, str]:
    return {"X-Forwarded-For": f"192.0.2.{n}"}


async def test_forged_header_does_not_bypass_the_rate_limit(
    make_app: Any, make_client: ClientFactory, auth_settings: AuthSettings
) -> None:
    strict = dataclasses.replace(auth_settings, auth_ip_limit=RateLimitRule(3, 60))
    assert strict.trusted_proxy_hops == 0
    client = await make_client(ip=PEER, app=make_app(auth=strict))
    codes = []
    for n in range(5):
        client.headers.update(_forged(n))
        codes.append((await register(client, new_email())).status_code)
    assert codes == [202, 202, 202, 429, 429]


async def test_forged_header_does_not_bypass_the_ip_lockout(make_client: ClientFactory) -> None:
    attacker = await make_client(ip="198.51.100.61")
    for n in range(20):
        attacker.headers.update(_forged(n))
        await login(attacker, new_email("stuffing"), "wrong password!!")
    victim = new_email()
    assert (await register(await make_client(ip="198.51.100.62"), victim)).status_code == 202
    attacker.headers.update(_forged(99))
    assert (await login(attacker, victim)).status_code == 429


async def test_behind_one_trusted_proxy_the_left_part_is_ignored(
    make_app: Any, make_client: ClientFactory, auth_settings: AuthSettings
) -> None:
    """Le proxy ajoute la vraie IP en fin de liste : ce que le client a mis avant ne compte pas."""
    proxied = dataclasses.replace(
        auth_settings, trusted_proxy_hops=1, auth_ip_limit=RateLimitRule(3, 60)
    )
    app = make_app(auth=proxied)
    proxy = await make_client(ip="10.0.0.2", app=app)
    codes = []
    for n in range(4):
        # Le client a écrit « 192.0.2.n » ; le proxy a ajouté l'IP réelle 203.0.113.80.
        proxy.headers.update({"X-Forwarded-For": f"192.0.2.{n}, 203.0.113.80"})
        codes.append((await register(proxy, new_email())).status_code)
    assert codes == [202, 202, 202, 429]
    # Un autre client réel, derrière le même proxy, n'est pas bloqué.
    proxy.headers.update({"X-Forwarded-For": "203.0.113.81"})
    assert (await register(proxy, new_email())).status_code == 202


@pytest.mark.parametrize(
    "header",
    [None, "", "pas-une-ip", "203.0.113.80, , ", "203.0.113.80:443", "300.1.1.1", "a" * 3000],
)
async def test_missing_or_malformed_header_falls_back_to_the_peer(
    header: str | None, make_app: Any, make_client: ClientFactory, auth_settings: AuthSettings
) -> None:
    proxied = dataclasses.replace(
        auth_settings, trusted_proxy_hops=1, auth_ip_limit=RateLimitRule(2, 60)
    )
    app = make_app(auth=proxied)
    client = await make_client(ip="198.51.100.63", app=app)
    if header is not None:
        client.headers.update({"X-Forwarded-For": header})
    codes = [(await register(client, new_email())).status_code for _ in range(2)]
    # Même seau que le pair TCP : une troisième requête sans en-tête est refusée.
    client.headers.pop("X-Forwarded-For", None)
    codes.append((await register(client, new_email())).status_code)
    assert codes == [202, 202, 429]


async def test_two_hops_reads_the_second_from_the_right(
    make_app: Any, make_client: ClientFactory, auth_settings: AuthSettings
) -> None:
    proxied = dataclasses.replace(
        auth_settings, trusted_proxy_hops=2, auth_ip_limit=RateLimitRule(1, 60)
    )
    app = make_app(auth=proxied)
    client = await make_client(ip="10.0.0.3", app=app)
    client.headers.update({"X-Forwarded-For": "192.0.2.1, 203.0.113.90, 10.0.0.9"})
    assert (await register(client, new_email())).status_code == 202
    client.headers.update({"X-Forwarded-For": "192.0.2.2, 203.0.113.90, 10.0.0.8"})
    assert (await register(client, new_email())).status_code == 429


@pytest.mark.parametrize("value", ["-1", "abc", "6", "1.5", " 1"])
def test_invalid_setting_is_refused_at_startup(value: str) -> None:
    env = {
        "JWT_SECRET": "x" * 40,
        "APP_ORIGIN": "https://app.clearsoc.test",
        "TRUSTED_PROXY_HOPS": value,
    }
    with pytest.raises(AuthSettingsError, match="TRUSTED_PROXY_HOPS"):
        AuthSettings.from_env(env)


def test_default_is_zero() -> None:
    env = {"JWT_SECRET": "x" * 40, "APP_ORIGIN": "https://app.clearsoc.test"}
    assert AuthSettings.from_env(env).trusted_proxy_hops == 0
    assert AuthSettings.from_env({**env, "TRUSTED_PROXY_HOPS": "1"}).trusted_proxy_hops == 1

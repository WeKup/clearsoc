"""Authentification : écrits AVANT l'implémentation (étape 2.8, A2).

Couvre : mots de passe (argon2id, longueur, pas de troncature), réponses uniformes (e-mail
inconnu = mauvais mot de passe, même coût), verrouillage progressif par e-mail saisi et par
IP, rotation du refresh et détection de réutilisation, CSRF (double soumission liée à la
session) et Origin, jetons expirés, falsifiés ou d'une autre organisation, cookies,
`Cache-Control: no-store`, déconnexion, changement de mot de passe, journal sans secret.
"""

import asyncio
import uuid
from typing import Any

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from api_support import APP_ORIGIN, JWT_SECRET, ClientFactory, MutableClock
from auth_support import (
    ACCESS,
    CSRF,
    CSRF_HEADER,
    CSRF_REJECTED,
    INVALID_CREDENTIALS,
    PASSWORD,
    PREFIX,
    REFRESH,
    REFRESH_PATH,
    TOO_MANY_ATTEMPTS,
    UNAUTHORIZED,
    access_claims,
    csrf,
    login,
    mint_access,
    new_email,
    raw_request,
    register,
    set_cookies,
    signed_up,
)
from clearsoc_api.security.ratelimit import RateLimitRule
from clearsoc_api.security.settings import AuthSettings, AuthSettingsError, CookieMode

pytestmark = pytest.mark.docker
Sessions = async_sessionmaker[AsyncSession]

ME = f"{PREFIX}/me"
LOGOUT = f"{PREFIX}/auth/logout"
PASSWORD_CHANGE = f"{PREFIX}/auth/password"


async def _events(seed_sessions: Sessions, *, email_or_user: str | None = None) -> list[Any]:
    async with seed_sessions() as session:
        rows = await session.execute(
            text("SELECT event, user_id, ip, metadata FROM auth_events ORDER BY at")
        )
        return list(rows)


async def _refresh(client: httpx.AsyncClient) -> httpx.Response:
    return await client.post(REFRESH_PATH, headers=csrf(client))


# --- Mots de passe ------------------------------------------------------------------------


async def test_password_is_hashed_with_argon2id_at_least_owasp(
    client: httpx.AsyncClient, seed_sessions: Sessions
) -> None:
    email = new_email()
    assert (await register(client, email)).status_code == 202
    async with seed_sessions() as session:
        stored = (
            await session.execute(
                text("SELECT hashed_password FROM users WHERE lower(email) = :e"), {"e": email}
            )
        ).scalar_one()
    assert PASSWORD not in stored
    algorithm, version, params, *_ = stored.lstrip("$").split("$")
    assert (algorithm, version) == ("argon2id", "v=19")
    values = dict(item.split("=") for item in params.split(","))
    # OWASP (Password Storage Cheat Sheet) : m ≥ 19 MiB, t ≥ 2, p ≥ 1.
    assert int(values["m"]) >= 19 * 1024
    assert int(values["t"]) >= 2
    assert int(values["p"]) >= 1


@pytest.mark.parametrize("length", [11, 129, 0])
async def test_password_length_is_enforced_at_registration(
    client: httpx.AsyncClient, length: int
) -> None:
    response = await register(client, new_email(), "x" * length)
    assert response.status_code == 422
    assert response.json()["error"] == "invalid_request"
    assert "x" * max(length, 1) not in response.text  # la valeur n'est jamais renvoyée


@pytest.mark.parametrize("length", [12, 128])
async def test_password_length_bounds_are_accepted(client: httpx.AsyncClient, length: int) -> None:
    email = new_email()
    password = "é" * length  # des caractères, pas des octets (256 octets ici en UTF-8)
    assert (await register(client, email, password)).status_code == 202
    assert (await login(client, email, password)).status_code == 204


async def test_long_password_is_never_truncated(client: httpx.AsyncClient) -> None:
    email = new_email()
    password = "a" * 127 + "Z"
    assert (await register(client, email, password)).status_code == 202
    assert (await login(client, email, "a" * 127 + "Y")).status_code == 401
    assert (await login(client, email, "a" * 127)).status_code == 401
    assert (await login(client, email, password)).status_code == 204


async def test_email_comparison_ignores_case(client: httpx.AsyncClient) -> None:
    email = new_email()
    assert (await register(client, email)).status_code == 202
    assert (await login(client, email.upper())).status_code == 204


# --- Réponses uniformes --------------------------------------------------------------------


def _comparable(response: httpx.Response) -> tuple[int, bytes, list[tuple[str, str]]]:
    headers = sorted(
        (k, v) for k, v in response.headers.items() if k.lower() not in {"date", "content-length"}
    )
    return response.status_code, response.content, headers


async def test_unknown_user_and_wrong_password_get_the_same_response(
    client: httpx.AsyncClient,
) -> None:
    email = new_email()
    assert (await register(client, email)).status_code == 202
    wrong = await login(client, email, "not the right password")
    unknown = await login(client, new_email("ghost"), "not the right password")
    assert wrong.status_code == 401
    assert wrong.json() == INVALID_CREDENTIALS
    assert _comparable(wrong) == _comparable(unknown)
    assert not set_cookies(wrong)


async def test_unknown_user_costs_one_password_verification_too(
    client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Hachage factice : un e-mail inconnu coûte exactement une vérification argon2id."""
    from clearsoc_api.security import passwords

    calls: list[str] = []
    original = passwords.PasswordHasher.verify

    def spy(self: Any, hashed: str, password: str) -> bool:
        calls.append(hashed[:9])
        return original(self, hashed, password)

    monkeypatch.setattr(passwords.PasswordHasher, "verify", spy)
    email = new_email()
    assert (await register(client, email)).status_code == 202
    calls.clear()
    await login(client, email, "wrong password!!")
    await login(client, new_email("ghost"), "wrong password!!")
    assert calls == ["$argon2id", "$argon2id"]


async def test_registering_an_existing_email_reveals_nothing(
    client: httpx.AsyncClient, seed_sessions: Sessions
) -> None:
    email = new_email()
    first = await register(client, email)
    again = await register(client, email.upper(), "another password 123")
    assert first.status_code == again.status_code == 202
    assert _comparable(first) == _comparable(again)
    async with seed_sessions() as session:
        count = (
            await session.execute(
                text("SELECT count(*) FROM users WHERE lower(email) = :e"), {"e": email}
            )
        ).scalar_one()
    assert count == 1
    # Le mot de passe d'origine reste le seul valable.
    assert (await login(client, email, "another password 123")).status_code == 401


async def test_auth_responses_are_never_cached(client: httpx.AsyncClient) -> None:
    email = new_email()
    responses = [
        await register(client, email),
        await login(client, email, "wrong password!!"),
        await login(client, email),
        await _refresh(client),
        await client.get(ME),
        await client.post(LOGOUT, headers=csrf(client), json={}),
    ]
    for response in responses:
        assert response.headers.get("cache-control") == "no-store", response.request.url


# --- Verrouillage progressif ------------------------------------------------------------------


async def _fail(client: httpx.AsyncClient, email: str, times: int) -> list[int]:
    return [(await login(client, email, "wrong password!!")).status_code for _ in range(times)]


async def test_account_is_locked_after_repeated_failures(client: httpx.AsyncClient) -> None:
    email = new_email()
    assert (await register(client, email)).status_code == 202
    assert await _fail(client, email, 5) == [401] * 5
    locked = await login(client, email)  # même le BON mot de passe est refusé
    assert locked.status_code == 429
    assert locked.json() == TOO_MANY_ATTEMPTS
    assert int(locked.headers["retry-after"]) >= 1
    assert not set_cookies(locked)


async def test_unknown_email_is_locked_exactly_like_a_real_account(
    make_client: ClientFactory,
) -> None:
    """Le verrou est compté sur l'e-mail SAISI : il ne dit pas si le compte existe."""
    real = await make_client(ip="198.51.100.10")
    ghost = await make_client(ip="198.51.100.11")
    email = new_email()
    assert (await register(real, email)).status_code == 202
    real_codes = await _fail(real, email, 6)
    ghost_codes = await _fail(ghost, new_email("ghost"), 6)
    assert real_codes == ghost_codes == [401] * 5 + [429]
    real_locked = await login(real, email)
    ghost_locked = await login(ghost, new_email("ghost2"))
    assert real_locked.status_code == 429
    assert ghost_locked.status_code == 401  # un autre e-mail inconnu n'est pas verrouillé


async def test_lock_follows_the_email_across_ips(
    make_client: ClientFactory,
) -> None:
    email = new_email()
    first = await make_client(ip="198.51.100.20")
    assert (await register(first, email)).status_code == 202
    await _fail(first, email, 5)
    other_ip = await make_client(ip="198.51.100.21")
    assert (await login(other_ip, email)).status_code == 429


async def test_lock_is_progressive_then_expires(
    client: httpx.AsyncClient, clock: MutableClock
) -> None:
    email = new_email()
    assert (await register(client, email)).status_code == 202
    await _fail(client, email, 5)
    first = await login(client, email)
    assert first.status_code == 429
    first_wait = int(first.headers["retry-after"])
    assert 50 <= first_wait <= 60
    clock.advance(first_wait + 1)
    # Un nouvel échec après le premier verrou : verrou plus long.
    assert (await login(client, email, "wrong password!!")).status_code == 401
    second = await login(client, email)
    assert second.status_code == 429
    assert int(second.headers["retry-after"]) > first_wait
    clock.advance(16 * 60)
    assert (await login(client, email)).status_code == 204


async def test_successful_login_resets_the_email_counter(client: httpx.AsyncClient) -> None:
    email = new_email()
    assert (await register(client, email)).status_code == 202
    await _fail(client, email, 4)
    assert (await login(client, email)).status_code == 204
    assert await _fail(client, email, 4) == [401] * 4
    assert (await login(client, email)).status_code == 204


async def test_ip_is_locked_after_failures_on_many_emails(make_client: ClientFactory) -> None:
    """Credential stuffing : une IP qui essaie beaucoup d'e-mails différents est bloquée."""
    attacker = await make_client(ip="198.51.100.30")
    for _ in range(20):
        await login(attacker, new_email("stuffing"), "wrong password!!")
    victim = new_email()
    assert (await register(await make_client(ip="198.51.100.31"), victim)).status_code == 202
    assert (await login(attacker, victim)).status_code == 429
    # La victime, depuis son IP, n'est pas bloquée.
    assert (await login(await make_client(ip="198.51.100.32"), victim)).status_code == 204


async def test_auth_routes_are_rate_limited_per_ip(
    make_app: Any, make_client: ClientFactory, auth_settings: AuthSettings
) -> None:
    import dataclasses

    strict = dataclasses.replace(auth_settings, auth_ip_limit=RateLimitRule(3, 60))
    client = await make_client(ip="198.51.100.40", app=make_app(auth=strict))
    codes = [(await register(client, new_email())).status_code for _ in range(4)]
    assert codes == [202, 202, 202, 429]
    assert (await login(client, new_email())).status_code == 429


async def test_lockout_is_journaled_without_secrets(
    client: httpx.AsyncClient, seed_sessions: Sessions
) -> None:
    email = new_email()
    assert (await register(client, email)).status_code == 202
    await _fail(client, email, 5)
    await login(client, email)
    events = await _events(seed_sessions)
    locked = [e for e in events if e.event == "login_locked"]
    assert locked
    dump = repr(events)
    assert "wrong password" not in dump
    assert PASSWORD not in dump
    assert email not in dump  # l'e-mail saisi n'est gardé qu'en empreinte


# --- Session : cookies, refresh, réutilisation ------------------------------------------------


async def test_login_sets_hardened_cookies(client: httpx.AsyncClient) -> None:
    email = new_email()
    assert (await register(client, email)).status_code == 202
    cookies = set_cookies(await login(client, email))
    assert set(cookies) == {ACCESS, REFRESH, CSRF}
    access, refresh, token = cookies[ACCESS], cookies[REFRESH], cookies[CSRF]
    assert access | {"value": ""} == {
        "value": "",
        "path": "/",
        "samesite": "lax",
        "max-age": "900",
        "httponly": True,
        "secure": True,
    }
    assert refresh["path"] == REFRESH_PATH
    assert refresh["samesite"] == "strict"
    assert refresh["httponly"] is True
    assert refresh["secure"] is True
    assert "domain" not in refresh
    assert "domain" not in access
    # Le jeton CSRF doit être lisible par le front (double soumission).
    assert token["httponly"] is False
    assert token["secure"] is True
    assert token["path"] == "/"


async def test_access_token_lives_15_minutes(client: httpx.AsyncClient) -> None:
    await signed_up(client)
    claims = access_claims(client)
    assert claims["exp"] - claims["iat"] == 15 * 60
    assert {"sub", "org", "sid", "iat", "exp", "iss", "aud"} <= set(claims)


async def test_expired_access_token_is_refused(
    client: httpx.AsyncClient, clock: MutableClock
) -> None:
    await signed_up(client)
    assert (await client.get(ME)).status_code == 200
    clock.advance(15 * 60 + 1)
    response = await client.get(ME)
    assert response.status_code == 401
    assert response.json() == UNAUTHORIZED


@pytest.mark.parametrize("forgery", ["other-secret", "alg-none", "garbage", "missing-org"])
async def test_forged_access_tokens_are_refused(client: httpx.AsyncClient, forgery: str) -> None:
    await signed_up(client)
    claims = access_claims(client)
    if forgery == "other-secret":
        token = mint_access(claims, secret="x" * 48)
    elif forgery == "alg-none":
        token = mint_access(claims, secret="", alg="none")
    elif forgery == "garbage":
        token = "not.a.jwt"
    else:
        token = mint_access({k: v for k, v in claims.items() if k != "org"})
    response = await raw_request(client, "GET", ME, cookies={ACCESS: token})
    assert response.status_code == 401
    assert response.json() == UNAUTHORIZED


async def test_token_for_an_organization_the_user_is_not_in_is_refused(
    make_client: ClientFactory,
) -> None:
    """Un jeton valide (bonne signature) dont l'organisation n'est pas celle de l'utilisateur."""
    alice = await make_client(ip="198.51.100.50")
    bob = await make_client(ip="198.51.100.51")
    await signed_up(alice, "alice")
    await signed_up(bob, "bob")
    forged = access_claims(alice) | {"org": access_claims(bob)["org"]}
    response = await raw_request(alice, "GET", ME, cookies={ACCESS: mint_access(forged)})
    assert response.status_code == 401
    assert response.json() == UNAUTHORIZED


async def test_refresh_rotates_the_token(client: httpx.AsyncClient) -> None:
    await signed_up(client)
    before = client.cookies.get(REFRESH)
    response = await _refresh(client)
    assert response.status_code == 204, response.text
    after = set_cookies(response)
    assert after[REFRESH]["value"] != before
    assert after[ACCESS]["value"]
    assert (await client.get(ME)).status_code == 200


async def test_replayed_refresh_revokes_the_whole_family(
    client: httpx.AsyncClient, seed_sessions: Sessions
) -> None:
    await signed_up(client)
    stolen = client.cookies.get(REFRESH)
    token = client.cookies.get(CSRF)
    assert (await _refresh(client)).status_code == 204  # l'utilisateur légitime tourne
    legit_refresh = client.cookies.get(REFRESH)

    replay = await raw_request(
        client,
        "POST",
        REFRESH_PATH,
        cookies={REFRESH: str(stolen), CSRF: str(token)},
        headers={CSRF_HEADER: str(token)},
    )
    assert replay.status_code == 401
    assert replay.json() == UNAUTHORIZED

    # Toute la famille est révoquée : le jeton légitime suivant et l'accès en cours aussi.
    again = await raw_request(
        client,
        "POST",
        REFRESH_PATH,
        cookies={REFRESH: str(legit_refresh), CSRF: str(token)},
        headers={CSRF_HEADER: str(token)},
    )
    assert again.status_code == 401
    assert (await client.get(ME)).status_code == 401
    assert "refresh_reuse_detected" in [e.event for e in await _events(seed_sessions)]


async def test_concurrent_use_of_one_refresh_token_is_reuse(client: httpx.AsyncClient) -> None:
    """Deux rotations simultanées du même jeton : une seule réussit, la famille tombe."""
    await signed_up(client)
    token = str(client.cookies.get(CSRF))
    refresh = str(client.cookies.get(REFRESH))

    async def attempt() -> int:
        response = await raw_request(
            client,
            "POST",
            REFRESH_PATH,
            cookies={REFRESH: refresh, CSRF: token},
            headers={CSRF_HEADER: token},
        )
        return response.status_code

    codes = sorted(await asyncio.gather(attempt(), attempt()))
    assert codes == [204, 401]


async def test_unknown_refresh_token_is_refused(client: httpx.AsyncClient) -> None:
    await signed_up(client)
    token = str(client.cookies.get(CSRF))
    response = await raw_request(
        client,
        "POST",
        REFRESH_PATH,
        cookies={REFRESH: "forged-" + uuid.uuid4().hex, CSRF: token},
        headers={CSRF_HEADER: token},
    )
    assert response.status_code == 401


async def test_refresh_token_expires(client: httpx.AsyncClient, clock: MutableClock) -> None:
    await signed_up(client)
    clock.advance(7 * 24 * 3600 + 1)
    assert (await _refresh(client)).status_code == 401


# --- CSRF et Origin ---------------------------------------------------------------------------


@pytest.mark.parametrize("case", ["absent", "wrong", "cookie-only", "other-session"])
async def test_mutations_require_the_csrf_token_of_the_session(
    make_client: ClientFactory, case: str
) -> None:
    client = await make_client(ip="198.51.100.60")
    other = await make_client(ip="198.51.100.61")
    await signed_up(client)
    await signed_up(other)
    headers = {
        "absent": {},
        "wrong": {CSRF_HEADER: "x" * 43},
        "cookie-only": {},
        "other-session": {CSRF_HEADER: str(other.cookies.get(CSRF))},
    }[case]
    for path, body in ((LOGOUT, {}), (REFRESH_PATH, None)):
        response = await client.post(path, headers=headers, json=body)
        assert response.status_code == 403, (path, response.text)
        assert response.json() == CSRF_REJECTED
    # La session est intacte : rien n'a été fait.
    assert (await client.get(ME)).status_code == 200


@pytest.mark.parametrize(
    "origin", ["https://evil.example", "null", "https://app.clearsoc.test.evil.example", None]
)
async def test_mutations_require_the_front_origin(
    client: httpx.AsyncClient, origin: str | None
) -> None:
    email = await signed_up(client)
    headers = dict(csrf(client))
    if origin is None:
        client.headers.pop("Origin")
    else:
        headers["Origin"] = origin
    for path, body in (
        (LOGOUT, {}),
        (f"{PREFIX}/auth/login", {"email": email, "password": PASSWORD}),
        (f"{PREFIX}/auth/register", {"email": new_email(), "password": PASSWORD, "name": "X"}),
    ):
        response = await client.post(path, headers=headers, json=body)
        assert response.status_code == 403, (path, response.text)
        assert response.json() == {"error": "origin"}


@pytest.mark.parametrize("content_type", ["text/plain", "application/x-www-form-urlencoded"])
async def test_login_only_accepts_json(client: httpx.AsyncClient, content_type: str) -> None:
    """Un formulaire d'un autre site ne peut envoyer que ces types sans pré-vol CORS."""
    email = new_email()
    assert (await register(client, email)).status_code == 202
    body = f'{{"email": "{email}", "password": "{PASSWORD}"}}'
    response = await client.post(
        f"{PREFIX}/auth/login", content=body, headers={"Content-Type": content_type}
    )
    assert response.status_code == 422
    assert not set_cookies(response)


async def test_reads_do_not_need_csrf(client: httpx.AsyncClient) -> None:
    await signed_up(client)
    assert (await client.get(ME)).status_code == 200


async def test_cors_allows_only_the_front_origin(client: httpx.AsyncClient) -> None:
    preflight = {"Access-Control-Request-Method": "POST"}
    ok = await client.options(LOGOUT, headers={**preflight, "Origin": APP_ORIGIN})
    assert ok.headers.get("access-control-allow-origin") == APP_ORIGIN
    assert ok.headers.get("access-control-allow-credentials") == "true"
    evil = await client.options(LOGOUT, headers={**preflight, "Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in evil.headers
    simple = await client.get(ME, headers={"Origin": "https://evil.example"})
    assert simple.headers.get("access-control-allow-origin") in (None, APP_ORIGIN)
    assert "*" not in simple.headers.get("access-control-allow-origin", "")


# --- Déconnexion et changement de mot de passe -----------------------------------------------


async def test_logout_ends_the_current_session_only(
    make_client: ClientFactory, seed_sessions: Sessions
) -> None:
    laptop = await make_client(ip="198.51.100.70")
    phone = await make_client(ip="198.51.100.71")
    email = await signed_up(laptop)
    assert (await login(phone, email)).status_code == 204

    response = await laptop.post(LOGOUT, headers=csrf(laptop), json={})
    assert response.status_code == 204
    cleared = set_cookies(response)
    assert {ACCESS, REFRESH, CSRF} <= set(cleared)
    assert all(c["value"] == "" for c in cleared.values())
    assert (await laptop.get(ME)).status_code == 401
    assert (await _refresh(laptop)).status_code in (401, 403)
    # L'autre appareil reste connecté.
    assert (await phone.get(ME)).status_code == 200
    assert (await _refresh(phone)).status_code == 204


async def test_logout_everywhere_ends_every_session(
    make_client: ClientFactory, seed_sessions: Sessions
) -> None:
    laptop = await make_client(ip="198.51.100.72")
    phone = await make_client(ip="198.51.100.73")
    email = await signed_up(laptop)
    assert (await login(phone, email)).status_code == 204
    phone_refresh = str(phone.cookies.get(REFRESH))
    phone_csrf = str(phone.cookies.get(CSRF))

    response = await laptop.post(LOGOUT, headers=csrf(laptop), json={"allSessions": True})
    assert response.status_code == 204
    assert (await phone.get(ME)).status_code == 401  # l'accès en cours tombe aussi
    replay = await raw_request(
        phone,
        "POST",
        REFRESH_PATH,
        cookies={REFRESH: phone_refresh, CSRF: phone_csrf},
        headers={CSRF_HEADER: phone_csrf},
    )
    assert replay.status_code == 401
    assert "logout_all" in [e.event for e in await _events(seed_sessions)]


async def test_password_change_revokes_every_refresh_token(
    make_client: ClientFactory, seed_sessions: Sessions
) -> None:
    laptop = await make_client(ip="198.51.100.74")
    phone = await make_client(ip="198.51.100.75")
    email = await signed_up(laptop)
    assert (await login(phone, email)).status_code == 204
    new_password = "a brand new passphrase 42"

    response = await laptop.post(
        PASSWORD_CHANGE,
        headers=csrf(laptop),
        json={"currentPassword": PASSWORD, "newPassword": new_password},
    )
    assert response.status_code == 204, response.text
    # L'appareil qui a changé le mot de passe reçoit une nouvelle session.
    assert (await laptop.get(ME)).status_code == 200
    assert (await phone.get(ME)).status_code == 401
    assert (await _refresh(phone)).status_code == 401
    assert (await login(phone, email)).status_code == 401
    assert (await login(phone, email, new_password)).status_code == 204


async def test_password_change_needs_the_current_password(client: httpx.AsyncClient) -> None:
    await signed_up(client)
    response = await client.post(
        PASSWORD_CHANGE,
        headers=csrf(client),
        json={"currentPassword": "not my password", "newPassword": "whatever passphrase"},
    )
    assert response.status_code == 401
    assert response.json() == INVALID_CREDENTIALS
    assert (await client.get(ME)).status_code == 200


async def test_login_is_journaled_without_secrets(
    client: httpx.AsyncClient, seed_sessions: Sessions
) -> None:
    await signed_up(client)
    refresh = str(client.cookies.get(REFRESH))
    access = str(client.cookies.get(ACCESS))
    events = await _events(seed_sessions)
    assert "login_succeeded" in [e.event for e in events]
    dump = repr(events)
    for secret in (PASSWORD, refresh, access, str(client.cookies.get(CSRF)), JWT_SECRET):
        assert secret not in dump


async def test_auth_journal_is_append_only_for_the_api(seed_sessions: Sessions) -> None:
    async with seed_sessions() as session:
        privileges = (
            (
                await session.execute(
                    text(
                        "SELECT has_table_privilege('clearsoc_api', 'auth_events', p)"
                        " FROM unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE']) p"
                    )
                )
            )
            .scalars()
            .all()
        )
    assert privileges == [False, True, False, False, False]


# --- Réglages ------------------------------------------------------------------------------------


def test_insecure_cookie_mode_is_refused_outside_localhost() -> None:
    with pytest.raises(AuthSettingsError, match="développement local"):
        AuthSettings(
            jwt_secret=JWT_SECRET,
            app_origin="https://app.clearsoc.io",
            cookie_mode=CookieMode.INSECURE_DEV,
        )
    dev = AuthSettings(
        jwt_secret=JWT_SECRET,
        app_origin="http://localhost:3000",
        cookie_mode=CookieMode.INSECURE_DEV,
    )
    assert dev.access_cookie == "clearsoc_access"


def test_defaults_are_secure() -> None:
    settings = AuthSettings.from_env({"JWT_SECRET": JWT_SECRET, "APP_ORIGIN": APP_ORIGIN})
    assert settings.cookie_mode is CookieMode.SECURE
    assert settings.access_cookie.startswith("__Host-")
    assert settings.refresh_cookie.startswith("__Secure-")


@pytest.mark.parametrize("origin", ["*", "https://*.clearsoc.io", "https://app.io/path", ""])
def test_cors_origin_must_be_exact(origin: str) -> None:
    with pytest.raises(AuthSettingsError):
        AuthSettings(jwt_secret=JWT_SECRET, app_origin=origin)


def test_weak_jwt_secret_is_refused() -> None:
    with pytest.raises(AuthSettingsError):
        AuthSettings(jwt_secret="short", app_origin=APP_ORIGIN)

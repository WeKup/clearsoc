"""Outils des tests d'authentification (importable par nom).

Les jetons sont relus ici avec PyJWT et les cookies analysés à la main : les tests ne
réutilisent pas le code qu'ils contrôlent.
"""

import uuid
from http.cookies import SimpleCookie
from typing import Any

import httpx
import jwt

from api_support import JWT_SECRET

PREFIX = "/api/v1"
ACCESS = "__Host-clearsoc_access"
REFRESH = "__Secure-clearsoc_refresh"
CSRF = "__Host-clearsoc_csrf"
CSRF_HEADER = "X-CSRF-Token"
REFRESH_PATH = f"{PREFIX}/auth/refresh"

PASSWORD = "correct horse battery staple"

INVALID_CREDENTIALS = {"error": "invalid_credentials"}
TOO_MANY_ATTEMPTS = {"error": "too_many_attempts"}
UNAUTHORIZED = {"error": "unauthorized"}
CSRF_REJECTED = {"error": "csrf"}
NOT_FOUND = {"error": "not_found"}


def new_email(label: str = "user") -> str:
    return f"{label}-{uuid.uuid4().hex[:10]}@example.com"


async def register(
    client: httpx.AsyncClient,
    email: str,
    password: str = PASSWORD,
    *,
    name: str = "Camille Martin",
    organization: str | None = None,
) -> httpx.Response:
    body: dict[str, Any] = {"email": email, "password": password, "name": name}
    if organization is not None:
        body["organization"] = organization
    return await client.post(f"{PREFIX}/auth/register", json=body)


async def login(client: httpx.AsyncClient, email: str, password: str = PASSWORD) -> httpx.Response:
    return await client.post(f"{PREFIX}/auth/login", json={"email": email, "password": password})


async def signed_up(client: httpx.AsyncClient, label: str = "user") -> str:
    """Inscrit puis connecte un utilisateur sur ce client. Renvoie son e-mail."""
    email = new_email(label)
    assert (await register(client, email)).status_code == 202
    response = await login(client, email)
    assert response.status_code == 204, response.text
    return email


def csrf(client: httpx.AsyncClient) -> dict[str, str]:
    return {CSRF_HEADER: client.cookies.get(CSRF) or ""}


def set_cookies(response: httpx.Response) -> dict[str, dict[str, str | bool]]:
    """Les Set-Cookie d'une réponse : nom → attributs (valeur sous `value`)."""
    found: dict[str, dict[str, str | bool]] = {}
    for header in response.headers.get_list("set-cookie"):
        parsed: SimpleCookie = SimpleCookie()
        parsed.load(header)
        for name, morsel in parsed.items():
            attributes: dict[str, str | bool] = {"value": morsel.value}
            for key in ("path", "samesite", "max-age", "domain", "expires"):
                if morsel[key]:
                    attributes[key] = str(morsel[key])
            attributes["httponly"] = bool(morsel["httponly"])
            attributes["secure"] = bool(morsel["secure"])
            found[name] = attributes
    return found


def access_claims(client: httpx.AsyncClient) -> dict[str, Any]:
    token = client.cookies.get(ACCESS)
    assert token, "pas de cookie d'accès"
    return jwt.decode(token, options={"verify_signature": False})


def mint_access(claims: dict[str, Any], secret: str = JWT_SECRET, alg: str = "HS256") -> str:
    return jwt.encode(claims, secret, algorithm=alg)


async def raw_request(
    client: httpx.AsyncClient,
    method: str,
    path: str,
    *,
    cookies: dict[str, str],
    headers: dict[str, str] | None = None,
    json_body: Any = None,
) -> httpx.Response:
    """Requête avec EXACTEMENT ces cookies (le pot du client est ignoré)."""
    cookie = "; ".join(f"{k}={v}" for k, v in cookies.items())
    request = client.build_request(
        method, path, headers={"Cookie": cookie, **(headers or {})}, json=json_body
    )
    # Le pot de cookies du client ajouterait les siens : on les retire de la requête.
    request.headers["Cookie"] = cookie
    return await client.send(request)

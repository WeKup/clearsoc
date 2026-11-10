"""Cookies de session : un seul endroit les pose et les efface, avec les mêmes attributs.

| Cookie  | Nom (production)            | HttpOnly | SameSite | Path                  |
|---------|-----------------------------|----------|----------|-----------------------|
| accès   | `__Host-clearsoc_access`    | oui      | Lax      | /                     |
| refresh | `__Secure-clearsoc_refresh` | oui      | Strict   | /api/v1/auth/refresh  |
| CSRF    | `__Host-clearsoc_csrf`      | NON      | Strict   | /                     |

Tous `Secure`, aucun `Domain`. Le jeton CSRF doit être lisible par le front (double
soumission) ; il ne donne aucun accès seul. En mode `insecure-dev` (localhost uniquement),
mêmes attributs sans `Secure` et sans préfixe (un navigateur refuse un préfixe sans Secure).
"""

from starlette.responses import Response

from .settings import AuthSettings

REFRESH_PATH = "/api/v1/auth/refresh"


def set_session_cookies(
    response: Response,
    settings: AuthSettings,
    *,
    access: str,
    refresh: str | None,
    csrf: str,
) -> None:
    secure = settings.secure
    response.set_cookie(
        settings.access_cookie,
        access,
        max_age=settings.access_ttl_seconds,
        path="/",
        secure=secure,
        httponly=True,
        samesite="lax",
    )
    if refresh is not None:
        response.set_cookie(
            settings.refresh_cookie,
            refresh,
            max_age=settings.refresh_ttl_seconds,
            path=REFRESH_PATH,
            secure=secure,
            httponly=True,
            samesite="strict",
        )
    response.set_cookie(
        settings.csrf_cookie,
        csrf,
        max_age=settings.refresh_ttl_seconds,
        path="/",
        secure=secure,
        httponly=False,
        samesite="strict",
    )


def clear_session_cookies(response: Response, settings: AuthSettings) -> None:
    secure = settings.secure
    response.delete_cookie(
        settings.access_cookie, path="/", secure=secure, httponly=True, samesite="lax"
    )
    response.delete_cookie(
        settings.refresh_cookie, path=REFRESH_PATH, secure=secure, httponly=True, samesite="strict"
    )
    response.delete_cookie(
        settings.csrf_cookie, path="/", secure=secure, httponly=False, samesite="strict"
    )

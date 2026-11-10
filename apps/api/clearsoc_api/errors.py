"""Format d'erreur unique de l'API : `{"error": "<code>"}`, rien d'autre.

Jamais de trace de pile, de message d'exception, de SQL ni de valeur reçue dans une réponse.
Une erreur de validation ne cite que les champs DU SCHÉMA (jamais une clé inconnue envoyée
par le client : elle peut contenir n'importe quoi, y compris un secret).
"""

import json
import logging
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.responses import Response

log = logging.getLogger("clearsoc.api")

_STATUS_CODES = {
    400: "bad_request",
    401: "unauthorized",
    403: "forbidden",
    404: "not_found",
    405: "method_not_allowed",
    409: "conflict",
    413: "payload_too_large",
    415: "unsupported_media_type",
    422: "invalid_request",
    429: "too_many_requests",
}


class ApiError(Exception):
    """Erreur prévue : statut, code stable, en-têtes éventuels (Retry-After…)."""

    def __init__(
        self,
        status: int,
        code: str | None = None,
        headers: dict[str, str] | None = None,
        *,
        fields: list[str] | None = None,
    ) -> None:
        super().__init__(code)
        self.status = status
        self.code = code or _STATUS_CODES.get(status, "error")
        self.headers = headers or {}
        # 422 : noms de champs DU SCHÉMA seulement (jamais une valeur reçue).
        self.fields = fields


def not_found() -> ApiError:
    # Une seule fabrique : une ressource d'une autre organisation, inexistante ou mal formée
    # donne exactement la même réponse.
    return ApiError(404, "not_found")


def unauthorized() -> ApiError:
    return ApiError(401, "unauthorized")


def invalid_request(*fields: str) -> ApiError:
    """422 au même format que la validation Pydantic, pour une règle vérifiée par la route."""
    return ApiError(422, "invalid_request", fields=sorted(fields))


def conflict(code: str) -> ApiError:
    return ApiError(409, code)


def error_response(
    status: int, code: str, headers: dict[str, str] | None = None, **extra: Any
) -> Response:
    return Response(
        content=json.dumps({"error": code, **extra}, separators=(",", ":")),
        status_code=status,
        media_type="application/json",
        headers={"Cache-Control": "no-store", **(headers or {})},
    )


def _fields(exc: RequestValidationError) -> list[str]:
    fields: set[str] = set()
    for error in exc.errors():
        location = [str(part) for part in error.get("loc", ())]
        if error.get("type") == "extra_forbidden":
            # Le dernier élément est la clé inconnue envoyée par le client : jamais recopiée.
            location = [*location[:-1], "<inconnu>"]
        fields.add(".".join(location))
    return sorted(fields)


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(ApiError)
    async def _api_error(_: Request, exc: ApiError) -> Response:
        if exc.fields is not None:
            return error_response(exc.status, exc.code, exc.headers, fields=exc.fields)
        return error_response(exc.status, exc.code, exc.headers)

    @app.exception_handler(RequestValidationError)
    async def _validation(_: Request, exc: RequestValidationError) -> Response:
        return error_response(422, "invalid_request", fields=_fields(exc))

    @app.exception_handler(StarletteHTTPException)
    async def _http(_: Request, exc: StarletteHTTPException) -> Response:
        code = _STATUS_CODES.get(exc.status_code, "error")
        return error_response(exc.status_code, code)

    @app.exception_handler(Exception)
    async def _unexpected(request: Request, exc: Exception) -> Response:
        # Le type seulement : le message peut contenir des données (SQL, valeurs).
        log.error(
            "Erreur inattendue sur %s %s (%s)", request.method, request.url.path, type(exc).__name__
        )
        return error_response(500, "internal")

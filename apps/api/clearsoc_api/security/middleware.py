"""Middlewares ASGI de l'API (pur ASGI : compatibles avec le flux SSE).

- `SecurityHeaders` : en-têtes de sécurité et `Cache-Control: no-store` sur toute réponse de
  l'API (authentifiée ou d'authentification).
- `UnexpectedErrors` : une exception imprévue devient un 500 sans détail, sans trace au log.
- `BodySizeLimit` : corps de requête borné avant lecture (413).
- `OriginCheck` : toute méthode qui modifie quelque chose exige l'en-tête `Origin` du front,
  exactement. Absent, `null` ou autre : 403. Seule exception, le webhook (appel de serveur à
  serveur, authentifié par sa signature HMAC).
"""

import logging

from starlette.exceptions import HTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from ..errors import error_response

log = logging.getLogger("clearsoc.api")

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

_SECURITY_HEADERS = [
    (b"cache-control", b"no-store"),
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"no-referrer"),
    (b"x-frame-options", b"DENY"),
    # L'API ne sert que du JSON : rien à charger, rien à encadrer.
    (b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'"),
    (b"cross-origin-resource-policy", b"same-origin"),
]


class SecurityHeaders:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                names = {name for name, _ in _SECURITY_HEADERS}
                headers = [(k, v) for k, v in message.get("headers", []) if k.lower() not in names]
                message["headers"] = headers + _SECURITY_HEADERS
            await send(message)

        await self.app(scope, receive, with_headers)


class OriginCheck:
    def __init__(self, app: ASGIApp, *, origin: str, prefix: str, exempt: tuple[str, ...]) -> None:
        self.app = app
        self.origin = origin
        self.prefix = prefix
        self.exempt = exempt

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if (
            scope["type"] == "http"
            and scope["method"] not in SAFE_METHODS
            and scope["path"].startswith(self.prefix)
            and not scope["path"].startswith(self.exempt)
        ):
            origins = [v for k, v in scope.get("headers", []) if k == b"origin"]
            if origins != [self.origin.encode("latin-1")]:
                await error_response(403, "origin")(scope, receive, send)
                return
        await self.app(scope, receive, send)


class BodySizeLimit:
    """Corps de requête borné, AVANT que FastAPI ne le lise.

    Un Content-Length annoncé trop grand est refusé sans rien lire ; un transfert chunked
    est coupé dès que la limite est franchie (413). Le webhook a sa propre borne, plus large
    (256 Ko), appliquée par sa route : il est exempté ici.
    """

    def __init__(self, app: ASGIApp, *, limit: int, exempt: tuple[str, ...]) -> None:
        self.app = app
        self.limit = limit
        self.exempt = exempt

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["path"].startswith(self.exempt):
            await self.app(scope, receive, send)
            return
        declared = [v for k, v in scope.get("headers", []) if k == b"content-length"]
        if declared and (
            len(declared) != 1 or not declared[0].isdigit() or int(declared[0]) > self.limit
        ):
            await error_response(413, "payload_too_large")(scope, receive, send)
            return

        received = 0
        started = False

        async def bounded_receive() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.limit:
                    raise _TooLarge()
            return message

        async def tracking_send(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, bounded_receive, tracking_send)
        except _TooLarge:
            if not started:
                await error_response(413, "payload_too_large")(scope, receive, send)


class _TooLarge(HTTPException):
    """Une HTTPException : FastAPI la laisse passer telle quelle pendant la lecture du corps
    (toute autre exception y deviendrait un 400), et le gestionnaire d'erreurs en fait le
    413 uniforme."""

    def __init__(self) -> None:
        super().__init__(status_code=413)


class UnexpectedErrors:
    """Toute exception imprévue devient le 500 uniforme `{"error": "internal"}`.

    Placé au plus près des routes. Sans lui, Starlette relance l'exception vers le serveur
    après avoir répondu, et le serveur journalise sa trace COMPLÈTE : son message peut citer
    du SQL ou des valeurs reçues. Ici, seul le type de l'exception est journalisé.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        started = False

        async def tracking_send(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, receive, tracking_send)
        except Exception as exc:  # noqa: BLE001 - frontière : rien d'imprévu ne sort
            log.error(
                "Erreur inattendue sur %s %s (%s)",
                scope.get("method"),
                scope.get("path"),
                type(exc).__name__,
            )
            if not started:
                await error_response(500, "internal")(scope, receive, send)

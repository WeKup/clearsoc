"""Client SSE de test : appelle l'application ASGI directement (importable par nom).

`httpx.ASGITransport` attend la fin du corps avant de rendre la réponse : un flux sans fin
ne s'y teste pas. Ce client envoie la requête, lit les messages `http.response.*` au fil
de l'eau, découpe les événements SSE, et simule la déconnexion du navigateur
(`http.disconnect`), comme un onglet fermé.
"""

import asyncio
import contextlib
import json
from dataclasses import dataclass, field
from typing import Any

import httpx
from fastapi import FastAPI

from api_support import APP_ORIGIN, CLIENT_IP
from auth_support import ACCESS, PREFIX

STREAM_PATH = f"{PREFIX}/stream"


@dataclass
class SseEvent:
    event: str | None = None
    id: str | None = None
    data: str | None = None
    comments: list[str] = field(default_factory=list)
    retry: int | None = None

    @property
    def payload(self) -> Any:
        return json.loads(self.data) if self.data is not None else None


def parse_block(block: str) -> SseEvent:
    event = SseEvent()
    data: list[str] = []
    for line in block.split("\n"):
        if line.startswith(":"):
            event.comments.append(line[1:].strip())
            continue
        name, _, value = line.partition(":")
        value = value.removeprefix(" ")
        if name == "event":
            event.event = value
        elif name == "id":
            event.id = value
        elif name == "data":
            data.append(value)
        elif name == "retry":
            event.retry = int(value)
    if data:
        event.data = "\n".join(data)
    return event


class SseStream:
    def __init__(
        self,
        app: FastAPI,
        *,
        access_token: str | None,
        headers: dict[str, str] | None = None,
        query: str = "",
        ip: str = CLIENT_IP,
    ) -> None:
        self.app = app
        self.access_token = access_token
        self.extra = headers or {}
        self.query = query
        self.ip = ip
        self.status: int | None = None
        self.headers: dict[str, str] = {}
        self.ended = False
        self._messages: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        self._disconnect = asyncio.Event()
        self._buffer = ""
        self._task: asyncio.Task[None] | None = None
        self._first_request = True

    async def _receive(self) -> dict[str, Any]:
        if self._first_request:
            self._first_request = False
            return {"type": "http.request", "body": b"", "more_body": False}
        await self._disconnect.wait()
        return {"type": "http.disconnect"}

    async def _send(self, message: dict[str, Any]) -> None:
        await self._messages.put(message)

    async def open(self, wait: float = 5) -> int:
        raw = [
            (b"host", b"testserver"),
            (b"origin", APP_ORIGIN.encode()),
            (b"accept", b"text/event-stream"),
        ]
        if self.access_token is not None:
            raw.append((b"cookie", f"{ACCESS}={self.access_token}".encode()))
        raw += [(k.lower().encode(), v.encode()) for k, v in self.extra.items()]
        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "GET",
            "scheme": "https",
            "path": STREAM_PATH,
            "raw_path": STREAM_PATH.encode(),
            "query_string": self.query.encode(),
            "root_path": "",
            "headers": raw,
            "client": (self.ip, 51000),
            "server": ("testserver", 443),
        }
        self._task = asyncio.create_task(self.app(scope, self._receive, self._send))
        start = await asyncio.wait_for(self._messages.get(), wait)
        assert start["type"] == "http.response.start"
        self.status = start["status"]
        self.headers = {k.decode().lower(): v.decode() for k, v in start["headers"]}
        return self.status

    async def body(self, wait: float = 5) -> bytes:
        """Corps complet d'une réponse qui n'est pas un flux (erreur)."""
        chunks = b""
        while True:
            message = await asyncio.wait_for(self._messages.get(), wait)
            chunks += message.get("body", b"")
            if not message.get("more_body", False):
                self.ended = True
                return chunks

    async def next(self, wait: float = 5) -> SseEvent:
        """Prochain bloc SSE (événement ou commentaire). Lève EOFError si le flux est fermé."""
        while "\n\n" not in self._buffer:
            if self.ended:
                raise EOFError
            message = await asyncio.wait_for(self._messages.get(), wait)
            self._buffer += message.get("body", b"").decode()
            if not message.get("more_body", False):
                self.ended = True
        block, _, self._buffer = self._buffer.partition("\n\n")
        return parse_block(block)

    async def events(self, count: int, wait: float = 5) -> list[SseEvent]:
        """Les `count` prochains ÉVÉNEMENTS (les commentaires de heartbeat sont sautés)."""
        found: list[SseEvent] = []
        while len(found) < count:
            block = await self.next(wait)
            if block.event is not None or block.data is not None:
                found.append(block)
        return found

    async def quiet(self, seconds: float) -> list[SseEvent]:
        """Événements (hors commentaires) reçus pendant `seconds` : doit souvent être vide."""
        found: list[SseEvent] = []
        loop = asyncio.get_running_loop()
        deadline = loop.time() + seconds
        while (left := deadline - loop.time()) > 0:
            try:
                block = await self.next(wait=left)
            except (TimeoutError, EOFError):
                break
            if block.event is not None or block.data is not None:
                found.append(block)
        return found

    async def until_closed(self, wait: float = 5) -> list[SseEvent]:
        """Lit jusqu'à la fermeture par le SERVEUR ; renvoie les derniers événements."""
        found: list[SseEvent] = []
        while True:
            try:
                block = await self.next(wait)
            except EOFError:
                return found
            if block.event is not None or block.data is not None:
                found.append(block)

    async def close(self) -> None:
        self._disconnect.set()
        if self._task is not None:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(self._task, 5)


def access_token(client: httpx.AsyncClient) -> str:
    token = client.cookies.get(ACCESS)
    assert token, "client non connecté"
    return token

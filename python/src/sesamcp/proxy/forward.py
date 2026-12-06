"""Transparent, streaming forwarding of /mcp to the upstream MCP server.

Only the Authorization header changes: the client's (the proxy's own token) is always dropped, and the
headers the config file's `upstream_headers` render from the grant are added. Bodies, methods, the query string
and the remaining headers pass through, and responses stream back chunk by chunk as they arrive. One
exception reads the (small) response whole first: with instructions configured, the response to
`initialize`, so the instructions can be added to it (see inject.py).
"""

import asyncio
import contextlib
import json
import logging
from collections.abc import Awaitable, Callable

import httpx

from sesamcp.proxy.inject import inject_instructions

log = logging.getLogger("sesamcp")

# RFC 9110 hop-by-hop headers, plus what httpx sets itself or we replace.
HOP_BY_HOP = {"connection", "keep-alive", "transfer-encoding", "te", "trailer", "upgrade", "proxy-authorization", "proxy-authenticate", "proxy-connection"}
REQUEST_DROP = HOP_BY_HOP | {"host", "authorization", "content-length"}


def _connection_listed(headers: list[tuple[bytes, bytes]]) -> set[str]:
    """Headers named in Connection are hop-by-hop too."""
    listed = set()
    for name, value in headers:
        if name.lower() == b"connection":
            listed |= {v.strip().lower() for v in value.decode("latin-1").split(",") if v.strip()}
    return listed


MAX_BODY = 64 * 1024 * 1024  # a file in base64 fits, and memory doesn't run out


class _TooLarge(Exception):
    pass


async def _read_body(receive) -> bytes:
    chunks, size = [], 0
    while True:
        message = await receive()
        if message["type"] == "http.disconnect":
            raise ConnectionAbortedError
        chunks.append(message.get("body", b""))
        size += len(chunks[-1])
        if size > MAX_BODY:
            raise _TooLarge
        if not message.get("more_body"):
            return b"".join(chunks)


def _is_initialize(body: bytes) -> bool:
    """A single JSON-RPC initialize request (not a batch, not invalid JSON)."""
    try:
        message = json.loads(body)
    except ValueError:
        return False
    return isinstance(message, dict) and message.get("method") == "initialize"


async def _json(send, status: int, obj: dict) -> None:
    body = json.dumps(obj).encode()
    await send(
        {"type": "http.response.start", "status": status, "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]}
    )
    await send({"type": "http.response.body", "body": body})


class Forwarder:
    """Pure ASGI app for /mcp. Expects scope["user"] from the auth middleware, carrying the grant in its
    access token's claims (mcp-login-oauth); `headers_for(grant)` says what to add upstream."""

    def __init__(
        self,
        upstream: httpx.AsyncClient,
        path: str,
        headers_for: Callable[[dict], list[tuple[bytes, bytes]]],
        instructions: str | None = None,
        reissue: Callable[[str, dict], Awaitable[dict | None]] | None = None,
    ):
        """`upstream` reaches the MCP server at `path`; `reissue`, when given, makes a refused credential again once before the call is refused."""
        self.upstream = upstream
        self.path = path
        self.headers_for = headers_for
        self.instructions = instructions
        self.reissue = reissue  # (access token, refused grant) -> the grant with its credential made again

    async def __call__(self, scope, receive, send):
        """Send one MCP request upstream with the person's headers, and stream the answer back, the house rules added to an initialize result."""
        access = scope["user"].access_token
        grant = access.claims["grant"]
        try:
            body = await _read_body(receive)
        except ConnectionAbortedError:
            return
        except _TooLarge:
            await _json(send, 413, {"error": "too large"})
            return
        try:
            response = await self._send(scope, body, grant)
            # The app refused the credential: made again where the config allows it, and the request sent once more.
            if response.status_code == 401 and self.reissue and (new := await self.reissue(access.token, grant)):
                await response.aclose()
                response = await self._send(scope, body, new)
        except httpx.HTTPError as e:
            log.warning("the upstream is unreachable: %s", type(e).__name__)
            await _json(send, 502, {"error": "upstream unreachable"})
            return
        try:
            if self.instructions and _is_initialize(body):
                await self._rewritten(response, send)
            else:
                await self._stream(response, receive, send)
        finally:
            await response.aclose()

    async def _send(self, scope, body: bytes, grant: dict) -> httpx.Response:
        added = self.headers_for(grant)
        drop = REQUEST_DROP | _connection_listed(scope["headers"]) | {k.decode("latin-1") for k, _ in added}
        headers = [(k, v) for k, v in scope["headers"] if k.decode("latin-1").lower() not in drop] + added
        query = scope.get("query_string", b"").decode("latin-1")
        request = self.upstream.build_request(scope["method"], self.path + (f"?{query}" if query else ""), headers=headers, content=body)
        return await self.upstream.send(request, stream=True)

    async def _rewritten(self, response: httpx.Response, send) -> None:
        await response.aread()  # decoded, so content-encoding goes and content-length is ours
        body = inject_instructions(response.content, response.headers.get("content-type", ""), self.instructions)
        await self._send_whole(response, body, send)

    async def _send_whole(self, response: httpx.Response, body: bytes, send) -> None:
        drop = HOP_BY_HOP | _connection_listed(response.headers.raw) | {"content-length", "content-encoding"}
        headers = [(k, v) for k, v in response.headers.raw if k.decode("latin-1").lower() not in drop]
        await send({"type": "http.response.start", "status": response.status_code, "headers": [*headers, (b"content-length", str(len(body)).encode())]})
        await send({"type": "http.response.body", "body": body})

    async def _stream(self, response: httpx.Response, receive, send) -> None:
        resp_drop = HOP_BY_HOP | _connection_listed(response.headers.raw)
        await send(
            {
                "type": "http.response.start",
                "status": response.status_code,
                "headers": [(k, v) for k, v in response.headers.raw if k.decode("latin-1").lower() not in resp_drop],
            }
        )

        async def pump():
            async for chunk in response.aiter_raw():
                await send({"type": "http.response.body", "body": chunk, "more_body": True})
            await send({"type": "http.response.body", "body": b"", "more_body": False})

        async def watch():  # a client that goes away mid-stream ends the upstream request too
            while (await receive())["type"] != "http.disconnect":
                pass

        tasks = [asyncio.create_task(pump()), asyncio.create_task(watch())]
        try:
            done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                if task is tasks[0] and (exc := task.exception()) and not isinstance(exc, OSError):
                    raise exc
        finally:
            for task in tasks:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await task

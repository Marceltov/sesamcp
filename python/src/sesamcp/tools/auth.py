"""The signed-in person's credential on every call to the app.

OAuth: the grant from the access token (`claims["grant"]`). Token mode: the raw Authorization header the
client sent, captured by TokenCaptureMiddleware, as the grant {static_variable: token}.
"""

from collections.abc import Awaitable, Callable
from contextvars import ContextVar

import httpx2
from fastmcp.server.dependencies import get_access_token

_incoming_auth: ContextVar[str | None] = ContextVar("sesamcp_incoming_auth", default=None)
OPEN_PATHS = ("/health", "/favicon.ico")


def strip_scheme(value: str) -> str:
    """The bare token from an Authorization value: clients send it raw or with `Bearer `."""
    scheme, _, rest = value.strip().partition(" ")
    return rest.strip() if scheme.lower() == "bearer" else value.strip()


class GrantAuth(httpx2.Auth):
    def __init__(self, headers_for: Callable[[dict], dict[str, str]], static_variable: str | None = None):
        self.headers_for = headers_for
        self.static_variable = static_variable

    def grant(self) -> dict:
        access = get_access_token()
        if access is not None and isinstance(access.claims.get("grant"), dict):
            return access.claims["grant"]
        raw = _incoming_auth.get()
        token = strip_scheme(raw) if raw else ""
        if token and self.static_variable:
            return {self.static_variable: token}
        raise RuntimeError("No credential for this request: the person is not signed in.")

    def auth_flow(self, request: httpx2.Request):
        request.headers.pop("Authorization", None)  # never the client's own header
        for name, value in self.headers_for(self.grant()).items():
            request.headers[name] = value
        yield request


class Reissuing(httpx2.AsyncBaseTransport):
    """Under the client: a call the app refuses (401) for a login whose credential Sesamcp can make again
    (login.oidc.credential.renew) is sent once more with the new one. Below the response hooks, so they see only
    the answer that counts: a second 401 still says to sign in again."""

    def __init__(self, inner: httpx2.AsyncBaseTransport, headers_for: Callable[[dict], dict[str, str]],
                 reissue: Callable[[str, dict], Awaitable[dict | None]]):
        self.inner = inner
        self.headers_for = headers_for
        self.reissue = reissue  # (access token, refused grant) -> the grant with its credential made again

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        access = get_access_token()
        grant = access.claims.get("grant") if access is not None else None
        if not isinstance(grant, dict):
            return await self.inner.handle_async_request(request)
        await request.aread()  # a body that can be sent twice
        response = await self.inner.handle_async_request(request)
        if response.status_code != 401 or (new := await self.reissue(access.token, grant)) is None:
            return response
        await response.aclose()
        for name in self.headers_for(grant):
            request.headers.pop(name, None)
        request.headers.update(self.headers_for(new))
        return await self.inner.handle_async_request(request)

    async def aclose(self) -> None:
        await self.inner.aclose()


class TokenCaptureMiddleware:
    """Token mode's gate: a request to the MCP endpoint needs an Authorization header, which is kept for
    the call to the app; the app decides whether it is valid. Pure ASGI, so streaming is not buffered."""

    def __init__(self, app, open_paths: tuple[str, ...] = OPEN_PATHS):
        self.app = app
        self.open_paths = open_paths

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope.get("path") in self.open_paths:
            await self.app(scope, receive, send)
            return
        authorization = dict(scope.get("headers") or []).get(b"authorization", b"").decode("latin-1")
        if not authorization:
            await send({"type": "http.response.start", "status": 401,
                        "headers": [(b"content-type", b"application/json"), (b"www-authenticate", b"Bearer")]})
            await send({"type": "http.response.body", "body": b'{"error":"missing Authorization header"}'})
            return
        token = _incoming_auth.set(authorization)
        try:
            await self.app(scope, receive, send)
        finally:
            _incoming_auth.reset(token)

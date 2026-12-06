"""Header normalisation for servers whose clients send a raw token without the Bearer scheme, and the Origin check."""

from urllib.parse import urlsplit


class BearerPrefixMiddleware:
    """Pure ASGI: turn `Authorization: <token>` (no scheme, as ETAPI clients send it) into
    `Authorization: Bearer <token>`, the only form FastMCP's auth middleware reads. Any scheme
    (`Bearer …`, `Basic …`) and non-HTTP scopes pass through unchanged."""

    def __init__(self, app):
        """`app` is the ASGI app behind it."""
        self.app = app

    async def __call__(self, scope, receive, send):
        """Add the Bearer scheme to a bare Authorization token, then pass the request on."""
        if scope["type"] == "http":
            headers = [
                (name, b"Bearer " + value.strip() if name == b"authorization" and value.strip() and b" " not in value.strip() else value)
                for name, value in scope.get("headers") or []
            ]
            scope = {**scope, "headers": headers}
        await self.app(scope, receive, send)


class OriginMiddleware:
    """Pure ASGI: a page of another site can't drive the MCP endpoint, whatever token it holds. A request without an Origin (every
    client that is no browser page) passes; one with another origin than ours, `null` included, is refused before any token is read."""

    def __init__(self, app, base_url: str, path: str):
        """`app` is the ASGI app behind it; the check is for requests to `path` on `base_url`'s origin."""
        self.app, self.path = app, path.rstrip("/")
        u = urlsplit(str(base_url))
        self.origin = f"{u.scheme}://{u.netloc}".lower().encode()

    async def __call__(self, scope, receive, send):
        """Refuse a request to the MCP endpoint from another origin with 403; pass everything else on."""
        if scope["type"] == "http" and (scope["path"] == self.path or scope["path"].startswith(self.path + "/")):
            for name, value in scope.get("headers") or []:
                if name == b"origin" and value.lower() != self.origin:
                    body = b'{"jsonrpc":"2.0","error":{"code":-32600,"message":"forbidden origin"}}'
                    await send({"type": "http.response.start", "status": 403, "headers": [(b"content-type", b"application/json")]})
                    await send({"type": "http.response.body", "body": body})
                    return
        await self.app(scope, receive, send)

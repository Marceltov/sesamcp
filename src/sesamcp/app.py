"""Proxy mode: the sign-in, the auth gate on /mcp, /health and /favicon.ico in front of an MCP server.

Everything about the upstream (the login page, how a login is checked, what is added to each request)
comes from the config file; see config.py and login.py.
"""

import contextlib
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from fastmcp.server.auth.middleware import RequireAuthMiddleware
from mcp.server.auth.routes import build_resource_metadata_url
from pydantic import AnyHttpUrl
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response
from starlette.routing import Route

from sesamcp.config import Config
from sesamcp.credentials import headers_for
from sesamcp.login import build_provider
from sesamcp.proxy.forward import Forwarder
from sesamcp.signin import BearerPrefixMiddleware

MCP_PATH = "/mcp"

__all__ = ["MCP_PATH", "build_app", "build_provider", "build_proxy_app"]


def build_proxy_app(config: Config, store_dir: Path = Path("/data/oauth"),
                    transport: httpx.AsyncBaseTransport | None = None, **provider_overrides):
    """`transport` and `provider_overrides` are for tests (a fake upstream, failed_login_delay=0)."""
    service = config.service
    parts = urlsplit(service.upstream)
    # No total timeout: event streams and long tool calls stay open as long as the upstream keeps them.
    client = httpx.AsyncClient(base_url=f"{parts.scheme}://{parts.netloc}", transport=transport,
                               timeout=httpx.Timeout(connect=10, read=None, write=60, pool=10))
    provider = build_provider(config, client, store_dir, **provider_overrides)
    metadata_url = build_resource_metadata_url(AnyHttpUrl(config.base_url + MCP_PATH))
    forwarder = Forwarder(client, parts.path or "/", lambda grant: headers_for(service, grant),
                          service.instructions)
    gate = RequireAuthMiddleware(forwarder, provider.required_scopes or [], metadata_url)

    async def health(_: Request) -> JSONResponse:
        if not service.health:
            return JSONResponse({"status": "ok"})
        try:
            ok = (await client.get(service.health, timeout=5)).is_success
        except httpx.HTTPError:
            ok = False
        return JSONResponse({"status": "ok", "upstream": "ok" if ok else "unreachable"})

    async def favicon(_: Request) -> Response:
        # Clients that take a connector's icon from its domain's favicon get the upstream app's.
        if not service.favicon:
            return Response(status_code=404)
        return RedirectResponse(str(service.favicon), status_code=302)

    @contextlib.asynccontextmanager
    async def lifespan(_):
        yield
        await client.aclose()

    app = Starlette(routes=[*provider.get_routes(mcp_path=MCP_PATH), Route("/health", health),
                            Route("/favicon.ico", favicon), Route(MCP_PATH, gate, methods=["GET", "POST", "DELETE"])],
                    middleware=provider.get_middleware(), lifespan=lifespan)
    return BearerPrefixMiddleware(app)


build_app = build_proxy_app  # mcp-login-proxy's name

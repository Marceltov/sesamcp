"""The library: an MCP server whose tools are generated from an API's OpenAPI spec, each call made with
the signed-in person's own credential.

    mcp = build_server(name="Pets MCP", service_name="Pets", spec=spec, api_url="http://pets/api",
                       headers_for=lambda grant: {"Authorization": f"Bearer {grant['api_key']}"},
                       toolsets={"pets"}, auth=provider, static_variable="api_key")
    serve(mcp, resolve_auth_mode(os.environ))

`auth` is a sesamcp.signin.LoginOAuthProvider (sesamcp.login.build_provider makes one from a config);
without it the server takes the app's own token in the Authorization header (token mode).
"""

import logging
import os
import sys
from collections.abc import Awaitable, Callable, Collection, Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx2
import uvicorn
from fastmcp import FastMCP
from fastmcp.server.providers.openapi import OpenAPITool
from mcp.server.auth.routes import validate_issuer_url
from mcp.types import Icon
from pydantic import AnyHttpUrl
from starlette.requests import Request
from starlette.responses import PlainTextResponse, RedirectResponse, Response

from sesamcp.signin import BearerPrefixMiddleware, LoginOAuthProvider, OriginMiddleware
from sesamcp.tools.auth import GrantAuth, TokenCaptureMiddleware
from sesamcp.tools.body import pass_undeclared
from sesamcp.tools.describe import describer
from sesamcp.tools.discovery import add_discovery
from sesamcp.tools.files import MAX_FILE_BYTES, answer_files, file_hook
from sesamcp.tools.redact import redact_hook
from sesamcp.tools.refusal import refusal_hook
from sesamcp.tools.select import select_operations
from sesamcp.tools.upload import MAX_UPLOAD_BYTES, Fetcher, add_create_upload, drop_upload_id, register_upload_route, take_files, takes_upload_id
from sesamcp.uploads import Uploads

log = logging.getLogger("sesamcp")

# The HTTP clients log the URL of every request, and a query can hold a credential or what a person looked for.
for _client in ("httpx", "httpx2"):
    if logging.getLogger(_client).level == logging.NOTSET:
        logging.getLogger(_client).setLevel(logging.WARNING)

AUTH_MODES = ("token", "oauth", "both")
HEALTH_PATH = "/health"
FAVICON_PATH = "/favicon.ico"
DEFAULT_HOST, DEFAULT_PORT, DEFAULT_PATH = "0.0.0.0", 8081, "/mcp"


def build_server(
    *,
    name: str,
    service_name: str,
    spec: dict,
    headers_for: Callable[[dict], dict[str, str]],
    toolsets: set[str] | None,
    api_url: str | None = None,
    auth: LoginOAuthProvider | None = None,
    static_variable: str | None = None,
    never_exposed: tuple[str, ...] = (),
    toolset_prefix: str = "",
    guides: Mapping[str, str] = {},
    annotation_sets: Mapping[str, Collection[str]] = {},
    instructions: str | None = None,
    icons: list[Icon] | None = None,
    favicon: str | None = None,
    client: httpx2.AsyncClient | None = None,
    timeout: float = 60,
    permission_hint: str | None = None,
    max_file_bytes: int = MAX_FILE_BYTES,
    max_upload_bytes: int = MAX_UPLOAD_BYTES,
    uploads_dir: Path | None = None,
    fetch_hosts: Collection[str] = (),
    fetch_private: bool = False,
    fetch_transport: httpx2.AsyncBaseTransport | None = None,
    discovery: bool = False,
    direct: Collection[str] = (),
    redact: Collection[str] = (),
    mask: Mapping[str, tuple[int, int]] = {},
) -> FastMCP:
    """One tool per selected operation (see tools.select), described by tools.describe; every call carries
    `headers_for(grant)` and nothing the client sent. With `discovery`, the client lists the tools of
    tools.discovery instead of the operations, and those `direct` names besides; `redact` and `mask` name fields taken out of every JSON answer
    (tools.redact)."""
    if client is None:
        if not api_url:
            raise ValueError("build_server needs api_url or client")
        client = httpx2.AsyncClient(base_url=api_url, timeout=timeout)
    client.auth = GrantAuth(headers_for, static_variable)
    prefix = urlsplit(str(client.base_url)).path.rstrip("/")
    client.event_hooks = {
        **client.event_hooks,
        "response": [
            *client.event_hooks["response"],
            file_hook(max_file_bytes),
            *([redact_hook(redact, mask)] if redact or mask else []),
            refusal_hook(service_name, prefix, permission_hint),
        ],
    }
    describe = describer(guides, **annotation_sets)

    uploads: dict = {}
    by_url = Uploads(uploads_dir, base_url=str(auth.base_url), max_bytes=max_upload_bytes) if auth and uploads_dir else None
    fetcher = Fetcher(fetch_hosts, max_upload_bytes, fetch_private, fetch_transport) if fetch_hosts else None

    generated: list = []
    paths: list[tuple] = []

    def component(route, tool) -> None:
        describe(route, tool)
        generated.append(tool)
        if isinstance(tool, OpenAPITool):
            paths.append((tool, route.path, getattr(route, "operation_id", None)))
        if take_files(route, tool, limit=max_upload_bytes, fetcher=fetcher, uploads=by_url):
            uploads[tool.name] = tool
        else:
            pass_undeclared(route, tool)
            answer_files(tool)

    mcp = FastMCP.from_openapi(
        openapi_spec=select_operations(spec, toolsets=toolsets, never_exposed=never_exposed, prefix=toolset_prefix),
        client=client,
        name=name,
        instructions=instructions,
        icons=icons,
        auth=auth,
        # APIs don't always match their own spec: return the real answer instead of rejecting it.
        validate_output=False,
        # The client's headers carry the MCP login, never meant for the app.
        forward_client_headers=False,
        mcp_component_fn=component,
    )
    if by_url and any(map(takes_upload_id, uploads.values())):
        if any(isinstance(t, OpenAPITool) and t.name == "create_upload" for t in generated):
            log.warning("create_upload is an operation of the app: uploads have no URL of their own")
            for tool in uploads.values():
                drop_upload_id(tool)
        else:
            add_create_upload(mcp, by_url)
    if uploads:
        register_upload_route(mcp, uploads, client.auth, client, max_upload_bytes)
    if discovery:
        add_discovery(mcp, paths, toolset_prefix, direct)
    register_routes(mcp, favicon)
    return mcp


def register_routes(mcp: FastMCP, favicon: str | None = None) -> None:
    """/health without auth (container healthchecks), and /favicon.ico sent to the app's own icon:
    claude.ai shows a connector with its server's favicon."""

    @mcp.custom_route(HEALTH_PATH, methods=["GET"])
    async def health(_: Request) -> Response:
        return PlainTextResponse("ok")

    @mcp.custom_route(FAVICON_PATH, methods=["GET"])
    async def icon(_: Request) -> Response:
        return RedirectResponse(favicon, status_code=302) if favicon else Response(status_code=404)


def build_error_server(name: str, error: BaseException) -> FastMCP:
    """A stand-in that reports a startup failure over a live connection instead of dying opaquely."""
    # Whoever reaches the server may read this: the reason, without credentials and without the stack.
    summary = str(error).strip() or error.__class__.__name__
    mcp = FastMCP(
        name=f"{name} (startup failed)",
        instructions=(f"This {name} server FAILED TO START and exposes none of its tools.\n\nReason: {summary}\n\nFix the configuration and restart."),
    )
    register_routes(mcp)

    @mcp.tool
    def startup_error() -> str:
        """Explain why this server failed to start."""
        return f"The {name} server failed to start, so none of its tools are available.\n\nReason: {summary}"

    return mcp


def resolve_auth_mode(env: Mapping[str, str]) -> str:
    """token / oauth / both from MCP_AUTH_MODE. Unset: `both` when MCP_BASE_URL and MCP_OAUTH_SECRET are set,
    else `token` with a warning, so a deployment without them just works. An explicit oauth/both without
    them is an error."""
    mode = env.get("MCP_AUTH_MODE", "").strip().lower()
    missing = [v for v in ("MCP_BASE_URL", "MCP_OAUTH_SECRET") if not env.get(v, "").strip()]
    if not mode:
        if missing:
            print(f"OAuth disabled: {' and '.join(missing)} not set; accepting the app's own tokens only.", file=sys.stderr)
            return "token"
        return "both"
    if mode not in AUTH_MODES:
        raise RuntimeError(f"MCP_AUTH_MODE={mode!r} is invalid; use one of {', '.join(AUTH_MODES)}.")
    if mode != "token" and missing:
        raise RuntimeError(f"MCP_AUTH_MODE={mode} requires {' and '.join(missing)}.")
    return mode


def validate_base_url(url: str) -> str:
    """MCP_BASE_URL as an OAuth issuer: HTTPS, or plain http for localhost only."""
    base_url = url.strip().rstrip("/")
    try:
        validate_issuer_url(AnyHttpUrl(base_url))
    except ValueError as e:
        raise RuntimeError(f"MCP_BASE_URL={base_url!r} is not a valid OAuth issuer: {e} (plain http is only allowed for localhost).") from e
    return base_url


# token: a raw Authorization header; oauth: the sign-in; both; open: a public server, no login.
MODES = ("token", "oauth", "both", "open")


def build_http_app(
    mcp: FastMCP,
    mode: str,
    *,
    path: str = DEFAULT_PATH,
    allowed_hosts: list[str] | None = None,
    health: Callable[[Request], Awaitable[Response]] | None = None,
    mounts: Mapping[str, Any] | None = None,
    **http_app_args,
):
    """`health` answers /health in place of "ok"; `mounts` serves ASGI apps next to the MCP endpoint, such as
    the server's own site at `/` (open to everyone, whatever the mode).

    FastMCP's app behind the gate of the auth mode. The Host allowlist is open unless `allowed_hosts`
    is given: the server is reached by LAN address or through a reverse proxy, and the login is the gate."""
    if mode not in MODES:
        raise ValueError(f"unknown mode {mode!r}: one of {', '.join(MODES)}")
    if mode in ("oauth", "both") and mcp.auth is None:
        raise ValueError(f"mode {mode!r}, but the server has no sign-in: it would be open to everyone")
    if mode == "open" and mcp.auth is not None:
        raise ValueError("mode 'open', but the server has a sign-in")
    if allowed_hosts:
        inner = mcp.http_app(path=path, allowed_hosts=allowed_hosts, host_origin_protection=True, **http_app_args)
    else:
        inner = mcp.http_app(path=path, host_origin_protection=False, **http_app_args)
    for at, mounted in (mounts or {}).items():
        inner.mount(at, mounted)
    if mode == "token":
        app = TokenCaptureMiddleware(inner)
    elif mode == "both":
        app = BearerPrefixMiddleware(inner)  # a raw token without `Bearer ` reaches verify_static too
    else:
        app = inner
    if mode in ("oauth", "both"):
        app = OriginMiddleware(app, mcp.auth.base_url, path)
    return HealthMiddleware(app, health)


class HealthMiddleware:
    """Answers /health in front of everything: a container healthcheck sends whatever Host it likes, and
    the Host allowlist guards the MCP endpoint, not the health check."""

    def __init__(self, app, health=None):
        """`health`, when given, makes the answer; without it /health is a plain 200 "ok"."""
        self.app, self.health = app, health

    async def __call__(self, scope, receive, send):
        """Answer /health here; everything else goes on to the app."""
        if scope["type"] == "http" and scope.get("path") == HEALTH_PATH:
            if self.health is not None:
                await (await self.health(Request(scope, receive)))(scope, receive, send)
                return
            await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain")]})
            await send({"type": "http.response.body", "body": b"ok"})
            return
        await self.app(scope, receive, send)


def allowed_hosts(env: Mapping[str, str]) -> list[str]:
    """The extra Host names MCP_ALLOWED_HOSTS lets in, comma-separated; empty when it isn't set."""
    return [h.strip() for h in env.get("MCP_ALLOWED_HOSTS", "").split(",") if h.strip()]


def app_from_env(mcp: FastMCP, mode: str, env: Mapping[str, str] = os.environ):
    """The app production serves, with MCP_PATH and MCP_ALLOWED_HOSTS. Tests run this same app (sesamcp.testing)."""
    return build_http_app(mcp, mode, path=env.get("MCP_PATH", DEFAULT_PATH), allowed_hosts=allowed_hosts(env) or None)


def run(app, env: Mapping[str, str] = os.environ) -> None:
    """Serve an app on MCP_HOST and MCP_PORT."""
    host, port = env.get("MCP_HOST", DEFAULT_HOST), int(env.get("MCP_PORT", DEFAULT_PORT))
    hosts = allowed_hosts(env)
    print(f"Serving on http://{host}:{port} (host protection {'ON: ' + ', '.join(hosts) if hosts else 'OFF'})", file=sys.stderr)
    uvicorn.run(
        app,
        host=host,
        port=port,
        proxy_headers=False,  # see signin/limit.py
        access_log=False,
    )  # it would hold the URLs of uploads, which are secrets


def serve(mcp: FastMCP, mode: str, env: Mapping[str, str] = os.environ) -> None:
    """Build the app from the environment and serve it."""
    run(app_from_env(mcp, mode, env), env)

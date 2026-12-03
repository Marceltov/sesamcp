"""The service: what the config file describes, served with its sign-in.

- proxy mode (`upstream`): the sign-in, the auth gate on /mcp, /health and /favicon.ico in front of an
  existing MCP server; every request is forwarded with the person's credential added.
- openapi mode (`openapi`): tools generated from the app's spec (sesamcp.server), behind the same sign-in.

Everything about the app (the login page, how a login is checked, what is added to each request) comes
from the config file; see config.py and login.py.
"""

import contextlib
import logging
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import httpx2
import yaml
from fastmcp.server.auth.middleware import RequireAuthMiddleware
from mcp.server.auth.routes import build_resource_metadata_url
from mcp.types import Icon
from pydantic import AnyHttpUrl
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response
from starlette.routing import Route

from sesamcp.config import SpecHeader, Config, ConfigError
from sesamcp.credentials import headers_for, pick
from sesamcp.login import build_provider
from sesamcp.proxy.forward import Forwarder
from sesamcp.server import allowed_hosts, build_error_server, build_http_app, build_server
from sesamcp.signin import BearerPrefixMiddleware, OriginMiddleware
from sesamcp.tools.auth import Reissuing
from sesamcp.tools.overlay import OverlayError, apply_overlay
from sesamcp.tools.select import is_operation, resolve_toolsets, without_headers
from sesamcp.tools.urls import yaml_where
from sesamcp.tools.spec import SpecSource, resolve_spec

MCP_PATH = "/mcp"

__all__ = ["MCP_PATH", "build_openapi_app", "build_provider", "build_proxy_app", "build_service_app"]

log = logging.getLogger("sesamcp")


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
                          service.instructions, reissue=provider.reissue if provider.remint else None)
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
    return OriginMiddleware(BearerPrefixMiddleware(app), config.base_url, MCP_PATH)


def patched(spec: dict, overlay: Path) -> dict:
    try:
        return apply_overlay(spec, yaml.safe_load(overlay.read_text()))
    except yaml.YAMLError as e:
        raise ConfigError(f"overlay {overlay.name} is not valid YAML{yaml_where(e)}") from None
    except (OSError, OverlayError) as e:
        raise ConfigError(f"overlay {overlay.name}: {e}") from None


def spec_values(header: str | SpecHeader, spec: dict) -> str:
    """`{spec.info.version}` filled from the loaded spec, or the part of it `match` captures."""
    text, pattern = (header, None) if isinstance(header, str) else (header.value, header.match)

    def value(m: re.Match) -> str:
        try:
            found = str(pick(spec, m.group(1)))
        except KeyError:
            raise ConfigError(f"openapi.headers: the spec holds no {{spec.{m.group(1)}}}") from None
        part = re.search(pattern, found) if pattern else None
        if pattern and not part:
            raise ConfigError(f"openapi.headers: {m.group(1)} is {found!r}, which {pattern} does not match")
        return part.group(1) if part else found
    return re.sub(r"\{spec\.([\w.-]+)\}", value, text)


def check_names(spec: dict, sets: dict[str, list[str]], *, ours: bool) -> None:
    """A misspelt operation in an annotation set would silently change nothing: refuse it where the config
    brings the spec. A spec the app brings changes with its releases, and one renamed operation must not
    take every tool away: that is logged."""
    known = {op["operationId"] for item in spec["paths"].values() for op in item.values() if is_operation(op)}
    for where, names in sets.items():
        if unknown := sorted(set(names) - known):
            problem = f"openapi.{where} names {', '.join(unknown)}, which the spec does not have"
            if ours:
                raise ConfigError(problem)
            log.warning(problem)


def check_guides(spec: dict, guides: dict[str, str], *, ours: bool) -> None:
    """The same for guides, which may also go by a tool's name."""
    ids, names = set(), set()
    for path, item in spec["paths"].items():
        for method, op in item.items():
            if isinstance(op, dict) and method in METHODS:
                own = op.get("operationId") or ""
                ids.add(own)
                names.add((_slug(own.split("__")[0] or op.get("summary") or f"{method}_{path}") or _slug(f"{method}_{path}"))[:56])
    if unknown := sorted(g for g in guides if g not in ids and g not in names and re.sub(r"_\d+$", "", g) not in names):
        problem = f"openapi.guides names {', '.join(unknown)}, which the spec does not have"
        if ours:
            raise ConfigError(problem)
        log.warning(problem)


METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")


def _slug(text: str) -> str:
    """A tool's name, as FastMCP makes it."""
    return re.sub(r"_+", "_", re.sub(r"[^a-zA-Z0-9_]", "", re.sub(r"[\s\-.]+", "_", text))).strip("_")


def build_openapi_app(config: Config, store_dir: Path = Path("/data/oauth"), *, env: dict | None = None,
                      api_transport: httpx2.AsyncBaseTransport | None = None,
                      spec_transport: httpx2.BaseTransport | None = None,
                      http_app_args: dict | None = None, **provider_overrides):
    """Tools generated from the app's spec, behind the config's sign-in. A spec that can't be loaded
    gives the error server instead, which says why over a live connection."""
    service, openapi = config.service, config.service.openapi
    name = openapi.name or f"{service.service_name} MCP"
    http_app_args = http_app_args or {}
    source = SpecSource(**openapi.spec.model_dump())

    def failed(e: Exception):
        print(f"sesamcp: {e}", file=sys.stderr)
        return build_http_app(build_error_server(name, e), "token", **http_app_args)

    try:
        spec, origin = resolve_spec(source, transport=spec_transport)
        for overlay in openapi.overlays:
            spec = patched(spec, overlay)
        static_headers = {k: spec_values(v, spec) for k, v in openapi.headers.items()}
        check_names(spec, {**openapi.annotation_sets, "direct": openapi.direct}, ours=bool(openapi.spec.file))
        check_guides(spec, openapi.guides, ours=bool(openapi.spec.file))
        spec = without_headers(spec, {*service.upstream_headers, *static_headers, "Authorization"})
    except Exception as e:  # noqa: BLE001 — every cause is shown by the error server
        return failed(e)
    print(f"OpenAPI spec: {origin}", file=sys.stderr)
    login_client = httpx.AsyncClient(timeout=30)
    provider = build_provider(config, login_client, store_dir, **provider_overrides)
    toolsets = resolve_toolsets(openapi.toolsets or (), (env or {}).get("MCP_TOOLSETS", ""))

    def headers(grant: dict) -> dict[str, str]:
        return {k.decode("latin-1"): v.decode("latin-1") for k, v in headers_for(service, grant)}

    transport = api_transport
    if provider.remint:  # login.oidc.credential.renew
        transport = Reissuing(api_transport or httpx2.AsyncHTTPTransport(), headers, provider.reissue)
    try:
        mcp = build_server(name=name, service_name=service.service_name, spec=spec, headers_for=headers,
                           toolsets=toolsets, auth=provider, static_variable=service.static_tokens,
                           never_exposed=tuple(openapi.never_exposed), toolset_prefix=openapi.toolset_prefix,
                           max_file_bytes=openapi.max_file_bytes, max_upload_bytes=openapi.max_upload_bytes, uploads_dir=store_dir / "uploads",
                           fetch_hosts=openapi.fetch_hosts, fetch_private=openapi.fetch_private,
                           discovery=openapi.discovery, direct=openapi.direct, redact=openapi.redact.remove,
                           mask={k: (m.first, m.last) for k, m in openapi.redact.mask.items()},
                           guides=openapi.guides, annotation_sets=openapi.annotation_sets,
                           instructions=service.instructions, permission_hint=service.permission_hint,
                           icons=[Icon(src=str(i.src), mime_type=i.mime_type, sizes=i.sizes) for i in service.icons] or None,
                           favicon=str(service.favicon) if service.favicon else None,
                           client=httpx2.AsyncClient(base_url=openapi.api_url, transport=transport, timeout=60,
                                                     headers=static_headers))
    except Exception as e:  # noqa: BLE001 — the spec may hold what no tool can be made of
        return failed(e)
    return build_http_app(mcp, "both", path=MCP_PATH, allowed_hosts=allowed_hosts(env or {}) or None, **http_app_args)


def build_service_app(config: Config, store_dir: Path = Path("/data/oauth"), *, env: dict | None = None, **kwargs):
    """Proxy or openapi mode, as the config says: the app `sesamcp` serves."""
    if config.service.openapi:
        return build_openapi_app(config, store_dir, env=env, **kwargs)
    return build_proxy_app(config, store_dir, **kwargs)

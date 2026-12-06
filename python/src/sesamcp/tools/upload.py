"""Files into the app: an operation with one binary form field becomes a tool that takes `filename` with
`content_base64` or a `url`, and `POST /upload/{operationId}` for a file too big to pass through a model.

A URL is downloaded by this server, so it is checked twice: https on a host the operator listed, and an
address of that host that is public. The connection goes to the address that was checked (a second DNS
answer can't change it), redirects are not followed, and the person's credential stays here.
"""

import asyncio
import base64
import binascii
import ipaddress
import json
import logging
import re
import socket
from collections.abc import Collection, Sequence
from contextvars import ContextVar
from urllib.parse import unquote, urlsplit

import httpx2
from fastmcp.exceptions import ToolError
from fastmcp.server.dependencies import get_access_token
from fastmcp.server.providers.openapi import OpenAPITool
from fastmcp.tools import Tool, ToolResult
from fastmcp.utilities.openapi import HTTPRoute
from mcp.types import TextContent, ToolAnnotations
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from sesamcp.signin.provider import STATIC_CLIENT_ID
from sesamcp.tools.body import refuse_empty_path
from sesamcp.tools.files import OverLimit, _FileTool, _in_route, filename_of
from sesamcp.uploads import CREATE_UPLOAD, FILENAME, SIZE, UploadError, Uploads, guidance, owner_of, plain_name

log = logging.getLogger("sesamcp")

MAX_UPLOAD_BYTES = 50 * 1024 * 1024
INPUTS = {
    "filename": {"type": "string", "description": "The file's name, with its extension."},
    "content_base64": {"type": "string", "description": "The file's content, base64-encoded."},
    "url": {"type": "string", "description": "Where this server downloads the file from instead (https)."},
}

UPLOAD_ID = {"type": "string", "description": "The upload_id from create_upload, once its file was sent: instead of content_base64 or url."}
KEY_ONLY = "Uploads by URL need a sign-in. With the app's own key, send the file to POST /upload/<tool> with that key."

File = tuple[str, bytes]
_files: ContextVar[Sequence[File]] = ContextVar("sesamcp_files", default=())


# -- what the operation takes --------------------------------------------------------------------


def _is_binary(schema) -> bool:
    """A file field: `format: binary` (OpenAPI 3.0), or `contentMediaType` without a `contentEncoding` (3.1, as
    FastAPI writes it). With an encoding such as base64 the field is text the client encodes itself."""
    if not isinstance(schema, dict) or schema.get("type") != "string":
        return False
    return schema.get("format") == "binary" or ("contentMediaType" in schema and "contentEncoding" not in schema)


class Form:
    """A multipart operation's form: its one file field, and the fields that always have one value."""

    def __init__(self, field: str, many: bool, constants: dict):
        """`field` takes the file, `many` when it takes several, `constants` the fields that always have one value."""
        self.field, self.many, self.constants = field, many, constants


def form_of(route) -> Form | None:
    """None unless the operation's multipart body has exactly one binary field."""
    content = (route.request_body.content_schema or {}) if route.request_body else {}
    schema = next((s for t, s in content.items() if t.split(";")[0].strip().lower() == "multipart/form-data"), None)
    if not isinstance(schema, dict):
        return None
    if ref := schema.get("$ref"):
        schema = (route.request_schemas or {}).get(ref.rsplit("/", 1)[-1], {})
    single, many, constants = [], [], {}
    for name, field in (schema.get("properties") or {}).items():
        if _is_binary(field):
            single.append(name)
        elif isinstance(field, dict) and field.get("type") == "array" and _is_binary(field.get("items")):
            many.append(name)
        elif isinstance(field, dict) and "const" in field:
            constants[name] = field["const"]
        elif isinstance(field, dict) and len(field.get("enum") or []) == 1:
            constants[name] = field["enum"][0]
    return Form((single + many)[0], bool(many), constants) if len(single + many) == 1 else None


def _text(value) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return json.dumps(value) if isinstance(value, (dict, list)) else str(value)


class _UploadDirector:
    """Builds the request: path and query as FastMCP does, the body as the form with the file."""

    def __init__(self, inner, route, form: Form):
        self.inner, self.form = inner, form
        self.places = {
            k: v
            for k, v in route.parameter_map.items()
            if not (v["location"] == "body" and (v["openapi_name"] == form.field or v["openapi_name"] in form.constants))
        }

    def build(self, route, arguments, base_url="http://localhost"):
        refuse_empty_path(route, arguments)
        elsewhere = {k: v for k, v in arguments.items() if self.places[k]["location"] != "body"}
        request = self.inner.build(route, elsewhere, base_url)
        parts = [(self.form.field, file) for file in _files.get()]
        parts += [(name, (None, _text(value))) for name, value in self.form.constants.items()]
        for key, value in arguments.items():
            if self.places[key]["location"] == "body" and value is not None:
                values = value if isinstance(value, list) else [value]
                parts += [(self.places[key]["openapi_name"], (None, _text(v))) for v in values]
        headers = [(k, v) for k, v in request.headers.multi_items() if k.lower() not in ("content-type", "content-length", "transfer-encoding")]
        return httpx2.Request(request.method, request.url, headers=headers, files=parts)

    def unknown(self, names) -> list[str]:
        return sorted(set(names) - set(self.places))


# -- the download --------------------------------------------------------------------------------


async def resolve(host: str) -> list[str]:
    """The host's addresses, each once, in the resolver's order."""
    found = await asyncio.get_running_loop().getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(info[4][0] for info in found))


# The same as in typescript/src/service/download.ts.
PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")]
# This machine, link-local (a cloud's metadata), multicast, IPv6 that wraps an IPv4 address, and everything else that isn't the
# public internet.
NEVER = [
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.88.99.0/24",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::/96",
        "::ffff:0:0:0/96",
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "100::/64",
        "2001::/23",
        "2001:db8::/32",
        "2002::/16",
        "3fff::/20",
        "fe80::/10",
        "fec0::/10",
        "ff00::/8",
    )
]


class Fetcher:
    """Downloads from the hosts the operator listed, and from nowhere else."""

    def __init__(self, hosts: Collection[str], limit: int, private: bool = False, transport=None):
        """`hosts` are the hosts files may come from and `limit` the most bytes; `private` lets them be on the local network."""
        self.hosts, self.limit, self.private = {h.lower() for h in hosts}, limit, private
        # its own client: the person's credential must never reach the download host
        self.client = httpx2.AsyncClient(timeout=60, follow_redirects=False, trust_env=False, transport=transport)

    def _allowed(self, address: str) -> bool:
        ip = ipaddress.ip_address(address)
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if getattr(ip, "scope_id", None) or any(ip in n for n in NEVER if n.version == ip.version):
            return False
        return self.private or not any(ip in n for n in PRIVATE if n.version == ip.version)

    async def get(self, url: str) -> File:
        """Download a file from an https URL of a listed host, at an address it may be at, without following redirects; a ToolError says why not."""
        try:
            parts = urlsplit(url)
            host, ok = (parts.hostname or "").lower(), parts.port in (None, 443)
        except ValueError:
            host, ok = "", False
        if not ok or parts.scheme != "https" or "@" in parts.netloc or host not in self.hosts:
            raise ToolError(f"url must be https on one of: {', '.join(sorted(self.hosts))}.")
        try:
            addresses = await resolve(host)
        except OSError:
            raise ToolError(f"{host} could not be resolved.") from None
        if not addresses or not all(map(self._allowed, addresses)):
            raise ToolError(f"{host} has an address this server does not download from (private or local).")
        address = f"[{addresses[0]}]" if ":" in addresses[0] else addresses[0]
        target = f"https://{address}{parts.path or '/'}" + (f"?{parts.query}" if parts.query else "")
        data = bytearray()
        try:
            async with self.client.stream("GET", target, headers={"Host": host}, extensions={"sni_hostname": host}) as r:
                if r.status_code != 200:
                    raise ToolError(f"The download failed: HTTP {r.status_code}" + (" (redirects are not followed)." if r.is_redirect else "."))
                async for chunk in r.aiter_bytes():
                    data += chunk
                    if len(data) > self.limit:
                        raise ToolError(f"The file is over this server's limit of {self.limit} bytes.")
                name = filename_of(r.headers.get("content-disposition", ""))
        except httpx2.HTTPError as e:
            raise ToolError(f"The download failed: {type(e).__name__}.") from None
        return name or unquote(parts.path).rstrip("/").rsplit("/", 1)[-1] or "download", bytes(data)


# -- the tool ------------------------------------------------------------------------------------


def _owner() -> str:
    """Whose uploads these are. Only a sign-in's: an app's own key is checked by the app alone, and anyone can send one that isn't."""
    access = get_access_token()
    if access is None or access.client_id == STATIC_CLIENT_ID:
        raise ToolError(KEY_ONLY)
    grant = access.claims.get("grant") or {}
    same = {k: v for k, v in grant.items() if k not in ("connection", "client_name", "linked")}  # over all clients
    of = same.get("@account") or json.dumps(same, sort_keys=True)  # login.ACCOUNT
    return owner_of(json.dumps(grant, sort_keys=True), access.client_id, of=of)


def add_create_upload(mcp, uploads: Uploads) -> None:
    """Add the create_upload tool, and the route the file is sent to."""

    async def create_upload(filename: FILENAME, size: SIZE = None) -> ToolResult:
        try:
            made = uploads.create(_owner(), filename, size)
        except UploadError as e:
            raise ToolError(str(e)) from None
        result = {**made, "guidance": guidance(made)}
        return ToolResult(content=[TextContent(type="text", text=json.dumps(result))], structured_content=result)

    mcp.add_tool(
        Tool.from_function(
            create_upload,
            description=CREATE_UPLOAD,
            output_schema=None,
            annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False),
        )
    )
    uploads.register_route(mcp)


def takes_upload_id(tool: "_UploadTool") -> bool:
    """Whether the tool takes an upload_id, which only the app's own create_upload can take away."""
    return tool.director.uploads is not None


def drop_upload_id(tool) -> None:
    """The app has a create_upload of its own: the tool takes no upload_id after all."""
    if not takes_upload_id(tool):
        return
    tool.director.uploads = None
    properties = {k: v for k, v in tool.parameters["properties"].items() if k != "upload_id"}
    tool.parameters = {**tool.parameters, "properties": properties}


class _UploadTool(_FileTool):
    @property
    def director(self) -> "_ToolDirector":
        """What turns this tool's arguments into the multipart request: the form, where each argument goes, the uploads it may take."""
        return self._director

    @property
    def route(self) -> HTTPRoute:
        """The operation of the API's spec this tool calls."""
        return self._route

    async def run(self, arguments):
        arguments = dict(arguments)
        name, content, url = (arguments.pop(k, None) for k in INPUTS)
        uploads: Uploads | None = getattr(self._director, "uploads", None)
        upload_id = arguments.pop("upload_id", None) if uploads else None
        if unknown := self._director.unknown(arguments):
            raise ToolError(f"This upload takes no {', '.join(unknown)}.")
        if upload_id is not None:
            if content is not None or url is not None:
                raise ToolError("Give upload_id without content_base64 or url.")
            try:
                taken = uploads.take(_owner(), [upload_id])
            except UploadError as e:
                raise ToolError(str(e)) from None
            with taken:
                [sent] = taken.files
                data = await asyncio.to_thread(sent.path.read_bytes)
                token = _files.set([(plain_name(name or "") or sent.filename, data)])
                try:
                    result = await super().run(arguments)
                finally:
                    _files.reset(token)
                if not result.is_error:
                    taken.used()
                return result
        token = _files.set([await self._director.file(name, content, url)])
        try:
            return await super().run(arguments)
        finally:
            _files.reset(token)


class _ToolDirector(_UploadDirector):
    def __init__(self, inner, route, form, limit: int, fetcher: Fetcher | None, uploads: Uploads | None):
        super().__init__(inner, route, form)
        self.limit, self.fetcher, self.uploads = limit, fetcher, uploads

    async def file(self, name, content, url) -> File:
        if (url is None) == (content is None) or (url is not None and not self.fetcher):
            raise ToolError("Give either content_base64 or url." if self.fetcher else "Give content_base64.")
        if url is not None:
            found, data = await self.fetcher.get(url)
            return name or found, data
        if not name:
            raise ToolError("content_base64 needs a filename.")
        if len(content) * 3 // 4 - 2 > self.limit:
            raise ToolError(f"The file is over this server's limit of {self.limit} bytes.")
        try:
            data = base64.b64decode(re.sub(r"\s", "", content), validate=True)
        except (binascii.Error, ValueError):
            raise ToolError("content_base64 is not valid base64.") from None
        if len(data) > self.limit:
            raise ToolError(f"The file is over this server's limit of {self.limit} bytes.")
        return name, data


def take_files(route, tool, *, limit: int, fetcher: Fetcher | None, uploads: Uploads | None = None) -> bool:
    """Turn a generated tool for a multipart operation into one that takes a file. False when it isn't one."""
    form = form_of(route) if isinstance(tool, OpenAPITool) else None
    if not form:
        return False
    director = _ToolDirector(tool._director, route, form, limit, fetcher, uploads)  # noqa: SLF001 - fastmcp's OpenAPITool has no public way to wrap its request director
    hidden = set(route.parameter_map) - set(director.places)
    properties = {k: v for k, v in tool.parameters.get("properties", {}).items() if k not in hidden}
    if taken := set(properties) & set(INPUTS):
        log.warning("%s has its own %s: it does not become an upload tool", tool.name, ", ".join(sorted(taken)))
        return False
    if "upload_id" in properties:  # the operation's own
        director.uploads = None
    inputs = {k: v for k, v in INPUTS.items() if k != "url" or fetcher}
    tool.parameters = {
        **tool.parameters,
        "properties": {**properties, **inputs, **({"upload_id": UPLOAD_ID} if director.uploads else {})},
        "required": [n for n in tool.parameters.get("required", []) if n not in hidden],
    }
    tool._director = director  # noqa: SLF001 - fastmcp's OpenAPITool has no public way to replace its request director
    tool.__class__ = _UploadTool
    return True


# -- POST /upload/{operationId} ------------------------------------------------------------------


class _TooLarge(Exception):
    pass


def _limited(request: Request, limit: int) -> Request:
    """The request, reading at most `limit` bytes of body (plus a little for the multipart frame)."""
    read = 0
    receive = request.receive

    async def counted():
        nonlocal read
        message = await receive()
        read += len(message.get("body", b""))
        if read > limit:
            raise _TooLarge
        return message

    return Request(request.scope, counted)


def register_upload_route(mcp, tools: dict[str, "_UploadTool"], auth, client, limit: int) -> None:
    """Add POST /upload/<operation>: an upload tool's file sent as multipart by a signed-in client, with its other arguments in the query."""

    @mcp.custom_route("/upload/{operation}", methods=["POST"])
    async def upload(request: Request) -> Response:
        def refuse(status: int, why: str, **headers) -> Response:
            return JSONResponse({"error": why}, status, headers=headers)

        try:
            auth.grant()
        except RuntimeError:
            return refuse(401, "sign in: this needs the same Authorization header as the MCP endpoint", **{"WWW-Authenticate": "Bearer"})
        tool = tools.get(request.path_params["operation"])
        if not tool:
            return refuse(404, "no such upload operation")
        director = tool.director
        arguments = dict(request.query_params)
        wrong = [k for k in arguments if director.places.get(k, {}).get("location", "body") == "body"]
        missing = [k for k, v in director.places.items() if v["location"] == "path" and k in tool.parameters["properties"] and not arguments.get(k)]
        if wrong or missing:
            return refuse(400, f"query: unknown {wrong}, missing {missing}")
        try:
            declared = request.headers.get("content-length", "")
            if declared.isdecimal() and int(declared) > limit:
                raise _TooLarge
            async with _limited(request, limit).form() as form:
                files = [(f.filename or "file", await f.read()) for _, f in form.multi_items() if not isinstance(f, str)]
                fields: dict[str, list[str]] = {}
                for k, v in form.multi_items():
                    if isinstance(v, str):
                        fields.setdefault(k, []).append(v)
        except _TooLarge:
            return refuse(413, f"over this server's limit of {limit} bytes")
        if not files or (len(files) > 1 and not director.form.many):
            return refuse(400, "send the file as multipart/form-data" + ("" if files else ": no file found"))
        bad = [k for k in fields if director.places.get(k, {}).get("location") != "body"]
        if bad:
            return refuse(400, f"unknown form fields {bad}")
        token, route = _files.set(files), _in_route.set(True)
        try:
            built = director.build(tool.route, {**arguments, **fields}, str(client.base_url))
            answer = await client.send(client.build_request(built.method, str(built.url), headers=list(built.headers.raw), content=built.read()))
        except OverLimit as e:
            return refuse(502, str(e))
        except ToolError as e:  # the app's 401/403, explained (tools.refusal)
            return refuse(403, str(e))
        except httpx2.HTTPError as e:
            return refuse(502, f"the app is unreachable: {type(e).__name__}")
        finally:
            _in_route.reset(route)
            _files.reset(token)
        return Response(
            answer.content,
            answer.status_code,
            media_type=answer.headers.get("content-type", "text/plain"),
            headers={"X-Content-Type-Options": "nosniff", "Content-Security-Policy": "sandbox"},
        )

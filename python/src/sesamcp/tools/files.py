"""An answer that is neither JSON nor text comes back as a file: an image the client can show, anything
else as an embedded resource with its name. FastMCP would decode its bytes as text."""

import base64
import contextvars
import mimetypes
import re
from urllib.parse import quote, unquote

import httpx2
from fastmcp.exceptions import ToolError
from fastmcp.server.providers.openapi import OpenAPITool
from fastmcp.tools import ToolResult
from mcp.types import BlobResourceContents, EmbeddedResource, ImageContent

MAX_FILE_BYTES = 10 * 1024 * 1024
IMAGES = {"image/png", "image/jpeg", "image/gif", "image/webp"}  # what clients show
TEXT = {
    "application/json",
    "application/xml",
    "application/javascript",
    "application/yaml",
    "application/x-yaml",
    "application/x-ndjson",
    "application/x-www-form-urlencoded",
}

# set while a generated tool runs: a hand-written tool on the same client reads its answers itself
_in_tool: contextvars.ContextVar[bool] = contextvars.ContextVar("sesamcp_in_tool", default=False)
# set while the upload route sends: its answer goes back as it is, up to the limit
_in_route: contextvars.ContextVar[bool] = contextvars.ContextVar("sesamcp_in_route", default=False)


class OverLimit(ToolError):
    """The app's answer is larger than this server returns."""


class _FileAnswer(Exception):
    def __init__(self, data: bytes, mime: str, name: str | None):
        self.data, self.mime, self.name = data, mime, name


def _is_text(mime: str) -> bool:
    return not mime or mime.startswith("text/") or mime in TEXT or mime.endswith(("+json", "+xml"))


def filename_of(disposition: str) -> str | None:
    """The name a Content-Disposition gives, without any directory; filename* (RFC 5987) wins."""
    if m := re.search(r"filename\*\s*=\s*([\w-]+)'[^']*'([^;\s]+)", disposition, re.I):
        try:
            name = unquote(m.group(2), encoding=m.group(1), errors="replace")
        except LookupError:
            name = unquote(m.group(2))
    elif m := re.search(r'filename\s*=\s*(?:"([^"]*)"|([^;\s]+))', disposition, re.I):
        name = m.group(1) or m.group(2) or ""
    else:
        return None
    name = re.sub(r"[\x00-\x1f]", "", re.split(r"[/\\]", name)[-1]).strip()
    return name if name not in ("", ".", "..") else None


def file_hook(limit: int):
    """An httpx2 response hook: reads an answer while it streams, and stops once it is over `limit`."""

    async def read_file(response: httpx2.Response) -> None:
        mime = response.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        if not (_in_tool.get() or _in_route.get()):
            return
        file = _in_tool.get() and response.is_success and not _is_text(mime)
        what = "file" if file else "answer"
        declared = response.headers.get("content-length", "")
        over = f"{declared} bytes, " if declared.isdecimal() and int(declared) > limit else ""
        data = bytearray()
        if not over:
            async for chunk in response.aiter_bytes():
                data += chunk
                if len(data) > limit:
                    break
        if over or len(data) > limit:
            await response.aclose()
            if response.is_success or (_in_route.get() and response.status_code not in (401, 403)):
                raise OverLimit(f"The {what} is {over}over this server's limit of {limit} bytes.")
            data.clear()  # an error this long says nothing; its status does
        if data and file:
            raise _FileAnswer(bytes(data), mime, filename_of(response.headers.get("content-disposition", "")))
        response._content = bytes(data)  # the stream is used up  # noqa: SLF001 - httpx has no public setter for a body read from the stream

    return read_file


class _FileTool(OpenAPITool):
    async def run(self, arguments):
        token = _in_tool.set(True)
        try:
            return await super().run(arguments)
        except _FileAnswer as file:
            data = base64.b64encode(file.data).decode()
            if file.mime in IMAGES:
                return ToolResult(content=[ImageContent(type="image", data=data, mime_type=file.mime)])
            name = file.name or self.name + (mimetypes.guess_extension(file.mime) or ".bin")
            return ToolResult(
                content=[EmbeddedResource(type="resource", resource=BlobResourceContents(uri=f"file:///{quote(name)}", mime_type=file.mime, blob=data))]
            )
        finally:
            _in_tool.reset(token)


def answer_files(tool) -> None:
    """Make a generated tool return files. FastMCP builds the tool, so its class is swapped in place."""
    if type(tool) is OpenAPITool:
        tool.__class__ = _FileTool

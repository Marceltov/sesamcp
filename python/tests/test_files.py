"""An answer that isn't JSON or text comes back as a file the client can open."""

import base64

import httpx2
import pytest
from sesamcp import testing
from sesamcp.server import app_from_env

from tests.test_server import make

SPEC = {
    "openapi": "3.0.0",
    "info": {"title": "t", "version": "1"},
    "paths": {"/file": {"get": {"operationId": "getFile", "responses": {"200": {"description": "ok"}}}}},
}
PNG = b"\x89PNG\r\n\x1a\n" + bytes(range(256))


class Body(httpx2.AsyncByteStream):
    """A body in chunks that counts how many were read."""

    def __init__(self, chunks):
        """`chunks` are sent one by one."""
        self.chunks, self.read = chunks, 0

    async def __aiter__(self):
        """Give the chunks, counting each one read."""
        for chunk in self.chunks:
            self.read += 1
            yield chunk


async def get(content, content_type, *, status=200, limit=None, headers=None, spec=SPEC):
    """A file the app answers with, through the file hook: what the tool gives back."""
    stream = content if isinstance(content, Body) else Body([content])
    head = {**({"content-type": content_type} if content_type else {}), **(headers or {})}

    async def handler(request):
        return httpx2.Response(status, headers=head, stream=stream)

    client = httpx2.AsyncClient(base_url="http://app/api", transport=httpx2.MockTransport(handler))
    kw = {"max_file_bytes": limit} if limit else {}
    async with testing.client(app_from_env(make(None, spec=spec, client=client, **kw), "token", {}), "Bearer k") as c:
        return await c.call_tool("getFile", {}, raise_on_error=False)


async def test_an_image_comes_back_as_an_image():
    (block,) = (await get(PNG, "image/png")).content
    assert block.type == "image" and block.mime_type == "image/png" and base64.b64decode(block.data) == PNG


@pytest.mark.parametrize(
    "disposition,name",
    [
        ('attachment; filename="Rechnung 7.pdf"', "Rechnung 7.pdf"),
        ("attachment; filename*=UTF-8''%C3%9Cbersicht.pdf; filename=x.pdf", "Übersicht.pdf"),
        ('attachment; filename="../../etc/passwd"', "passwd"),
        ("", "getFile.pdf"),
    ],
)
async def test_a_pdf_comes_back_as_a_file_with_its_name(disposition, name):
    result = await get(b"%PDF-1.7 \xff", "application/pdf; x=y", headers={"content-disposition": disposition} if disposition else None)
    (block,) = result.content
    assert block.type == "resource" and block.resource.mime_type == "application/pdf"
    assert base64.b64decode(block.resource.blob) == b"%PDF-1.7 \xff"
    from urllib.parse import unquote

    assert unquote(str(block.resource.uri)).endswith("/" + name)


async def test_svg_is_text():
    result = await get(b"<svg/>", "image/svg+xml")
    assert result.content[0].type == "text" and result.content[0].text == "<svg/>"


@pytest.mark.parametrize(
    "content,content_type,expected",
    [
        (b'{"a": 1}', "application/json", '{"a":1}'),
        (b'{"a": 1}', "application/problem+json", '{"a":1}'),
        (b"hello", "text/plain; charset=utf-8", "hello"),
        (b"hello", None, "hello"),
    ],
)
async def test_json_and_text_are_unchanged(content, content_type, expected):
    assert (await get(content, content_type)).content[0].text == expected


async def test_an_operation_that_declares_json_may_still_answer_with_a_file():
    spec = {
        **SPEC,
        "paths": {
            "/file": {
                "get": {
                    "operationId": "getFile",
                    "responses": {
                        "200": {"description": "ok", "content": {"application/json": {"schema": {"type": "object", "properties": {"a": {"type": "integer"}}}}}}
                    },
                }
            }
        },
    }
    for content, kind, block in [(PNG, "image/png", "image"), (b'{"a": 1}', "application/json", "text")]:
        result = await get(content, kind, spec=spec)
        assert not result.is_error and result.content[0].type == block
    assert result.structured_content == {"a": 1}


async def test_no_content_is_no_file():
    result = await get(b"", "application/octet-stream", status=204)
    assert not result.is_error and all(b.type == "text" for b in result.content)


async def test_a_file_over_the_limit_stops_while_streaming():
    body = Body([b"x" * 600] * 1000)
    result = await get(body, "application/pdf", limit=1000)
    assert result.is_error and "1000" in result.content[0].text
    assert body.read == 2


async def test_a_declared_length_over_the_limit_is_not_read_at_all():
    body = Body([b"x" * 600] * 10)
    result = await get(body, "application/pdf", limit=1000, headers={"content-length": "6000"})
    assert result.is_error and "6000" in result.content[0].text and body.read == 0


async def test_the_limit_is_for_json_too():
    assert (await get(b'["' + b"x" * 5000 + b'"]', "application/json", limit=1000)).is_error


async def test_an_error_answer_stays_an_error_whatever_its_type():
    result = await get(b"\x00\x01", "application/octet-stream", status=500)
    assert result.is_error
    assert "sign in again" in (await get(PNG, "image/png", status=401)).content[0].text

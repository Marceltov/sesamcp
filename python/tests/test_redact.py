"""Fields the config takes out of the app's JSON answers: removed or masked at any depth, error answers and the upload route included."""

import httpx2
import pytest
from sesamcp import testing
from sesamcp.server import app_from_env
from sesamcp.tools.redact import masked, redacted

from tests.test_server import make
from tests.test_upload import AUTH, FILE, http

SPEC = {
    "openapi": "3.0.0",
    "info": {"title": "t", "version": "1"},
    "paths": {"/printers": {"get": {"operationId": "listPrinters", "responses": {"200": {"description": "ok"}}}}},
}
MASK = {"serial_number": (2, 3)}


@pytest.mark.parametrize(
    "text, first, last, shown",
    [
        ("01S00A123456", 2, 3, "01*******456"),
        ("abcde", 2, 3, "*****"),
        ("abc", 2, 3, "***"),
        ("", 1, 1, ""),
        ("secret", 0, 0, "******"),
        ("äöüßxyz", 1, 1, "ä*****z"),
        ("😀abc😀", 1, 1, "😀***😀"),
    ],
)
def test_a_masked_text_keeps_its_ends(text, first, last, shown):
    assert masked(text, first, last) == shown


def test_fields_go_at_any_depth():
    body = [
        {
            "ip_address": "1.2.3.4",
            "printer": {"serial_number": "01S00A123456", "ams": [{"serial_number": "AMS0001"}]},
            "n": {"serial_number": 7},
            "z": {"serial_number": None},
        }
    ]
    assert redacted(body, {"ip_address"}, MASK) == [
        {"printer": {"serial_number": "01*******456", "ams": [{"serial_number": "AM**001"}]}, "n": {}, "z": {"serial_number": None}}
    ]


async def answer(status, body, content_type="application/json"):
    """What a tool gives back when the app answers with this status and body."""

    async def handler(request):
        return httpx2.Response(status, content=body, headers={"content-type": content_type})

    client = httpx2.AsyncClient(base_url="http://app/api", transport=httpx2.MockTransport(handler))
    mcp = make(None, spec=SPEC, client=client, redact={"ip_address"}, mask=MASK)
    async with testing.client(app_from_env(mcp, "token", {}), "Bearer k") as c:
        return await c.call_tool("listPrinters", {}, raise_on_error=False)


async def test_an_answer_and_an_error_are_redacted():
    ok = await answer(200, b'[{"serial_number": "01S00A123456", "ip_address": "10.0.0.9", "name": "A1"}]')
    assert ok.structured_content == {"result": [{"serial_number": "01*******456", "name": "A1"}]}
    for status in (403, 409):
        failed = await answer(status, b'{"detail": {"serial_number": "01S00A123456", "ip_address": "10.0.0.9"}}')
        text = failed.content[0].text
        assert failed.is_error and "01*******456" in text and "10.0.0.9" not in text and "A123" not in text


async def test_json_sent_as_text_is_redacted_and_text_is_left():
    sent_as_text = await answer(200, b'{"ip_address": "10.0.0.9", "a": 1}', "text/plain")
    assert "10.0.0.9" not in sent_as_text.content[0].text
    plain = await answer(200, b"ip_address 10.0.0.9", "text/plain")
    assert plain.content[0].text == "ip_address 10.0.0.9"


class Api:
    """The app: answers with a serial number to be masked, and keeps the requests."""

    def __init__(self):
        """No requests yet."""
        self.seen = []

    def __call__(self, request):
        """Keep the request and answer it."""
        self.seen.append(request)
        return httpx2.Response(200, json={"ok": True, "serial_number": "01S00A123456"})


def test_the_upload_route_answers_redacted():
    with http(Api(), redact=(), mask=MASK) as c:
        r = c.post("/upload/uploadPet?id=7", files=FILE, headers=AUTH)
    assert r.status_code == 200 and r.json() == {"ok": True, "serial_number": "01*******456"}

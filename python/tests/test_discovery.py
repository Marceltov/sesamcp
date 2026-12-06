"""Discovery mode: a few tools that find and call the operations; what destroys stays a tool of its own."""

import httpx2
import pytest
from sesamcp import testing
from sesamcp.server import app_from_env
from sesamcp.tools.discovery import search

from tests.test_server import make


def op(name, summary=""):
    """An operation of the spec."""
    return {"operationId": name, "summary": summary, "responses": {"200": {"description": "ok"}}}


SPEC = {
    "openapi": "3.0.0",
    "info": {"title": "t", "version": "1"},
    "paths": {
        "/api/printers/{id}/status": {
            "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}],
            "get": op("printer_status", "The printer's status."),
        },
        "/api/printers/{id}/stop": {
            "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}],
            "post": op("stop_print", "Stops the print."),
        },
        "/api/queue": {"get": op("list_queue", "What waits to print."), "post": op("add_to_queue", "Queues a file for the printer.")},
        "/api/queue/{id}": {
            "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}],
            "delete": op("delete_queue_item", "Takes it out."),
        },
    },
}


class Api:
    """The app: answers every call with `{"ok": true}` and keeps the requests."""

    def __init__(self):
        """No requests yet."""
        self.seen = []

    def handler(self, request):
        """Keep the request and answer it."""
        self.seen.append(request)
        return httpx2.Response(200, json={"ok": True})


def server(api, **kw):
    """The server with discovery on, in front of this app."""
    client = httpx2.AsyncClient(base_url="http://app", transport=httpx2.MockTransport(api.handler))
    return make(None, spec=SPEC, client=client, discovery=True, toolset_prefix="/api/", annotation_sets={"destructive": ["stop_print"]}, **kw)


async def test_listed_are_search_and_the_call_tools():
    async with testing.client(app_from_env(server(Api()), "token", {}), "Bearer k") as c:
        tools = {t.name: t for t in await c.list_tools()}
        assert set(tools) == {"search_tools", "call_read", "call_write", "call_destructive"}
        hints = tools["call_destructive"].annotations
        assert (hints.read_only_hint, hints.destructive_hint, hints.idempotent_hint) == (False, True, False)
        sets = (await c.call_tool("search_tools", {})).structured_content
        assert sets == {
            "toolsets": [
                {"name": "printers", "tools": ["printer_status", "stop_print"]},
                {"name": "queue", "tools": ["add_to_queue", "delete_queue_item", "list_queue"]},
            ]
        }


async def test_direct_ones_are_listed_and_callable_besides():
    api = Api()
    async with testing.client(app_from_env(server(api, direct=["stop_print"]), "token", {}), "Bearer k") as c:
        tools = {t.name: t for t in await c.list_tools()}
        assert "stop_print" in tools and tools["stop_print"].annotations.destructive_hint
        await c.call_tool("stop_print", {"id": "1"})
        await c.call_tool("call_destructive", {"name": "stop_print", "arguments": {"id": "2"}})
        assert [r.url.path for r in api.seen] == ["/api/printers/1/stop", "/api/printers/2/stop"]
        found = (await c.call_tool("search_tools", {"query": "stop"})).structured_content["tools"][0]
        assert (found["name"], found["call"], found["direct"]) == ("stop_print", "call_destructive", True)


async def test_a_call_goes_out_as_the_direct_one():
    api = Api()
    async with testing.client(app_from_env(server(api), "token", {}), "Bearer k") as c:
        r = await c.call_tool("call_read", {"name": "printer_status", "arguments": {"id": "1"}})
        assert r.structured_content == {"ok": True}
        assert api.seen[-1].url.path == "/api/printers/1/status" and api.seen[-1].headers["x-api-key"] == "k"
        await c.call_tool("call_destructive", {"name": "delete_queue_item", "arguments": {"id": "3"}})
        assert (api.seen[-1].method, api.seen[-1].url.path) == ("DELETE", "/api/queue/3")
        for tool, name, says in (
            ("call_write", "list_queue", "call_read"),
            ("call_read", "add_to_queue", "call_write"),
            ("call_write", "stop_print", "call_destructive"),
            ("call_destructive", "list_queue", "call_read"),
            ("call_read", "nope", "search_tools"),
        ):
            r = await c.call_tool(tool, {"name": name}, raise_on_error=False)
            assert r.is_error and says in r.content[0].text, (tool, name, r.content[0].text)
        for hidden in ("printer_status", "stop_print"):
            r = await c.call_tool(hidden, {"id": "1"}, raise_on_error=False)
            assert r.is_error and "Unknown tool" in r.content[0].text


async def test_a_direct_operation_named_like_a_discovery_tool_is_refused():
    spec = {**SPEC, "paths": {"/api/x": {"get": op("search_tools")}}}
    client = httpx2.AsyncClient(base_url="http://app", transport=httpx2.MockTransport(Api().handler))
    with pytest.raises(ValueError, match="search_tools has the name of a discovery tool"):
        make(None, spec=spec, client=client, discovery=True, direct=["search_tools"])


class Found:
    """A found tool, as search_tools ranks it."""

    def __init__(self, name, description, toolset="t"):
        """A tool of this name and description, in toolset `toolset`."""
        self.name, self.toolset, self.call, self.direct = name, toolset, "call_read", False
        self.tool = type("T", (), {"description": description, "annotations": None, "parameters": {}})()

    def found(self):
        """The name it is found by."""
        return self.name


def test_search_counts_names_twice_and_breaks_ties_by_name():
    entries = [Found("b_queue", "nothing"), Found("a_queue", "nothing"), Found("print", "puts it in the queue"), Found("other", "nothing", toolset="u")]
    assert search(entries, "Queue!", None, 10) == {"tools": ["a_queue", "b_queue", "print"], "more": 0}
    assert search(entries, "queue", None, 1) == {"tools": ["a_queue"], "more": 2}
    assert search(entries, "", "U", 10) == {"tools": ["other"], "more": 0}
    assert search(entries, "nothing at all", None, 10)["tools"] == ["a_queue", "b_queue", "other"]


def test_the_bambuddy_example_loads():
    from tests.examples import example

    c = example("bambuddy-key", BAMBUDDY_URL="http://bambuddy:8000")
    # V1 step 2: each person's own key on the form, no provider in front, never one shared key from the environment
    assert c.login.oidc is None and c.login.verify is not None and [f.name for f in c.fields] == ["api_key"]
    assert c.upstream_headers == {"X-API-Key": "{api_key}"}
    assert c.openapi.discovery and c.openapi.redact.remove == ["ip_address", "access_code"]
    assert (c.openapi.redact.mask["serial_number"].first, c.openapi.redact.mask["serial_number"].last) == (3, 4)

"""Tests run the app production serves: app_from_env builds it, serve runs it, sesamcp.testing drives it."""

import pytest
from sesamcp import server, testing
from starlette.testclient import TestClient

from tests.test_server import ACCEPT, FakeApi, make


async def test_client_calls_a_tool_through_the_production_app():
    api = FakeApi()
    app = server.app_from_env(make(api), "token", {})
    async with testing.client(app, "Bearer k1") as client:
        result = await client.call_tool("listPets", {})
    assert "Rex" in result.content[0].text
    assert api.seen[-1].headers["x-api-key"] == "k1"


async def test_client_works_below_an_outer_middleware():
    class Outer:
        def __init__(self, app):
            self.app = app

        async def __call__(self, scope, receive, send):
            await self.app(scope, receive, send)

    async with testing.client(Outer(server.app_from_env(make(FakeApi()), "token", {})), "Bearer k1") as client:
        assert await client.list_tools()


async def test_client_uses_the_path_it_is_given():
    app = server.app_from_env(make(FakeApi()), "token", {"MCP_PATH": "/other"})
    async with testing.client(app, "Bearer k1", path="/other") as client:
        assert await client.list_tools()


async def test_a_failing_startup_is_raised_not_hung():
    async def broken(scope, receive, send):
        await receive()
        await send({"type": "lifespan.startup.failed", "message": "no database"})

    with pytest.raises(RuntimeError, match="no database"):
        async with testing.lifespan(broken):
            pass


def test_app_from_env_reads_allowed_hosts():
    app = server.app_from_env(make(FakeApi()), "token", {"MCP_ALLOWED_HOSTS": "mcp.example"})
    with TestClient(app, base_url="https://mcp.example") as http:
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
        headers = {**ACCEPT, "Authorization": "k"}
        assert http.post("/mcp", json=body, headers={**headers, "Host": "evil.example.com"}).status_code in (403, 421)
        assert http.post("/mcp", json=body, headers=headers).status_code not in (401, 403, 421)


def test_serve_runs_app_from_env(monkeypatch):
    ran = {}
    marker = object()
    monkeypatch.setattr(server, "app_from_env", lambda mcp, mode, env: marker)
    monkeypatch.setattr(server.uvicorn, "run", lambda app, **kw: ran.update(app=app, **kw))
    server.serve(make(FakeApi()), "token", {"MCP_HOST": "127.0.0.1", "MCP_PORT": "9000"})
    assert ran == {"app": marker, "host": "127.0.0.1", "port": 9000, "proxy_headers": False, "access_log": False}

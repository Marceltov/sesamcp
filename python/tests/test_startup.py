"""What the conformance suite can't reach: tools that can't be built, and a header that isn't text."""

import asyncio

from starlette.testclient import TestClient

from sesamcp import app as module
from sesamcp.tools.auth import TokenCaptureMiddleware, _incoming_auth


def test_tools_that_cannot_be_built_give_the_error_server(monkeypatch, tmp_path):
    from sesamcp.config import load_service_config, Config

    (tmp_path / "spec.json").write_text('{"openapi":"3.1.0","info":{"title":"T","version":"1"},"paths":{}}')
    (tmp_path / "c.yaml").write_text(
        'service_name: P\nfields: [{name: k, label: K, type: password}]\nopenapi: {spec: {file: spec.json}, api_url: "http://localhost:1"}\n'
        'login: {verify: {request: {url: "http://localhost:1/me"}}}\nupstream_headers: {X-K: "{k}"}\n'
    )

    def build_server(**_):
        raise RuntimeError("no tool can be made of this")

    monkeypatch.setattr(module, "build_server", build_server)
    config = Config(service=load_service_config(tmp_path / "c.yaml", {}), base_url="http://localhost:8081", oauth_secret="a" * 40, port=8081)
    served = module.build_openapi_app(config, tmp_path / "data", http_app_args={"json_response": True, "stateless_http": True})
    with TestClient(served) as http:
        r = http.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "startup_error", "arguments": {}}},
            headers={"authorization": "x", "accept": "application/json, text/event-stream"},
        )
    assert "no tool can be made of this" in r.text


def test_an_authorization_header_that_is_no_utf8():
    seen = []

    async def inner(*_):
        seen.append(_incoming_auth.get())

    scope = {"type": "http", "path": "/mcp", "headers": [(b"authorization", b"Bearer k\xff")]}
    asyncio.run(TokenCaptureMiddleware(inner)(scope, None, None))
    assert seen == ["Bearer k\xff"]

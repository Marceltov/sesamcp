"""The library's server frame: generated tools that call the API with the signed-in person's credential."""

import json
from pathlib import Path

import httpx
import httpx2
import pytest
from starlette.testclient import TestClient

from sesamcp.server import (build_error_server, build_http_app, build_server, resolve_auth_mode,
                            validate_base_url)
from sesamcp.signin import LoginField, LoginOAuthProvider, LoginRejected, build_store
from tests.signin.conftest import BASE, REDIRECT, authorize, register

SPEC = json.loads((Path(__file__).parent / "specs" / "petstore.json").read_text())
ACCEPT = {"Accept": "application/json, text/event-stream"}


class FakeApi:
    def __init__(self):
        self.seen = []

    def handler(self, request: httpx2.Request) -> httpx2.Response:
        self.seen.append(request)
        if request.headers.get("x-api-key") == "revoked":
            return httpx2.Response(401, json={"message": "bad key"})
        return httpx2.Response(200, json=[{"id": "p1", "name": "Rex"}])


def headers_for(grant: dict) -> dict[str, str]:
    return {"X-Api-Key": grant["api_key"]}


def make(api, **kw):
    client = httpx2.AsyncClient(base_url="http://app/api", transport=httpx2.MockTransport(api.handler))
    args = dict(name="Pets MCP", service_name="Pets", spec=SPEC, headers_for=headers_for, toolsets=None,
                static_variable="api_key", client=client, never_exposed=("/admin",))
    return build_server(**{**args, **kw})


def call(http, tool, token, **arguments):
    return http.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                   "params": {"name": tool, "arguments": arguments}},
                     headers={**ACCEPT, "Authorization": token})


def tools(http, token):
    r = http.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                  headers={**ACCEPT, "Authorization": token})
    return {t["name"]: t for t in r.json()["result"]["tools"]}


@pytest.fixture
def api():
    return FakeApi()


def test_token_mode_passes_raw_header(api):
    mcp = make(api)
    with TestClient(build_http_app(mcp, "token", json_response=True, stateless_http=True), base_url=BASE) as http:
        r = call(http, "listPets", "Bearer k1")
        assert r.status_code == 200 and "Rex" in r.text
        assert api.seen[-1].headers["x-api-key"] == "k1"
        assert "authorization" not in api.seen[-1].headers  # the client's header is never forwarded
        assert http.post("/mcp", json={}, headers=ACCEPT).status_code == 401


def test_tools_are_described_and_selected(api):
    with TestClient(build_http_app(make(api, guides={"getPet": "Look one up."}), "token", json_response=True, stateless_http=True),
                    base_url=BASE) as http:
        listed = tools(http, "k1")
        assert "resetAll" not in listed and "replacePet" not in listed
        assert listed["getPet"]["description"] == "GET /pets/{petId}\n\nLook one up."
        assert listed["deletePet"]["annotations"]["destructiveHint"] is True
        assert listed["listPets"]["annotations"]["readOnlyHint"] is True


def test_401_from_api_tells_to_reconnect(api):
    with TestClient(build_http_app(make(api), "token", json_response=True, stateless_http=True), base_url=BASE) as http:
        body = call(http, "listPets", "revoked").json()["result"]
        assert body["isError"] and "sign in again" in body["content"][0]["text"]


def test_oauth_mode_uses_grant_headers(api, tmp_path):
    async def check(form):
        if form["password"] != "pw":
            raise LoginRejected("no")
        return {"api_key": "from-grant"}
    provider = LoginOAuthProvider(base_url=BASE, store=build_store(tmp_path, secret="k", salt="t"),
                                  service_name="Pets", fields=[LoginField("password", "Key", type="password")],
                                  check_login=check, token_prefix="pets_", failed_login_delay=0)
    mcp = make(api, auth=provider)
    with TestClient(build_http_app(mcp, "oauth", json_response=True, stateless_http=True), base_url=BASE) as http:
        client_id = register(http)["client_id"]
        pending, verifier = authorize(http, client_id)
        code = httpx.URL(http.post("/login", data={"id": pending, "password": "pw"},
                                   follow_redirects=False).headers["location"]).params["code"]
        token = http.post("/token", data={"grant_type": "authorization_code", "code": code,
                                          "redirect_uri": REDIRECT, "client_id": client_id,
                                          "code_verifier": verifier}).json()["access_token"]
        r = call(http, "listPets", f"Bearer {token}")
        assert r.status_code == 200 and api.seen[-1].headers["x-api-key"] == "from-grant"
        assert token not in str(api.seen[-1].headers)
        assert call(http, "listPets", "Bearer kk-unknown").status_code == 401


def test_health_without_auth(api):
    with TestClient(build_http_app(make(api), "token"), base_url=BASE) as http:
        assert http.get("/health").status_code == 200


def test_favicon_redirects(api):
    with TestClient(build_http_app(make(api, favicon="https://app.example/favicon.ico"), "token"),
                    base_url=BASE) as http:
        r = http.get("/favicon.ico", follow_redirects=False)
        assert r.status_code == 302 and r.headers["location"] == "https://app.example/favicon.ico"


def test_error_server_names_cause():
    mcp = build_error_server("Pets MCP", RuntimeError("spec unreachable"))
    with TestClient(build_http_app(mcp, "token", json_response=True, stateless_http=True), base_url=BASE) as http:
        r = http.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                    "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                                               "clientInfo": {"name": "t", "version": "1"}}},
                      headers={**ACCEPT, "Authorization": "x"})
        assert "FAILED TO START" in r.json()["result"]["instructions"]
        assert "spec unreachable" in r.json()["result"]["instructions"]
        assert "startup_error" in tools(http, "x")


def test_resolve_auth_mode():
    assert resolve_auth_mode({}) == "token"
    assert resolve_auth_mode({"MCP_BASE_URL": "https://x", "MCP_OAUTH_SECRET": "s"}) == "both"
    assert resolve_auth_mode({"MCP_AUTH_MODE": "token", "MCP_BASE_URL": "https://x"}) == "token"
    with pytest.raises(RuntimeError, match="requires"):
        resolve_auth_mode({"MCP_AUTH_MODE": "oauth"})
    with pytest.raises(RuntimeError, match="invalid"):
        resolve_auth_mode({"MCP_AUTH_MODE": "magic"})


def test_validate_base_url():
    assert validate_base_url("https://mcp.example/") == "https://mcp.example"
    assert validate_base_url("http://localhost:8000") == "http://localhost:8000"
    with pytest.raises(RuntimeError, match="not a valid OAuth issuer"):
        validate_base_url("http://mcp.example")


def test_describe_override(api):
    def describe(route, component):
        component.description = f"custom {component.name}"
    with TestClient(build_http_app(make(api, describe=describe), "token", json_response=True, stateless_http=True),
                    base_url=BASE) as http:
        assert tools(http, "k1")["listPets"]["description"] == "custom listPets"


def test_token_scheme_is_stripped():
    from sesamcp.tools.auth import strip_scheme
    assert strip_scheme("Token abc") == "abc" and strip_scheme("Bearer abc") == "abc" and strip_scheme("abc") == "abc"


def test_both_mode_rewrites_extra_schemes(api, tmp_path):
    async def check(form):
        return {"api_key": form["password"]}

    async def static(token):
        return {"api_key": token}
    provider = LoginOAuthProvider(base_url=BASE, store=build_store(tmp_path, secret="k", salt="t"),
                                  service_name="Pets", fields=[LoginField("password", "Key", type="password")],
                                  check_login=check, verify_static=static, token_prefix="pets_", failed_login_delay=0)
    app = build_http_app(make(api, auth=provider), "both", schemes=("Token",), json_response=True,
                         stateless_http=True)
    with TestClient(app, base_url=BASE) as http:
        assert call(http, "listPets", "Token raw-key").status_code == 200
        assert api.seen[-1].headers["x-api-key"] == "raw-key"


@pytest.mark.parametrize("mode", ["token", "oauth"])
def test_health_open_with_host_protection(api, tmp_path, mode):
    # a container healthcheck sends whatever Host it likes; the allowlist guards the MCP endpoint only
    provider = None if mode == "token" else LoginOAuthProvider(
        base_url=BASE, store=build_store(tmp_path, secret="k", salt="t"), service_name="Pets",
        fields=[LoginField("password", "Key", type="password")], check_login=None, token_prefix="pets_")
    app = build_http_app(make(api, auth=provider), mode, allowed_hosts=["mcp.example"])
    with TestClient(app, base_url=BASE) as http:
        r = http.get("/health", headers={"Host": "evil.example.com"})
        assert r.status_code == 200 and r.text == "ok"


def test_allowed_hosts_refuse_another_host(api):
    app = build_http_app(make(api), "token", allowed_hosts=["mcp.example"], json_response=True, stateless_http=True)
    with TestClient(app, base_url=BASE) as http:
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
        assert http.post("/mcp", json=body, headers={**ACCEPT, "Authorization": "k", "Host": "mcp.example"}).status_code == 200
        assert http.post("/mcp", json=body,
                         headers={**ACCEPT, "Authorization": "k", "Host": "evil.example.com"}).status_code >= 400

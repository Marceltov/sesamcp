"""The library's server frame: generated tools that call the API with the signed-in person's credential."""

import json
from pathlib import Path

import httpx
import httpx2
import pytest
from fastmcp import FastMCP
from sesamcp.server import build_error_server, build_http_app, build_server, resolve_auth_mode, validate_base_url
from sesamcp.signin import LoginField, LoginOAuthProvider, LoginRejected, build_store
from starlette.testclient import TestClient

from tests.signin.conftest import BASE, REDIRECT, authorize, register

SPEC = json.loads((Path(__file__).parent / "specs" / "petstore.json").read_text())
ACCEPT = {"Accept": "application/json, text/event-stream"}


class FakeApi:
    """The pets API: refuses the key "revoked", lists Rex for any other, and keeps the requests."""

    def __init__(self):
        """No requests yet."""
        self.seen = []

    def handler(self, request: httpx2.Request) -> httpx2.Response:
        """Keep the request and answer it."""
        self.seen.append(request)
        if request.headers.get("x-api-key") == "revoked":
            return httpx2.Response(401, json={"message": "bad key"})
        return httpx2.Response(200, json=[{"id": "p1", "name": "Rex"}])


def headers_for(grant: dict) -> dict[str, str]:
    """The API key header of a grant."""
    return {"X-Api-Key": grant["api_key"]}


def make(api, **kw):
    """The Pets server in front of this API, with these settings changed."""
    client = kw.pop("client", None) or httpx2.AsyncClient(base_url="http://app/api", transport=httpx2.MockTransport(api.handler))
    args = dict(
        name="Pets MCP",
        service_name="Pets",
        spec=SPEC,
        headers_for=headers_for,
        toolsets=None,
        static_variable="api_key",
        client=client,
        never_exposed=("/admin",),
    )
    return build_server(**{**args, **kw})


def call(http, tool, token, **arguments):
    """Call a tool over /mcp with this Authorization."""
    return http.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": arguments}},
        headers={**ACCEPT, "Authorization": token},
    )


def tools(http, token):
    """The tools this Authorization sees, by name."""
    r = http.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, headers={**ACCEPT, "Authorization": token})
    return {t["name"]: t for t in r.json()["result"]["tools"]}


@pytest.fixture
def api():
    """The pets API."""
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
    with TestClient(build_http_app(make(api, guides={"getPet": "Look one up."}), "token", json_response=True, stateless_http=True), base_url=BASE) as http:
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

    provider = LoginOAuthProvider(
        base_url=BASE,
        store=build_store(tmp_path, secret="k", salt="t"),
        service_name="Pets",
        fields=[LoginField("password", "Key", type="password")],
        check_login=check,
        token_prefix="pets_",
        failed_login_delay=0,
    )
    mcp = make(api, auth=provider)
    with TestClient(build_http_app(mcp, "oauth", json_response=True, stateless_http=True), base_url=BASE) as http:
        client_id = register(http)["client_id"]
        pending, verifier = authorize(http, client_id)
        code = httpx.URL(http.post("/login", data={"id": pending, "password": "pw"}, follow_redirects=False).headers["location"]).params["code"]
        token = http.post(
            "/token", data={"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT, "client_id": client_id, "code_verifier": verifier}
        ).json()["access_token"]
        r = call(http, "listPets", f"Bearer {token}")
        assert r.status_code == 200 and api.seen[-1].headers["x-api-key"] == "from-grant"
        assert token not in str(api.seen[-1].headers)
        assert call(http, "listPets", "Bearer kk-unknown").status_code == 401


def test_health_without_auth(api):
    with TestClient(build_http_app(make(api), "token"), base_url=BASE) as http:
        assert http.get("/health").status_code == 200


def test_favicon_redirects(api):
    with TestClient(build_http_app(make(api, favicon="https://app.example/favicon.ico"), "token"), base_url=BASE) as http:
        r = http.get("/favicon.ico", follow_redirects=False)
        assert r.status_code == 302 and r.headers["location"] == "https://app.example/favicon.ico"


def test_error_server_names_cause():
    mcp = build_error_server("Pets MCP", RuntimeError("spec unreachable"))
    with TestClient(build_http_app(mcp, "token", json_response=True, stateless_http=True), base_url=BASE) as http:
        r = http.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}},
            },
            headers={**ACCEPT, "Authorization": "x"},
        )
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


@pytest.mark.parametrize("name", ["describe", "extra", "replaced", "normalize"])
def test_there_is_no_way_around_the_config(api, name):
    with pytest.raises(TypeError, match=name):
        make(api, **{name: None})


def test_only_bearer_is_stripped():
    from sesamcp.tools.auth import strip_scheme

    assert strip_scheme("Bearer abc") == "abc" and strip_scheme("abc") == "abc"
    assert strip_scheme("Token abc") == "Token abc"


@pytest.mark.parametrize("mode", ["token", "oauth"])
def test_health_open_with_host_protection(api, tmp_path, mode):
    # a container healthcheck sends whatever Host it likes; the allowlist guards the MCP endpoint only
    provider = (
        None
        if mode == "token"
        else LoginOAuthProvider(
            base_url=BASE,
            store=build_store(tmp_path, secret="k", salt="t"),
            service_name="Pets",
            fields=[LoginField("password", "Key", type="password")],
            check_login=None,
            token_prefix="pets_",
        )
    )
    app = build_http_app(make(api, auth=provider), mode, allowed_hosts=["mcp.example"])
    with TestClient(app, base_url=BASE) as http:
        r = http.get("/health", headers={"Host": "evil.example.com"})
        assert r.status_code == 200 and r.text == "ok"


def test_allowed_hosts_refuse_another_host(api):
    app = build_http_app(make(api), "token", allowed_hosts=["mcp.example"], json_response=True, stateless_http=True)
    with TestClient(app, base_url=BASE) as http:
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
        assert http.post("/mcp", json=body, headers={**ACCEPT, "Authorization": "k", "Host": "mcp.example"}).status_code == 200
        assert http.post("/mcp", json=body, headers={**ACCEPT, "Authorization": "k", "Host": "evil.example.com"}).status_code >= 400


BODY_SPEC = {
    "openapi": "3.0.0",
    "info": {"title": "t", "version": "1"},
    "paths": {
        "/pets/{id}": {
            "post": {
                "operationId": "updatePet",
                "parameters": [
                    {"name": "id", "in": "path", "required": True, "schema": {"type": "string"}},
                    {"name": "dry", "in": "query", "schema": {"type": "string"}},
                ],
                "requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {"name": {"type": "string"}}}}}},
                "responses": {"200": {"description": "ok"}},
            }
        },
        "/touch": {"post": {"operationId": "touch", "responses": {"200": {"description": "ok"}}}},
        "/list": {
            "post": {
                "operationId": "putList",
                "requestBody": {"content": {"application/json": {"schema": {"type": "array", "items": {"type": "string"}}}}},
                "responses": {"200": {"description": "ok"}},
            }
        },
        "/form": {
            "post": {
                "operationId": "sendForm",
                "requestBody": {
                    "content": {
                        "multipart/form-data": {"schema": {"type": "object", "properties": {"name": {"type": "string"}}}},
                    }
                },
                "responses": {"200": {"description": "ok"}},
            }
        },
        "/get": {"get": {"operationId": "readPet", "responses": {"200": {"description": "ok"}}}},
    },
}


@pytest.fixture
def body_app(api):
    """The app of a server whose spec has the body operations."""
    from sesamcp.server import app_from_env

    return app_from_env(make(api, spec=BODY_SPEC), "token", {})


async def run_tool(app, tool, /, **arguments):
    """Call a tool in-process: its result, errors included."""
    from sesamcp import testing

    async with testing.client(app, "Bearer k1") as client:
        return await client.call_tool(tool, arguments, raise_on_error=False)


async def test_an_undeclared_field_reaches_the_json_body(api, body_app):
    await run_tool(body_app, "updatePet", id="1", name="a", custom={"x": [1]})
    assert json.loads(api.seen[-1].content) == {"name": "a", "custom": {"x": [1]}}
    assert api.seen[-1].headers["content-length"] == str(len(api.seen[-1].content))


async def test_an_undeclared_field_alone_makes_a_body(api, body_app):
    await run_tool(body_app, "updatePet", id="1", custom="x")
    assert json.loads(api.seen[-1].content) == {"custom": "x"}
    assert api.seen[-1].headers["content-type"] == "application/json"


async def test_undeclared_fields_never_leave_the_body(api, body_app):
    # names that look like a header, a path or a query parameter stay plain body fields
    await run_tool(body_app, "updatePet", id="1", dry="y", Authorization="evil", host="evil", id__path="9", q="2")
    request = api.seen[-1]
    assert str(request.url) == "http://app/api/pets/1?dry=y" and request.headers["host"] == "app"
    assert request.headers["x-api-key"] == "k1" and "authorization" not in request.headers
    assert json.loads(request.content) == {"Authorization": "evil", "host": "evil", "id__path": "9", "q": "2"}


@pytest.mark.parametrize("name", ["touch", "readPet", "putList", "sendForm"])
async def test_an_undeclared_field_without_an_object_body_is_an_error(api, body_app, name):
    result = await run_tool(body_app, name, custom="x")
    assert result.is_error and "custom" in str(result.content) and not api.seen


async def test_the_schema_says_extra_fields_are_allowed(body_app):
    from sesamcp import testing

    async with testing.client(body_app, "Bearer k1") as client:
        tools = {t.name: t for t in await client.list_tools()}
    assert tools["updatePet"].input_schema["additionalProperties"] is True
    assert tools["readPet"].input_schema.get("additionalProperties") is not True


# --- the mode says who gets in; nothing is open by accident ---


def test_an_unknown_mode_is_refused(api):
    with pytest.raises(ValueError, match="tokn"):
        build_http_app(make(api), "tokn")


@pytest.mark.parametrize("mode", ["oauth", "both"])
def test_a_sign_in_mode_needs_a_provider(api, mode):
    with pytest.raises(ValueError, match="no sign-in"):
        build_http_app(make(api), mode)


async def test_open_serves_without_a_login(api):
    from fastmcp import FastMCP
    from sesamcp import testing
    from sesamcp.server import app_from_env

    mcp = FastMCP("Docs")

    @mcp.tool
    def hello() -> str:
        return "hi"

    async with testing.client(app_from_env(mcp, "open", {}), "") as client:
        assert (await client.call_tool("hello", {})).data == "hi"


def test_open_refuses_a_server_with_a_sign_in(api, tmp_path):
    from sesamcp.signin import LoginField, LoginOAuthProvider, build_store

    provider = LoginOAuthProvider(
        base_url="https://x.example",
        store=build_store(tmp_path, secret="k", salt="t"),
        service_name="Pets",
        fields=[LoginField("p", "P")],
        check_login=None,
        token_prefix="p_",
    )
    with pytest.raises(ValueError, match="has a sign-in"):
        build_http_app(make(api, auth=provider), "open")


async def own_health(request):
    """A health route of the app's own, that says it is not ready."""
    from starlette.responses import JSONResponse

    return JSONResponse({"ready": False})


def test_an_app_answers_health_itself_whatever_the_host():
    app = build_http_app(FastMCP("open"), "open", allowed_hosts=["mcp.example"], health=own_health)
    with TestClient(app, base_url=BASE) as http:
        r = http.get("/health", headers={"Host": "evil.example.com"})
        assert r.status_code == 200 and r.json() == {"ready": False}


def test_mounted_paths_stay_next_to_mcp(tmp_path):
    from starlette.staticfiles import StaticFiles

    (tmp_path / "index.html").write_text("the docs")
    app = build_http_app(FastMCP("open"), "open", mounts={"/": StaticFiles(directory=tmp_path, html=True)}, json_response=True, stateless_http=True)
    with TestClient(app, base_url=BASE) as http:
        assert http.get("/").text == "the docs"
        assert http.post("/mcp", headers=ACCEPT, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).status_code == 200
        assert http.get("/health").text == "ok"

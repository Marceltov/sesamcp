"""The Origin check on the MCP endpoint, in every way the service is served."""

from fastmcp import FastMCP
from sesamcp import server
from starlette.testclient import TestClient

from tests.test_server import BASE, FakeApi, LoginField, LoginOAuthProvider, build_store, make


def provider(tmp_path):
    """A provider with one form field, for the origin checks."""
    return LoginOAuthProvider(
        base_url=BASE,
        store=build_store(tmp_path, secret="k", salt="t"),
        service_name="T",
        token_prefix="t_",
        check_login=None,
        fields=[LoginField("password", "Key", type="password")],
    )


def test_both_and_oauth_refuse_another_origin(tmp_path):
    for mode in ("oauth", "both"):
        with TestClient(server.build_http_app(make(FakeApi(), auth=provider(tmp_path)), mode), base_url=BASE) as http:
            for path in ("/mcp", "/mcp/x"):
                assert http.post(path, json={}, headers={"origin": "https://evil.example"}).status_code == 403
            assert http.post("/mcp", json={}, headers={"origin": BASE}).status_code == 401
            assert http.post("/mcp", json={}).status_code == 401
            # the sign-in is for browsers: pages of other sites are its own forms' business, not this check's
            assert http.get("/.well-known/oauth-authorization-server", headers={"origin": "https://claude.ai"}).status_code == 200


def test_without_a_sign_in_there_is_no_origin_of_ours():
    with TestClient(server.build_http_app(FastMCP("t"), "open"), base_url=BASE) as http:
        assert http.post("/mcp", json={}, headers={"origin": "https://any.example"}).status_code != 403

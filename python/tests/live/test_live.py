"""The dev stack, over real HTTP: health, the key as a token, the sign-in page, a full OAuth sign-in."""

import base64
import hashlib
import json
import os
import secrets

import httpx
import pytest

BASE = os.environ.get("SESAMCP_LIVE_URL", "http://localhost:9391")
REDIRECT = "http://localhost:9/cb"
ACCEPT = {"Accept": "application/json, text/event-stream"}


@pytest.fixture(scope="module")
def http():
    """A client for the running service."""
    with httpx.Client(base_url=BASE, timeout=30) as c:
        yield c


def session(http, token):
    """Start an MCP session with this Authorization: the headers every later call of the session sends."""
    r = http.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 0,
            "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "live", "version": "1"}},
        },
        headers={**ACCEPT, "Authorization": token},
    )
    r.raise_for_status()
    sid = r.headers.get("mcp-session-id")
    headers = {**ACCEPT, "Authorization": token, **({"mcp-session-id": sid} if sid else {})}
    http.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"}, headers=headers)
    return headers


def call(http, headers, tool, **arguments):
    """Call a tool in the session: its JSON-RPC answer, from a JSON or a server-sent events body."""
    r = http.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": tool, "arguments": arguments}}, headers=headers)
    r.raise_for_status()
    line = next(x for x in r.text.splitlines() if x.startswith("data:")) if "data:" in r.text else None
    return json.loads(line[5:]) if line else r.json()


def test_health(http):
    assert http.get("/health").status_code == 200


def test_key_as_token_sees_its_own_pets(http):
    anna = call(http, session(http, "key-anna"), "listPets")
    bob = call(http, session(http, "Bearer key-bob"), "listPets")
    assert "Rex" in str(anna) and "Tom" not in str(anna)
    assert "Tom" in str(bob)


def test_oauth_sign_in_with_the_form(http):
    client_id = http.post(
        "/register",
        json={
            "client_name": "live",
            "redirect_uris": [REDIRECT],
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
        },
    ).json()["client_id"]
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    r = http.get(
        "/authorize",
        params={
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": REDIRECT,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": "s",
        },
    )
    pending = httpx.URL(r.headers["location"]).params["id"]
    page = http.get("/login", params={"id": pending}).text
    assert "Pets" in page and 'name="api_key"' in page
    wrong = http.post("/login", data={"id": pending, "api_key": "nope"})
    assert wrong.status_code == 401 and "This API key is not valid." in wrong.text
    r = http.post("/login", data={"id": pending, "api_key": "key-bob"})
    code = httpx.URL(r.headers["location"]).params["code"]
    token = http.post(
        "/token", data={"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT, "client_id": client_id, "code_verifier": verifier}
    ).json()["access_token"]
    assert token.startswith("sesamcp_")
    assert "Tom" in str(call(http, session(http, f"Bearer {token}"), "listPets"))

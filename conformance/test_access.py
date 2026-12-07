"""API tokens and connections: what a person can hand out and take back."""

import httpx
import pytest

pytestmark = pytest.mark.library


def whoami(server, token: str) -> httpx.Response:
    """Ask the example's REST route who this token acts as."""
    return httpx.get(f"{server.base}/api/v1/whoami", headers={"authorization": f"Bearer {token}"})


@pytest.fixture
def ada(server):
    """Ada, signed in with a client of her own."""
    return server.tokens()


def make(server, t, **kw):
    """Create an API token through the MCP tool; the tool must not refuse."""
    r = server.call(t.access, "create_api_token", **{"name": "script", "scope": "read", **kw})
    assert not r.get("isError"), r
    return r["structuredContent"]


def test_an_api_token_acts_as_its_person_on_the_api(server, ada):
    made = make(server, ada)
    assert made["token"].startswith("cnf_") and made["scope"] == "read" and made["name"] == "script"
    assert whoami(server, made["token"]).json() == {"actor": "ada@example.com", "scope": "read", "kind": "token"}
    assert whoami(server, make(server, ada, scope="read+write")["token"]).json()["scope"] == "read+write"


def test_an_api_token_is_refused_on_mcp(server, ada):
    assert server.rpc("tools/list", token=make(server, ada)["token"]).status_code == 401


def test_an_mcp_token_is_refused_on_the_api(server, ada):
    assert whoami(server, ada.access).status_code == 401
    assert whoami(server, "cnf_" + "a" * 43).status_code == 401
    assert httpx.get(f"{server.base}/api/v1/whoami").status_code == 401


def test_an_api_token_is_shown_once(server, ada):
    made = make(server, ada)
    listed = server.call(ada.access, "list_api_tokens")["structuredContent"]["tokens"]
    mine = next(t for t in listed if t["id"] == made["id"])
    assert set(mine) == {"id", "name", "scope", "start", "created_at", "expires_at", "last_used_at"}
    assert made["token"] not in str(listed) and made["token"].startswith(mine["start"]) and mine["last_used_at"] is None
    assert listed[0]["id"] == made["id"]  # newest first
    whoami(server, made["token"])
    listed = server.call(ada.access, "list_api_tokens")["structuredContent"]["tokens"]
    assert next(t for t in listed if t["id"] == made["id"])["last_used_at"]


@pytest.mark.parametrize("kw", [{"name": ""}, {"name": "x" * 61}, {"scope": "admin"}, {"expires_in_days": 0}, {"expires_in_days": 366}])
def test_an_api_token_outside_the_rules_is_refused(server, ada, kw):
    r = server.rpc("tools/call", {"name": "create_api_token", "arguments": {"name": "script", "scope": "read", **kw}}, ada.access).json()
    assert "error" in r or r["result"]["isError"]


def test_how_long_an_api_token_lives(server, ada):
    from datetime import datetime

    def days(made):
        return round((datetime.fromisoformat(made["expires_at"]) - datetime.fromisoformat(made["created_at"])).total_seconds() / 86400)

    assert days(make(server, ada)) == 90 and days(make(server, ada, expires_in_days=7)) == 7
    assert make(server, ada, expires_in_days=None)["expires_at"] is None


def test_only_its_person_revokes_an_api_token(server, ada):
    made = make(server, ada)
    anna = server.tokens("anna@example.com")
    assert server.call(anna.access, "revoke_api_token", id=made["id"])["isError"]
    assert made["id"] not in str(server.call(anna.access, "list_api_tokens")["structuredContent"])
    assert whoami(server, made["token"]).status_code == 200
    assert not server.call(ada.access, "revoke_api_token", id=made["id"]).get("isError")
    assert whoami(server, made["token"]).status_code == 401


def connections(server, t):
    """The person's connections, as list_connections shows them."""
    return server.call(t.access, "list_connections")["structuredContent"]["connections"]


def test_a_connection_is_listed_with_its_client(server):
    t = server.tokens(client_id=server.new_client(client_name="Editor"))
    mine = next(c for c in connections(server, t) if c["client_id"] == t.client_id)
    assert set(mine) == {"id", "client_id", "client_name", "created_at"} and mine["client_name"] == "Editor"
    assert len([c for c in connections(server, server.tokens(client_id=t.client_id)) if c["client_id"] == t.client_id]) == 1


def test_a_revoked_connection_stops_at_the_next_call(server, ada):
    gone = server.tokens()
    anna = server.tokens("anna@example.com")
    mine = next(c for c in connections(server, ada) if c["client_id"] == gone.client_id)
    assert server.call(anna.access, "revoke_connection", id=mine["id"])["isError"]
    assert server.rpc("tools/list", token=gone.access).status_code == 200
    assert not server.call(ada.access, "revoke_connection", id=mine["id"]).get("isError")
    assert server.rpc("tools/list", token=gone.access).status_code == 401
    assert server.refresh(gone).status_code in (400, 401)
    assert gone.client_id not in [c["client_id"] for c in connections(server, ada)]
    assert server.rpc("tools/list", token=ada.access).status_code == 200


def test_a_code_not_yet_traded_dies_with_its_connection(server, ada):
    client_id, verifier, back = server.code()
    mine = next((c for c in connections(server, ada) if c["client_id"] == client_id), None)
    if mine:
        server.call(ada.access, "revoke_connection", id=mine["id"])
        r = server.trade(client_id, verifier, back["code"])
        assert r.status_code in (400, 401) or server.rpc("tools/list", token=r.json()["access_token"]).status_code == 401


def test_connecting_again_revives_no_old_token(server, ada):
    import time

    old = server.tokens()
    mine = next(c for c in connections(server, ada) if c["client_id"] == old.client_id)
    server.call(ada.access, "revoke_connection", id=mine["id"])
    time.sleep(1.1)  # a token says when it was issued in whole seconds
    new = server.tokens(client_id=old.client_id)
    assert server.rpc("tools/list", token=new.access).status_code == 200
    assert server.rpc("tools/list", token=old.access).status_code == 401
    assert server.refresh(old).status_code in (400, 401)

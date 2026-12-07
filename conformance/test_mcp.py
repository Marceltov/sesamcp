"""The MCP endpoint: who reaches the tools, and what a tool answers."""

import json

import pytest


@pytest.fixture(scope="module")
def ada(server):
    """Ada, signed in with a client of her own."""
    return server.tokens()


@pytest.mark.parametrize("token", ["abc.def", "x" * 40, "cnf_" + "a" * 43])
def test_a_made_up_token_is_refused(server, token):
    assert server.rpc("tools/list", token=token).status_code == 401


def test_a_tampered_token_is_refused(server, ada):
    assert server.rpc("tools/list", token=ada.access[:-6] + "AAAAAA").status_code == 401


def test_a_refresh_token_is_no_access_token(server, ada):
    assert server.rpc("tools/list", token=ada.refresh).status_code == 401


@pytest.mark.parametrize("origin", ["https://evil.example", "null", "http://localhost:1"])
def test_another_sites_page_is_refused(server, ada, origin):
    assert server.rpc("tools/list", token=ada.access, origin=origin).status_code == 403
    assert server.rpc("tools/list", origin=origin).status_code == 403


def test_our_own_origin_is_let_in(server, ada):
    assert server.rpc("tools/list", token=ada.access, origin=server.base).status_code == 200


def test_where_to_sign_in_never_comes_from_the_host_header(server):
    r = server.rpc("tools/list", host="evil.example")
    assert r.status_code >= 400 and "evil.example" not in r.headers.get("www-authenticate", "") + r.text


def test_every_tool_declares_guidance(server, ada):
    tools = {t["name"]: t for t in server.rpc("tools/list", token=ada.access).json()["result"]["tools"]}
    library = {"create_api_token", "list_api_tokens", "revoke_api_token", "list_connections", "revoke_connection"}
    assert {"whoami", "echo", "boom"} | (library if server.library else set()) <= set(tools)
    for t in tools.values():
        assert "guidance" in t["outputSchema"]["required"], t["name"]
        assert t["outputSchema"]["properties"]["guidance"]["type"] == "array"
    assert tools["whoami"]["annotations"]["readOnlyHint"] is True


def test_a_call_acts_for_the_person_via_the_client(server, ada):
    r = server.call(ada.access, "whoami")
    assert r["structuredContent"]["actor"] == "ada@example.com via Claude"
    assert r["structuredContent"]["guidance"] and not r.get("isError")
    assert json.loads(r["content"][0]["text"]) == r["structuredContent"]
    anna = server.call(server.tokens("anna@example.com").access, "whoami")["structuredContent"]
    assert anna["actor"] == "anna@example.com via Claude" and anna["person"] != r["structuredContent"]["person"]


def test_a_refusal_is_an_error_with_its_message(server, ada):
    r = server.call(ada.access, "echo", text="")
    assert r["isError"] and r["content"] == [{"type": "text", "text": "nothing to say"}]
    assert "structuredContent" not in r


def test_a_refusal_carries_its_guidance(server, ada):
    r = server.call(ada.access, "echo", text="?")
    assert r["isError"] and r["content"][0]["text"] == "a question mark is no text"
    assert r["structuredContent"] == {"error": "a question mark is no text", "guidance": ["Ask the user what to say."]}
    assert json.loads(r["content"][1]["text"]) == {"guidance": ["Ask the user what to say."]}


def test_a_crash_tells_the_client_nothing_and_the_log_the_reason(server, ada):
    r = server.call(ada.access, "boom")
    assert r["isError"] and [c["text"] for c in r["content"]] == ["internal error"]
    if server.library:  # else the reason is in the log of the MCP server the service forwards to
        assert "secret path /etc/boom" in server.log.read_text()


def test_wrong_input_never_reaches_the_handler(server, ada):
    r = server.rpc("tools/call", {"name": "echo", "arguments": {"text": 7}}, ada.access)
    assert '"error"' in r.text or r.json()["result"]["isError"]

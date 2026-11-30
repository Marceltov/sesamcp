"""Discovery, registration, PKCE, the person's say, codes and tokens."""

import httpx
import pytest

from wire import REDIRECT, pkce


def test_no_token_gets_the_way_to_sign_in(server):
    r = server.rpc("tools/list")
    assert r.status_code == 401 and "resource_metadata=" in r.headers["www-authenticate"]
    assert server.protected_resource()["resource"].rstrip("/") == server.resource


def test_metadata_says_what_the_server_does(server):
    m = server.metadata()
    assert m["code_challenge_methods_supported"] == ["S256"]
    assert set(m["grant_types_supported"]) == {"authorization_code", "refresh_token"}
    assert "none" in m["token_endpoint_auth_methods_supported"]
    assert m["authorization_response_iss_parameter_supported"] is True
    assert m["registration_endpoint"] and m["revocation_endpoint"]


def test_the_answer_names_the_issuer_and_the_state(server):
    _, _, back = server.code()
    assert back["state"] == "st" and back["iss"] == server.metadata()["issuer"]


@pytest.mark.parametrize("uri", ["javascript:alert(1)", "data:text/html,x", "http://client.example/cb"])
def test_a_client_cannot_register_a_dangerous_redirect(server, uri):
    assert server.register(redirect_uris=[uri]).status_code == 400


def test_an_unregistered_redirect_gets_no_answer(server):
    with httpx.Client() as browser:
        r = server.authorize(browser, server.new_client(), pkce()[1], redirect_uri="https://evil.example/cb")
    assert not r.headers.get("location", "").startswith("https://evil.example")


def test_an_unknown_client_gets_no_answer(server):
    with httpx.Client() as browser:
        r = server.authorize(browser, "nobody", pkce()[1])
    assert not r.headers.get("location", "").startswith(REDIRECT)


@pytest.mark.parametrize("changed", [{"code_challenge": None, "code_challenge_method": None}, {"code_challenge_method": "plain"}])
def test_no_code_without_s256(server, changed):
    with httpx.Client() as browser:
        r = server.authorize(browser, server.new_client(), pkce()[1], **changed)
        if r.status_code in (302, 303, 307) and not r.headers["location"].startswith(REDIRECT):
            back = server.sign_in(browser, server.page(r), "ada@example.com")
            assert back is None or "code" not in httpx.URL(back).params
        else:
            assert "code=" not in r.headers.get("location", "")


def test_no_code_before_the_person_has_spoken(server):
    with httpx.Client() as browser:
        r = server.authorize(browser, server.new_client(), pkce()[1])
    assert server.page(r).startswith(server.base) and "code=" not in r.headers["location"].replace("code_challenge", "")


def test_a_stranger_is_refused(server):
    with httpx.Client() as browser:
        page = server.page(server.authorize(browser, server.new_client(), pkce()[1]))
        assert server.sign_in(browser, page, "mallory@example.com") is None


def test_a_code_works_once(server):
    client_id, verifier, back = server.code()
    assert server.trade(client_id, verifier, back["code"]).status_code == 200
    again = server.trade(client_id, verifier, back["code"])
    assert again.status_code in (400, 401) and again.json()["error"] == "invalid_grant"


@pytest.mark.parametrize("changed", [{"code_verifier": "x" * 64}, {"code_verifier": None}, {"redirect_uri": "https://client.example/other"}])
def test_a_code_needs_what_it_was_asked_with(server, changed):
    client_id, verifier, back = server.code()
    assert server.trade(client_id, verifier, back["code"], **changed).status_code in (400, 401)


def test_a_code_belongs_to_its_client(server):
    _, verifier, back = server.code()
    assert server.trade(server.new_client(), verifier, back["code"]).status_code in (400, 401)


def test_a_token_answer_is_complete_and_not_cached(server):
    client_id, verifier, back = server.code()
    r = server.trade(client_id, verifier, back["code"])
    assert r.json()["token_type"].lower() == "bearer" and 0 < r.json()["expires_in"] <= 3600 and r.json()["refresh_token"]
    assert "no-store" in r.headers["cache-control"]


def test_refresh_rotates(server):
    t = server.tokens()
    new = server.refresh(t)
    assert new.status_code == 200
    assert new.json()["refresh_token"] != t.refresh and new.json()["access_token"] != t.access
    assert server.rpc("tools/list", token=new.json()["access_token"]).status_code == 200
    # A client whose answer got lost may ask again for a moment and gets the same successor (ADR 0001); never a second one.
    again = server.refresh(t)
    if again.status_code == 200:
        assert again.json()["refresh_token"] == new.json()["refresh_token"]
    else:
        assert again.status_code in (400, 401) and again.json()["error"] == "invalid_grant"
    assert server.refresh(t, client_id=server.new_client()).status_code in (400, 401)


def test_a_refresh_token_belongs_to_its_client(server):
    t = server.tokens()
    assert server.refresh(t, client_id=server.new_client()).status_code in (400, 401)


def test_a_code_for_another_server_is_worth_nothing_here(server):
    client_id = server.new_client()
    verifier, challenge = pkce()
    other = "https://other.example/mcp"
    with httpx.Client() as browser:
        r = server.authorize(browser, client_id, challenge, resource=other)
        if r.status_code not in (302, 303, 307) or r.headers["location"].startswith(REDIRECT):
            return  # refused at once
        back = server.sign_in(browser, server.page(r), "ada@example.com")
    code = httpx.URL(back).params.get("code") if back else None
    if not code:
        return
    traded = server.trade(client_id, verifier, code, resource=other)
    if traded.status_code == 200:
        assert server.rpc("tools/list", token=traded.json()["access_token"]).status_code == 401


def test_a_revoked_refresh_token_is_dead(server):
    t = server.tokens()
    r = httpx.post(server.metadata()["revocation_endpoint"], data={"token": t.refresh, "client_id": t.client_id, "token_type_hint": "refresh_token"})
    assert r.status_code == 200
    assert server.refresh(t).status_code in (400, 401)


def test_nobody_revokes_another_clients_token(server):
    t = server.tokens()
    httpx.post(server.metadata()["revocation_endpoint"], data={"token": t.refresh, "client_id": server.new_client()})
    assert server.refresh(t).status_code == 200

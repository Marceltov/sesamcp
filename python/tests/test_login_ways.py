"""One form, two ways in: a pasted key (verify) or a password traded for a key in steps (exchange)."""

import json
import re

import httpx
import pytest
from sesamcp.config import ConfigError, load_service_config
from sesamcp.credentials import Ambiguous, pick, take
from sesamcp.login import build_hooks
from sesamcp.signin import LoginClient, LoginRejected

CONFIG = """service_name: App
upstream: http://app/mcp
fields:
  - {name: api_key, label: API key, type: password}
  - {name: email, label: Email}
  - {name: password, label: Password, type: password}
  - {name: otp, label: Code}
login:
  verify:
    fields: [api_key]
    request: {url: "http://app/me", headers: {Authorization: "Bearer {api_key}"}}
  exchange:
    fields: [email, password, otp]
    optional: [otp]
    steps:
      - request: {url: "http://app/login", json: {email: "{email}", password: "{password}", otp: "{otp}"}}
        take: {session: data.0.token.token}
      - request:
          url: "http://app/tokens"
          headers: {X-Token: "{session}"}
          json: {name: "{client_name}, {date} ({random})"}
        take: {api_key: data.token, key_id: data.id}
    error: error.code
revoke: {method: DELETE, url: "http://app/tokens/{key_id}", headers: {X-Token: "{api_key}"}}
messages: {"429": Too many attempts., WRONG: Wrong email or password., "403": This key may not read your account.}
upstream_headers: {Authorization: "Bearer {api_key}"}
static_tokens: api_key
"""
EMPTY = {"api_key": "", "email": "", "password": "", "otp": ""}
WHO = LoginClient(client_id="c", client_name="Claude", redirect_uri="https://claude.ai/cb")


class App:
    """The app: each path's first segment answers with the status and body it was given, else 200; the requests are kept."""

    def __init__(self, **status):
        """`status` maps a path segment to (status, body)."""
        self.status, self.seen = status, []

    def __call__(self, request):
        """Keep the request and answer it."""
        self.seen.append(request)
        name = request.url.path.strip("/").split("/")[0]
        status, body = self.status.get(name, (200, None))
        return httpx.Response(
            status,
            json=body
            if body is not None
            else {"me": {}, "login": {"data": [{"token": {"token": "sess"}}]}, "tokens": {"data": {"token": "minted", "id": 7}}}[name],
        )


def load(tmp_path, text=CONFIG):
    """The service config of this YAML text."""
    path = tmp_path / "c.yaml"
    path.write_text(text)
    return load_service_config(path, {})


def hooks(tmp_path, app, text=CONFIG):
    """The hooks of this config, in front of `app`."""
    return build_hooks(load(tmp_path, text), httpx.AsyncClient(transport=httpx.MockTransport(app)))


async def test_a_pasted_key_is_verified(tmp_path):
    app = App()
    assert await hooks(tmp_path, app).check_login({**EMPTY, "api_key": "k1"}, WHO) == {"api_key": "k1"}
    assert [r.url.path for r in app.seen] == ["/me"] and app.seen[0].method == "GET"


async def test_a_password_is_traded_in_steps(tmp_path):
    app = App()
    grant = await hooks(tmp_path, app).check_login({**EMPTY, "email": " a@b.c ", "password": " pw "}, WHO)
    assert grant == {"api_key": "minted", "key_id": "7"}  # never the password, the email or the session token
    login, tokens = app.seen
    assert json.loads(login.content) == {"email": "a@b.c", "password": " pw "}  # the empty code is left out
    assert tokens.headers["x-token"] == "sess"
    assert re.fullmatch(r"Claude, \d{4}-\d\d-\d\d \([0-9a-f]{4}\)", json.loads(tokens.content)["name"])


@pytest.mark.parametrize("form", [EMPTY, {**EMPTY, "api_key": "k", "email": "a"}, {**EMPTY, "api_key": " "}])
async def test_both_or_neither_is_refused_and_nothing_is_sent(tmp_path, form):
    app = App()
    with pytest.raises(LoginRejected, match="API key"):
        await hooks(tmp_path, app).check_login(form, WHO)
    assert not app.seen


@pytest.mark.parametrize("missing", ["email", "password"])
async def test_half_a_password_login_is_refused_and_nothing_is_sent(tmp_path, missing):
    app = App()
    form = {**EMPTY, "email": "a", "password": "p", missing: ""}
    with pytest.raises(LoginRejected, match=r"Email|Password"):
        await hooks(tmp_path, app).check_login(form, WHO)
    assert not app.seen


@pytest.mark.parametrize(
    "status,expected",
    [
        ({"tokens": (500, {})}, "HTTP 500"),
        ({"login": (429, {})}, "Too many attempts."),
        ({"login": (401, {"error": {"code": "WRONG"}})}, "Wrong email or password."),
        ({"tokens": (200, {"data": {}})}, "holds no"),
        ({"login": (200, [1])}, "holds no"),
    ],
)
async def test_a_failing_step_gives_no_grant(tmp_path, status, expected):
    with pytest.raises(LoginRejected, match=expected):
        await hooks(tmp_path, App(**status)).check_login({**EMPTY, "email": "a", "password": "p"}, WHO)


async def test_a_refused_key_gets_the_message_of_its_status(tmp_path):
    with pytest.raises(LoginRejected, match="may not read"):
        await hooks(tmp_path, App(me=(403, {}))).check_login({**EMPTY, "api_key": "k"}, WHO)


async def test_only_a_minted_key_is_revoked(tmp_path):
    app = App()
    h = hooks(tmp_path, app)
    await h.on_revoke({"api_key": "pasted"})
    assert not app.seen
    await h.on_revoke({"api_key": "minted", "key_id": "7"})
    assert [(r.method, r.url.path) for r in app.seen] == [("DELETE", "/tokens/7")]


def test_a_revoke_that_would_hit_a_pasted_key_is_refused(tmp_path):
    with pytest.raises(ConfigError, match="revoke"):
        load(tmp_path, CONFIG.replace("tokens/{key_id}", "tokens/current"))


@pytest.mark.parametrize(
    "old,new,match",
    [
        ("    fields: [api_key]\n", "", "fields"),
        ("fields: [api_key]", "fields: [api_key, email]", "email"),
        ("fields: [api_key]", "fields: [nope]", "nope"),
        ("{session}", "{key_id}", "key_id"),
        ("take: {api_key: data.token, key_id: data.id}", "take: {key_id: data.id}", "api_key"),
    ],
)
def test_a_config_that_cannot_work_is_refused(tmp_path, old, new, match):
    with pytest.raises(ConfigError, match=match):
        load(tmp_path, CONFIG.replace(old, new))


def test_pick_follows_names_and_list_positions():
    data = {"data": [{"token": {"token": "t", "n": 0}}]}
    assert pick(data, "data.0.token.token") == "t" and pick(data, "data.0.token.n") == 0
    for path in ("data.1", "data.x", "nope", "data.0.token.token.deeper", "data.-1"):
        with pytest.raises(KeyError):
            pick(data, path)


def _entry(company, token):
    """An entry of a login answer that lists companies, each with its token."""
    return {"company": {"id": company}, "token": {"token": token}}


def test_take_picks_the_one_entry_of_a_list_with_the_value():
    entry = _entry
    data = {"data": [entry("A", "ta"), entry("B.1", "tb"), entry(7, "t7")]}
    assert take(data, 'data[company.id="B.1"].token.token') == "tb" and take(data, 'data[company.id="7"].token.token') == "t7"
    assert take(data, "data.0.token.token") == "ta"
    for path in ('data[company.id="C"].token', 'nope[company.id="A"]'):
        with pytest.raises(KeyError) as e:
            take(data, path)
        assert not isinstance(e.value, Ambiguous)
    data["data"].append(entry("A", "again"))
    with pytest.raises(Ambiguous):
        take(data, 'data[company.id="A"].token')


@pytest.mark.parametrize("path", ["data[company.id=B]", 'data[x=""]', 'data["a"]', "a]b", 'data[a="b"]x'])
def test_a_take_path_written_wrong_is_refused(tmp_path, path):
    with pytest.raises(ConfigError, match=r'name\[field="value"\]'):
        load(tmp_path, CONFIG.replace("take: {api_key: data.token, key_id: data.id}", f"take: {{api_key: '{path}', key_id: data.id}}"))


async def test_an_account_is_kept_as_a_hash_of_this_deployment(tmp_path):
    from sesamcp.login import _account

    one, again, other = _account("s1", [" A@b.c"]), _account("s1", ["a@B.C "]), _account("s2", ["a@b.c"])
    assert one == again != other and "a@b.c" not in str(one)
    assert _account("s1", ["", " "]) == {}

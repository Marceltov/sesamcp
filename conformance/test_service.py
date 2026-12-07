"""The service: what a config file promises, in both modes, whatever language runs it."""

import base64
import contextlib
import copy
import json
import re
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from html import unescape

import backend as fake
import httpx
import pytest
from service import COMMANDS, Page, check, running
from wire import REDIRECT, body_of

KEY_FIELD = {"name": "api_key", "label": "API key", "type": "password"}
FORM = [KEY_FIELD, {"name": "email", "label": "Email"}, {"name": "password", "label": "Password", "type": "password"}]


def config(url: str, **more) -> dict:
    """A key pasted or a password traded; tools from the spec."""
    return {
        "service_name": "Pets",
        "instructions": "House rules.",
        "fields": FORM,
        "openapi": {
            "spec": {"url": f"{url}/openapi.json", "wait": 5},
            "api_url": f"{url}/api",
            "toolsets": ["pets", "files"],
            "never_exposed": ["/admin"],
            "guides": {"getPet": "Look one up."},
            "headers": {"X-Version": {"value": "v{spec.info.version}", "match": r"^([\d.]+)"}, "X-Static": "yes"},
            "read_only": ["searchPets"],
            "not_destructive": ["detachOwner"],
            "open_world": ["createPet"],
            "max_file_bytes": 1000,
            "max_upload_bytes": 2000,
            "fetch_hosts": ["localhost", "files.example"],
        },
        "login": {
            "verify": {"fields": ["api_key"], "request": {"url": f"{url}/api/me", "headers": {"X-Api-Key": "{api_key}"}}, "error": "code"},
            "exchange": {
                "fields": ["email", "password"],
                "error": "error.code",
                "reason": ["errors.0.text"],
                "steps": [
                    {
                        "request": {"url": f"{url}/api/session", "json": {"email": "{email}", "password": "{password}", "left": ""}},
                        "take": {"session": "data.session"},
                    },
                    {
                        "request": {
                            "url": f"{url}/api/keys",
                            "headers": {"Authorization": "Bearer {session}"},
                            "json": {"name": "{client_name}, {date} ({random})"},
                        },
                        "take": {"api_key": "result.0.key", "key_id": "result.0.id"},
                    },
                ],
            },
        },
        "messages": {"BAD_KEY": "This key is not valid.", "WRONG": "Wrong password.", "429": "Too many attempts."},
        "revoke": {"method": "DELETE", "url": f"{url}/api/keys/{{key_id}}", "headers": {"X-Api-Key": "{api_key}"}},
        "static_tokens": "api_key",
        "upstream_headers": {"X-Api-Key": "{api_key}"},
        "icons": [{"src": f"{url}/icon.png", "mime_type": "image/png"}],
        "favicon": f"{url}/favicon.ico",
        **more,
    }


def proxy(url: str, **more) -> dict:
    """A config that stands in front of the fake MCP server, with the form and headers of `config` and these settings changed."""
    c = config(url)
    for k in ("openapi", "icons"):
        del c[k]
    return {
        **c,
        "upstream": f"{url}/mcp",
        "vars": {"basic": {"base64": "u:{api_key}"}},
        "health": f"{url}/api/health",
        "upstream_headers": {"X-Api-Key": "{api_key}", "X-Basic": "Basic {basic}"},
        **more,
    }


def oidc(url: str, **more) -> dict:
    """The `oidc` login at the fake provider, for the pets group, with these settings changed."""
    return {"issuer": f"{url}/oidc/", "client_id": "sesam", "client_secret": "oidc-secret", "name": "Authentik", "allowed_groups": ["pets"], **more}


@pytest.fixture(scope="module")
def target(request):
    """The language under test."""
    return request.config.getoption("--target")


@pytest.fixture(scope="module")
def backend():
    """The fake app, for the whole module."""
    b = fake.Backend()
    yield b
    b.close()


@pytest.fixture(autouse=True)
def fresh(backend):
    """The fake app as every test starts: no requests, Ada at the provider, every answer as it is by default."""
    backend.requests.clear()
    backend.person = {"sub": "sub-ada", "preferred_username": "ada", "groups": ["pets"]}
    backend.tamper = {}
    backend.app_answer = {}
    backend.minted.clear()
    backend.minting = backend.taking = True
    backend.lasting = None


@pytest.fixture(scope="module")
def pets(target, backend, tmp_path_factory):
    """The OpenAPI service of `config`, for the whole module."""
    with running(target, config(backend.url), backend, tmp_path_factory.mktemp("pets")) as s:
        yield s


@pytest.fixture(scope="module")
def front(target, backend, tmp_path_factory):
    """The proxy in front of the fake MCP server, for the whole module."""
    with running(target, proxy(backend.url), backend, tmp_path_factory.mktemp("front")) as s:
        yield s


@pytest.fixture(scope="module")
def ada(pets):
    """An access token of Ada's at the OpenAPI service."""
    return pets.connect(api_key="key-ada").access


# -- the page ------------------------------------------------------------------------------------


def test_the_page_names_the_client_the_host_and_the_fields(pets):
    browser, page, _, _ = pets.open(pets.new_client(client_name="<b>Evil</b>"))
    assert page.status == 200 and "&lt;b&gt;Evil&lt;/b&gt;" in page.text and "<b>Evil" not in page.text
    assert "client.example" in page.text and 'name="api_key"' in page.text and "Pets" in page.text
    assert browser.get(page.url).headers["x-frame-options"] == "DENY"


def test_fields_show_what_the_config_says(target, backend, tmp_path):
    field = {
        **KEY_FIELD,
        "required": True,
        "autocomplete": "off",
        "inputmode": "numeric",
        "hint": "From the app.",
        "icon": "key",
        "link": {"text": "Get one", "url": "https://pets.example/keys"},
        "path": ["Settings", "Keys"],
        "bullets": {"label": "Scopes", "items": ["read", "draft"]},
        "group": "Use a key",
    }
    (tmp_path / "logo.svg").write_text("<svg/>")
    theme = {"light": {"accent": "#ff0000"}, "dark": {"accent": "#00ff00"}, "logo": "logo.svg", "logo_ratio": 2.5}
    c = proxy(backend.url, fields=[field], theme=theme, login={"verify": config(backend.url)["login"]["verify"]}, revoke=None)
    with running(target, c, backend, tmp_path) as s:
        text = s.open()[1].text
    for part in (
        "required",
        'autocomplete="off"',
        'inputmode="numeric"',
        "From the app.",
        "https://pets.example/keys",
        "Get one",
        "Settings",
        "Keys",
        "Scopes",
        "draft",
        "<summary>Use a key</summary>",
        "--accent:#ff0000",
        "--accent:#00ff00",
        "data:image/svg+xml;base64,PHN2Zy8+",
        "aspect-ratio:2.5000",
    ):
        assert part in text, part


def test_a_dead_link_says_so(pets):
    r = httpx.get(f"{pets.base}/login", params={"id": "nope"})
    assert r.status_code == 400 and "expired" in r.text


def test_a_finished_login_is_not_repeated(pets):
    browser, page, _, _ = pets.open()
    assert isinstance(pets.submit(browser, page, api_key="key-ada"), str)
    again = pets.submit(browser, page, api_key="key-ada")
    assert isinstance(again, Page) and "already" in again.text


def test_five_wrong_tries_end_the_login(pets):
    browser, page, _, _ = pets.open()
    for _ in range(5):
        wrong = pets.submit(browser, page, api_key="nope")
        assert wrong.status == 401 and "This key is not valid." in wrong.text and 'role="alert"' in wrong.text
    over = pets.submit(browser, page, api_key="key-ada")
    assert over.status == 400 and "expired" in over.text


def test_favicon_leads_to_the_app(pets, backend):
    r = httpx.get(f"{pets.base}/favicon.ico")
    assert r.status_code == 302 and r.headers["location"] == f"{backend.url}/favicon.ico"


# -- how a login is checked ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "values, says",
    [
        ({"api_key": "nope"}, "This key is not valid."),
        ({"email": "ada", "password": "no"}, "Wrong password."),
        ({"email": "ada", "password": "other"}, "Pets: Ask the keeper."),
        ({"email": "ada", "password": "locked"}, "Too many attempts."),
        ({"email": "ada"}, "Also fill in: Password."),
        ({}, "Fill in either API key, or Email, Password."),
        ({"api_key": "key-ada", "email": "ada", "password": "pw"}, "Fill in either API key, or Email, Password."),
    ],
)
def test_refusals_are_shown(pets, values, says):
    browser, page, _, _ = pets.open()
    r = pets.submit(browser, page, **values)
    assert isinstance(r, Page) and r.status == 401 and says in r.text, r


def test_an_exchange_names_its_key_after_the_client(pets, backend):
    pets.connect(email=" ada ", password="pw")
    assert json.loads(backend.to("/api/session")[-1]["raw"]) == {"email": "ada", "password": "pw"}  # trimmed, the empty one left out
    made = json.loads(backend.to("/api/keys")[-1]["raw"])["name"]
    assert made.startswith("Claude, 20") and made.endswith(")")


def by_company(url: str, company: str) -> dict:
    """`config`, whose exchange takes the key of one company from a list of them."""
    c = config(url)
    picked = f'data[company.id="{company}"].token'
    c["login"]["exchange"]["steps"][1] = {
        "request": {"url": f"{url}/api/companies", "headers": {"Authorization": "Bearer {session}"}},
        "take": {"api_key": f"{picked}.token", "key_id": f"{picked}.id"},
    }
    return c


def test_an_exchange_takes_the_entry_of_a_list_with_the_value(target, backend, tmp_path):
    with running(target, by_company(backend.url, "c-anna"), backend, tmp_path) as s:
        t = s.connect(email="ada", password="pw")
        assert s.call(t.access, "listPets")["structuredContent"]
        assert backend.requests[-1]["headers"]["x-api-key"] == "key-anna"
        assert s.revoke(t).status_code == 200 and backend.to("/api/keys/8")[-1]["method"] == "DELETE"


@pytest.mark.parametrize(
    ("company", "says"),
    [
        ("c-none", "The login answer holds no 'data[company.id=\"c-none\"].token.token'."),
        ("c-two", "The login answer holds more than one entry for 'data[company.id=\"c-two\"].token.token'."),
    ],
)
def test_an_exchange_takes_no_entry_when_none_or_two_have_the_value(target, backend, tmp_path, company, says):
    with running(target, by_company(backend.url, company), backend, tmp_path) as s:
        browser, page, _, _ = s.open()
        r = s.submit(browser, page, email="ada", password="pw")
        assert isinstance(r, Page) and r.status == 401 and unescape(says) in unescape(r.text), r


def test_a_minted_key_is_revoked_with_the_token_and_a_pasted_one_is_not(pets, backend):
    minted = pets.connect(email="ada", password="pw")
    assert pets.call(minted.access, "listPets")["structuredContent"]
    assert backend.requests[-1]["headers"]["x-api-key"] == "key-minted"
    assert pets.revoke(minted).status_code == 200
    (gone,) = backend.to("/api/keys/7")
    assert gone["method"] == "DELETE" and gone["headers"]["x-api-key"] == "key-minted"
    assert pets.rpc("tools/list", token=minted.access).status_code == 401
    assert pets.refresh(minted).status_code in (400, 401)
    pasted = pets.connect(api_key="key-ada")
    assert pets.revoke(pasted).status_code == 200
    assert pets.rpc("tools/list", token=pasted.access).status_code == 401
    assert len(backend.to("/api/keys/7")) == 1


def test_the_access_token_revokes_the_connection_too(pets, backend):
    t = pets.connect(email="ada", password="pw")
    assert pets.revoke(t, t.access).status_code == 200
    assert pets.rpc("tools/list", token=t.access).status_code == 401 and pets.refresh(t).status_code in (400, 401)
    assert len(backend.to("/api/keys/7")) == 1


def test_a_token_stands_on_its_connection(pets, request):
    """Not only on the stored login. Seen from inside, as revoking over HTTP ends both."""
    if request.config.getoption("--target") != "typescript":
        return
    t = pets.connect(api_key="key-ada")
    assert pets.rpc("tools/list", token=t.access).status_code == 200
    with contextlib.closing(sqlite3.connect(pets.log.parent / "data" / "auth.sqlite")) as db, db:
        assert db.execute('delete from "oauthConsent" where clientId = ?', [t.client_id]).rowcount == 1
    assert pets.rpc("tools/list", token=t.access).status_code == 401


def test_another_client_cannot_revoke(pets, backend):
    t = pets.connect(email="ada", password="pw")
    other = pets.new_client()
    for token in (t.refresh, t.access):
        pets.revoke(t, token, client_id=other)
    assert pets.rpc("tools/list", token=t.access).status_code == 200 and not backend.to("/api/keys/7")


def test_two_sign_ins_at_one_client_keep_their_own_keys(pets, backend):
    client = pets.new_client()
    ada, anna = pets.connect(client_id=client, api_key="key-ada"), pets.connect(client_id=client, api_key="key-anna")
    for t, key in ((ada, "key-ada"), (anna, "key-anna"), (ada, "key-ada")):
        pets.call(t.access, "listPets")
        assert backend.requests[-1]["headers"]["x-api-key"] == key
    pets.revoke(ada)
    assert pets.rpc("tools/list", token=anna.access).status_code == 200


def test_a_refreshed_token_keeps_the_key(pets, backend):
    t = pets.connect(api_key="key-anna")
    new = pets.refresh(t).json()
    pets.call(new["access_token"], "listPets")
    assert backend.requests[-1]["headers"]["x-api-key"] == "key-anna"


@pytest.mark.parametrize("sent", ["key-ada", "Bearer key-ada"])
def test_a_raw_key_is_passed_on(pets, backend, sent):
    r = pets.rpc("tools/call", {"name": "listPets", "arguments": {}}, authorization=sent)
    assert "Rex" in r.text and backend.requests[-1]["headers"]["x-api-key"] == "key-ada"
    assert "authorization" not in backend.requests[-1]["headers"]


@pytest.mark.parametrize("sent", [None, "Basic a2V5LWFkYTo="])
def test_anything_else_is_challenged(pets, sent):
    r = pets.rpc("tools/list", **({"authorization": sent} if sent else {}))
    assert r.status_code == 401 and "resource_metadata=" in r.headers["www-authenticate"]


def test_a_changed_access_token_never_reaches_the_app(pets, backend, ada):
    r = pets.rpc("tools/call", {"name": "listPets", "arguments": {}}, token=ada[:-6] + "AAAAAA")
    assert r.status_code == 401 and not backend.to("/api/pets")


def test_another_sites_page_is_refused(pets, ada):
    assert pets.rpc("tools/list", token=ada, origin="https://evil.example").status_code == 403


def test_the_form_is_not_taken_from_another_site(pets):
    _, page, _, _ = pets.open()
    assert not httpx.post(page.url, data={"way": "form", "api_key": "key-ada"}).headers.get("location", "").startswith(REDIRECT)


def test_users_in_the_config(target, backend, tmp_path):
    # argon2id of "pw", as `sesamcp hash` prints it
    hashed = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHRzb21lc2FsdA$"
    import subprocess

    hashed = subprocess.run(
        [*COMMANDS["python"][:-1], "python", "-c", "from sesamcp.login import hash_password; print(hash_password('pw'))"],
        capture_output=True,
        text=True,
    ).stdout.strip()
    c = proxy(
        backend.url,
        fields=[{"name": "user", "label": "User"}, {"name": "password", "label": "Password", "type": "password"}],
        login={"users": "${USERS}"},
        revoke=None,
        static_tokens=None,
        vars={},
        upstream_headers={"X-User": "{user}"},
    )
    with running(target, c, backend, tmp_path, USERS=f"ada:{hashed}") as s:
        browser, page, _, _ = s.open()
        for user, password in (("ada", "no"), ("bob", "pw"), ("ada", "")):
            assert "Wrong user name or password." in s.submit(browser, page, user=user, password=password).text
        t = s.connect(user="ada", password="pw")
        assert s.rpc("tools/list", token=t.access).status_code == 200
        assert backend.to("/mcp")[-1]["headers"]["x-user"] == "ada"
        assert s.rpc("tools/list", authorization="key-ada").status_code == 401


def test_the_upstream_checks_a_login(target, backend, tmp_path):
    with running(target, proxy(backend.url, fields=[KEY_FIELD], login={"upstream": {}}, revoke=None), backend, tmp_path) as s:
        browser, page, _, _ = s.open()
        assert "refused these credentials (HTTP 401)" in s.submit(browser, page, api_key="nope").text
        assert s.connect(api_key="key-ada")


def test_an_unreachable_app_is_not_a_wrong_password(target, backend, tmp_path):
    c = proxy(backend.url)
    c["login"]["verify"]["request"]["url"] = "http://localhost:9/me"
    with running(target, c, backend, tmp_path) as s:
        browser, page, _, _ = s.open()
        assert "unreachable, try again later" in s.submit(browser, page, api_key="key-ada").text


def test_a_restart_keeps_sign_ins_and_a_new_secret_ends_them(target, backend, tmp_path):
    with running(target, proxy(backend.url), backend, tmp_path) as s:
        t = s.connect(api_key="key-ada")
        base = s.base
    raw = b"".join(f.read_bytes() for f in (tmp_path / "data").rglob("*") if f.is_file())
    assert b"key-ada" not in raw and t.refresh.encode() not in raw
    port = base.rsplit(":", 1)[1]
    with running(target, proxy(backend.url), backend, tmp_path, MCP_PORT=port, MCP_BASE_URL=base) as s:
        s.base = base
        assert s.rpc("tools/list", token=t.access).status_code == 200
        t.refresh = s.refresh(t).json()["refresh_token"]
    with running(target, proxy(backend.url), backend, tmp_path, secret="b" * 40, MCP_PORT=port, MCP_BASE_URL=base) as s:
        s.base = base
        assert s.rpc("tools/list", token=t.access).status_code == 401
        assert s.refresh(t).status_code in (400, 401)
        assert s.connect(api_key="key-ada")


# -- at a provider ---------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def alone(target, backend, tmp_path_factory):
    """A proxy whose only way in is the provider, and only for eve."""
    c = proxy(
        backend.url,
        fields=[],
        login={"oidc": oidc(backend.url, allowed_users=["eve"])},
        revoke=None,
        static_tokens=None,
        vars={},
        upstream_headers={"X-User": "{user}"},
    )
    with running(target, c, backend, tmp_path_factory.mktemp("alone")) as s:
        yield s


def test_the_provider_says_who_it_is(alone, backend):
    t = alone.connect("oidc")
    assert alone.rpc("tools/list", token=t.access).status_code == 200
    assert backend.to("/mcp")[-1]["headers"]["x-user"] == "ada"
    backend.person = {"sub": "sub-eve", "preferred_username": "eve", "groups": []}
    assert alone.connect("oidc")


def test_a_round_at_the_provider_is_used_once(alone):
    browser, page, _, _ = alone.open()
    r = alone.post(browser, page, "oidc")
    while not r.headers["location"].startswith(f"{alone.base}/login/callback"):
        r = browser.get(httpx.URL(r.url).join(r.headers["location"]))
    back = httpx.URL(r.headers["location"])
    assert browser.get(back.copy_remove_param("code").copy_add_param("error", "access_denied")).status_code == 400
    again = browser.get(back)
    assert again.status_code == 400 and "location" not in again.headers


def to_callback(browser, r) -> httpx.URL:
    """Follows the provider up to the address that leads back, without opening it."""
    while not r.headers["location"].split("?")[0].endswith("/login/callback"):
        r = browser.get(httpx.URL(r.url).join(r.headers["location"]))
    return httpx.URL(r.headers["location"])


def test_a_round_belongs_to_the_browser_that_started_it(alone):
    browser, page, _, _ = alone.open()
    r = alone.post(browser, page, "oidc")
    back = to_callback(httpx.Client(), r)
    other = httpx.Client(timeout=30)
    other.cookies.update({k: "x" * 43 for k in browser.cookies})
    for stranger in (httpx.Client(timeout=30), other):
        refused = stranger.get(back)
        assert refused.status_code == 400 and "location" not in refused.headers and "another browser" in refused.text
    assert browser.get(back).headers["location"].startswith(REDIRECT)  # and the round was not used up


def test_a_cookie_of_one_round_does_not_open_another(alone):
    mine, page, _, _ = alone.open()
    alone.post(mine, page, "oidc")
    browser, page, _, _ = alone.open()
    back = to_callback(httpx.Client(), alone.post(browser, page, "oidc"))
    assert mine.get(back).status_code == 400
    value = next(iter(dict(mine.cookies).values()))
    forged = httpx.Client(timeout=30, cookies={k: value for k in browser.cookies})
    assert forged.get(back).status_code == 400


def test_rounds_in_two_tabs_both_work(alone):
    browser, page, _, _ = alone.open()
    _, second, _, _ = alone.open()
    backs = [to_callback(httpx.Client(), alone.post(browser, p, "oidc")) for p in (page, second)]
    for back in backs:
        assert browser.get(back).headers["location"].startswith(REDIRECT)


def test_the_rounds_cookie_is_out_of_reach(target, backend, tmp_path, alone):
    browser, page, _, _ = alone.open()
    cookie = alone.post(browser, page, "oidc").headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=lax" in cookie and "max-age=600" in cookie and "domain=" not in cookie
    c = proxy(backend.url, fields=[], login={"oidc": oidc(backend.url)}, revoke=None, static_tokens=None, vars={}, upstream_headers={"X-User": "{user}"})
    with running(target, c, backend, tmp_path, MCP_BASE_URL="https://mcp.example") as s:
        # reached without TLS here, as behind a proxy
        def local(url):
            u = httpx.URL(url)
            return httpx.URL(s.base).copy_with(raw_path=u.raw_path) if u.host == "mcp.example" else u

        meta = httpx.get(f"{s.base}/.well-known/oauth-authorization-server").json()
        client = httpx.post(
            local(meta["registration_endpoint"]),
            json={
                "client_name": "Claude",
                "redirect_uris": [REDIRECT],
                "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
            },
        )
        assert client.status_code in (200, 201), client.text
        r = httpx.get(
            local(meta["authorization_endpoint"]),
            params={
                "response_type": "code",
                "client_id": client.json()["client_id"],
                "redirect_uri": REDIRECT,
                "state": "st",
                "code_challenge": "a" * 43,
                "code_challenge_method": "S256",
                "resource": "https://mcp.example/mcp",
            },
            headers={"accept": "text/html"},
        )
        page = httpx.get(local(httpx.URL("https://mcp.example").join(r.headers["location"])))
        assert page.status_code == 200, page.text
        action, hidden = Page(str(page.url), 200, page.text).form("oidc")
        r = httpx.post(local(action), data={**hidden, "way": "oidc"}, headers={"origin": "https://mcp.example"})
        cookie = r.headers["set-cookie"].lower()
        assert cookie.startswith("__host-") and "; secure" in cookie and "; path=/;" in cookie + ";"


CROSS = [{"origin": "https://evil.example"}, {"sec-fetch-site": "cross-site", "origin": "null"}, {"sec-fetch-site": "same-site"}, {"origin": "null"}]


@pytest.mark.parametrize("headers", CROSS)
def test_another_site_cannot_send_the_form(alone, headers):
    browser, page, _, _ = alone.open()
    action, hidden = page.form("oidc")
    r = browser.post(action, data={**hidden, "way": "oidc"}, headers=headers)
    assert r.status_code == 403 and "location" not in r.headers and "set-cookie" not in r.headers
    assert isinstance(alone.submit(browser, page, "oidc"), str)  # the login itself still stands


@pytest.mark.parametrize("headers", [{"sec-fetch-site": "same-origin"}, {"sec-fetch-site": "same-origin", "origin": "null"}, {}])
def test_the_pages_own_form_is_taken(alone, headers):
    browser, page, _, _ = alone.open()
    action, hidden = page.form("oidc")
    assert browser.post(action, data={**hidden, "way": "oidc"}, headers=headers).status_code == 303


def test_the_page_lets_a_browser_name_its_origin(alone):
    browser, page, _, _ = alone.open()  # under no-referrer a browser sends `Origin: null` with the page's own form
    assert browser.get(page.url).headers["referrer-policy"] == "same-origin"


def test_the_form_and_the_link_are_guarded_too(target, backend, tmp_path):
    login = {"verify": config(backend.url)["login"]["verify"], "oidc": oidc(backend.url, link=True)}
    with running(target, proxy(backend.url, fields=[KEY_FIELD], login=login, revoke=None), backend, tmp_path) as s:
        for headers in CROSS:
            browser, page, _, _ = s.open()
            action, hidden = page.form("form")
            assert browser.post(action, data={**hidden, "way": "form", "api_key": "key-ada"}, headers=headers).status_code == 403
        ask = s.submit(browser, page, "oidc")
        action, hidden = ask.form("form")
        data = {**hidden, "way": "form", "api_key": "key-anna"}
        assert browser.post(action, data=data, headers={"origin": "https://evil.example"}).status_code == 403
        stranger = httpx.post(action, data=data, headers={"origin": s.base})
        assert stranger.status_code == 400 and "another browser" in stranger.text and not backend.to("/api/me")
        assert isinstance(s.submit(browser, ask, api_key="key-ada"), str)


@pytest.mark.parametrize("linking", [False, True])
def test_guesses_sent_at_once_are_counted_before_they_are_checked(target, backend, tmp_path, linking):
    login = {"verify": config(backend.url)["login"]["verify"], "oidc": oidc(backend.url, link=True)}
    with running(target, proxy(backend.url, fields=[KEY_FIELD], login=login, revoke=None), backend, tmp_path) as s:
        browser, page, _, _ = s.open()
        if linking:
            page = s.submit(browser, page, "oidc")
        with ThreadPoolExecutor(12) as pool:
            answers = list(pool.map(lambda n: s.post(browser, page, api_key=f"nope-{n}").status_code, range(12)))
        assert len(backend.to("/api/me")) == 5 and sorted(answers) == [400] * 7 + [401] * 5
        assert s.post(browser, page, api_key="key-ada").status_code == 400


def test_a_right_login_sent_twice_at_once_gives_one_code(pets):
    browser, page, _, _ = pets.open()
    with ThreadPoolExecutor(4) as pool:
        answers = list(pool.map(lambda _: pets.post(browser, page, api_key="key-ada"), range(4)))
    assert sum(a.is_redirect for a in answers) == 1


@pytest.mark.parametrize(
    "person, says",
    [
        ({"preferred_username": "bob", "groups": ["other"]}, "bob may not use Pets."),
        ({"groups": ["pets"]}, "sent no preferred_username"),
    ],
)
def test_who_may_not_is_told(alone, backend, person, says):
    backend.person = {"sub": "sub-ada", **person}
    browser, page, _, _ = alone.open()
    r = alone.submit(browser, page, "oidc")
    assert isinstance(r, Page) and r.status == 403 and says in r.text


@pytest.mark.parametrize("change", [{"nonce": "other"}, {"aud": "other"}, {"iss": "https://evil.example"}, {"exp": 1}, {"sub": "sub-other"}])
def test_a_wrong_id_token_is_refused(alone, backend, change):
    backend.tamper = change
    browser, page, _, _ = alone.open()
    r = alone.submit(browser, page, "oidc")
    assert isinstance(r, Page) and r.status == 400 and "Authentik" in r.text


def test_an_id_token_of_another_key_is_refused(alone, backend):
    from cryptography.hazmat.primitives.asymmetric import rsa

    real, calls = backend.key, []
    alone.connect("oidc")  # the service knows the real keys
    public = real.public_key()

    class Forged:
        def __init__(self, key):
            self.key = key

        def public_key(self):
            calls.append(1)
            return public

    forged = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    backend.key = forged
    try:
        browser, page, _, _ = alone.open()
        r = alone.submit(browser, page, "oidc")
        assert isinstance(r, Page) and r.status == 400
    finally:
        backend.key = real


def test_a_state_works_once(alone):
    browser, page, _, _ = alone.open()
    r = alone.post(browser, page, "oidc")
    back = browser.get(r.headers["location"]).headers["location"]
    assert browser.get(back).is_redirect
    assert "expired" in browser.get(back).text or "already" in browser.get(back).text
    assert browser.get(f"{alone.base}/login/callback", params={"state": "x", "code": "y"}).status_code == 400


def test_the_providers_refusal_is_shown_escaped(alone):
    browser, page, _, _ = alone.open()
    state = httpx.URL(alone.post(browser, page, "oidc").headers["location"]).params["state"]
    r = browser.get(f"{alone.base}/login/callback", params={"state": state, "error": "<b>no"})
    assert r.status_code == 400 and "&lt;b&gt;no" in r.text


def test_the_provider_buys_the_credential(target, backend, tmp_path):
    credential = {
        "token": "token",
        "variable": "api_key",
        "request": {"method": "POST", "url": f"{backend.url}/api/app-token", "headers": {"Authorization": "Bearer {access_token}"}, "json": {"for": "{user}"}},
    }
    c = proxy(backend.url, fields=[], login={"oidc": oidc(backend.url, credential=credential)}, revoke=None, static_tokens=None)
    with running(target, c, backend, tmp_path) as s:
        t = s.connect("oidc")
        assert json.loads(backend.to("/api/app-token")[0]["raw"]) == {"for": "ada"}
        s.rpc("tools/list", token=t.access)
        assert backend.to("/mcp")[-1]["headers"]["x-api-key"] == "key-ada"


# A credential made with {user} alone (Mealie's reverse-proxy login), made again when the app refuses it.
RENEWED = {
    "token": "access_token",
    "variable": "api_key",
    "renew": True,
    "request": {"method": "GET", "url": "{url}/api/auth/reverse-proxy", "headers": {"X-Forwarded-User": "{user}", "X-Proxy-Secret": "rp-secret"}},
}


def renewed(url: str) -> dict:
    """The `oidc` login whose API key the service makes itself, through the app's reverse-proxy sign-in, and makes again when it is refused."""
    return {"oidc": oidc(url, credential={**RENEWED, "request": {**RENEWED["request"], "url": f"{url}/api/auth/reverse-proxy"}})}


@pytest.fixture(scope="module")
def renewing(target, backend, tmp_path_factory):
    """A proxy whose API key comes from the provider sign-in, made again when the app refuses it."""
    c = proxy(backend.url, fields=[], login=renewed(backend.url), revoke=None, static_tokens=None)
    with running(target, c, backend, tmp_path_factory.mktemp("renewing")) as s:
        yield s


def test_a_credential_that_needs_no_access_token_is_made_again_when_the_app_refuses_it(renewing, backend):
    t = renewing.connect("oidc")
    made = backend.to("/api/auth/reverse-proxy")
    assert len(made) == 1 and made[0]["headers"]["x-forwarded-user"] == "ada" and "authorization" not in made[0]["headers"]
    assert rpc(renewing, t.access, "tools/list").status_code == 200
    first = backend.to("/mcp")[-1]["headers"]["x-api-key"]
    backend.minted.clear()  # the key ended at the app
    with ThreadPoolExecutor(3) as pool:
        answers = list(pool.map(lambda _: rpc(renewing, t.access, "tools/list").status_code, range(3)))
    assert answers == [200] * 3
    assert len(backend.to("/api/auth/reverse-proxy")) == 2  # made again once, for all three
    again = backend.to("/mcp")[-1]["headers"]["x-api-key"]
    assert again != first and again in backend.minted
    refreshed = renewing.refresh(t).json()  # the new key is the connection's, past its next token
    assert rpc(renewing, refreshed["access_token"], "tools/list").status_code == 200
    assert backend.to("/mcp")[-1]["headers"]["x-api-key"] == again and len(backend.to("/api/auth/reverse-proxy")) == 2
    assert again not in renewing.log.read_text()


def test_a_credential_made_again_is_tried_once(renewing, backend):
    t = renewing.connect("oidc")
    backend.requests.clear()
    backend.minted.clear()
    backend.taking = False  # the app takes none of the new keys either
    assert rpc(renewing, t.access, "tools/list").status_code == 401  # as without renew: sign in again
    assert len(backend.to("/api/auth/reverse-proxy")) == 1 and len(backend.to("/mcp")) == 2


def test_a_credential_that_cannot_be_made_again_fails_as_before(renewing, backend):
    t = renewing.connect("oidc")
    backend.requests.clear()
    backend.minted.clear()
    backend.minting = False
    assert rpc(renewing, t.access, "tools/list").status_code == 401
    assert len(backend.to("/api/auth/reverse-proxy")) == 1 and len(backend.to("/mcp")) == 1
    backend.minting = True
    assert rpc(renewing, t.access, "tools/list").status_code == 200  # the next call tries again


def test_a_credential_that_ends_is_made_again_before_it_ends(renewing, backend):
    backend.lasting = 1  # inside the margin: made again at the first call
    t = renewing.connect("oidc")
    backend.lasting = 3600
    with ThreadPoolExecutor(3) as pool:
        answers = list(pool.map(lambda _: rpc(renewing, t.access, "tools/list").status_code, range(3)))
    assert answers == [200] * 3
    assert len(backend.to("/api/auth/reverse-proxy")) == 2 and len(backend.to("/mcp")) == 3  # before the call: the app refused none
    assert backend.to("/mcp")[-1]["headers"]["x-api-key"] == f"rp-ada-{backend.made}"
    assert rpc(renewing, t.access, "tools/list").status_code == 200 and len(backend.to("/api/auth/reverse-proxy")) == 2


def test_a_credential_that_cannot_be_made_before_it_ends_is_used_as_it_is(renewing, backend):
    backend.lasting = 1
    t = renewing.connect("oidc")
    backend.minting = False
    assert rpc(renewing, t.access, "tools/list").status_code == 200  # the app still takes it
    assert backend.to("/mcp")[-1]["headers"]["x-api-key"] == f"rp-ada-{backend.made}"


def test_tools_from_a_spec_get_the_credential_made_again(target, backend, tmp_path):
    c = config(backend.url, fields=[], login=renewed(backend.url), revoke=None, static_tokens=None)
    with running(target, c, backend, tmp_path) as s:
        t = s.connect("oidc")
        assert s.call(t.access, "listPets")["structuredContent"]
        backend.minted.clear()
        assert s.call(t.access, "listPets")["structuredContent"]
        assert len(backend.to("/api/auth/reverse-proxy")) == 2
        assert backend.to("/api/pets")[-1]["headers"]["x-api-key"] in backend.minted
        backend.minted.clear()
        backend.minting = False
        r = s.call(t.access, "listPets")
        assert r["isError"] and "sign in again" in r["content"][0]["text"]


def test_a_key_is_linked_once(target, backend, tmp_path):
    login = {"verify": config(backend.url)["login"]["verify"], "oidc": oidc(backend.url, link=True)}
    with running(target, proxy(backend.url, fields=[KEY_FIELD], login=login, revoke=None), backend, tmp_path) as s:
        browser, page, _, _ = s.open()
        ask = s.submit(browser, page, "oidc")
        assert isinstance(ask, Page) and "Signed in at Authentik as ada" in ask.text
        wrong = s.submit(browser, ask, api_key="nope")
        assert wrong.status == 401 and "This key is not valid." in wrong.text
        back = s.submit(browser, wrong, api_key="key-ada")
        assert isinstance(back, str)
        t = s.connect("oidc")  # at once
        s.rpc("tools/list", token=t.access)
        assert backend.to("/mcp")[-1]["headers"]["x-api-key"] == "key-ada"
        s.revoke(t)
        assert s.connect("oidc")  # the linked key is the next sign-in's
        browser, page, _, _ = s.open()
        assert "Link a different key" in page.text
        relinked = s.submit(browser, s.submit(browser, page, "oidc", relink="1"), api_key="key-anna")
        assert isinstance(relinked, str)
        s.rpc("tools/list", token=s.connect("oidc").access)
        assert backend.to("/mcp")[-1]["headers"]["x-api-key"] == "key-anna"
        backend.person = {"sub": "sub-bob", "preferred_username": "bob", "groups": ["pets"]}
        browser, page, _, _ = s.open()
        assert isinstance(s.submit(browser, page, "oidc"), Page)  # another person has no link
        assert s.connect("form", api_key="key-ada")  # and the form works without the provider


# -- how often one may guess -------------------------------------------------------------------------


def guesses(s, backend, jobs, width=20):
    """Wrong logins at once, each on a sign-in of its own: the answers' status codes, in order."""
    client = s.new_client()

    def one(job):
        address, values = job
        browser, page, _, _ = s.open(client)
        if address:
            browser.headers["x-forwarded-for"] = address
        return s.post(browser, page, **values).status_code

    with ThreadPoolExecutor(width) as pool:
        return list(pool.map(one, jobs))


@pytest.fixture
def guarded(target, backend, tmp_path):
    """A service of its own, so its sign-in limits start at zero."""
    with running(target, config(backend.url), backend, tmp_path) as s:
        yield s


def key(n):
    """A wrong API key, a new one each time."""
    return {"api_key": f"nope-{n}"}


def test_an_address_may_guess_twenty_times_over_all_its_sign_ins(guarded, backend):
    told = guesses(guarded, backend, [("203.0.113.5", key(n)) for n in range(25)], 25)
    assert sorted(told) == [401] * 20 + [429] * 5 and len(backend.to("/api/me")) == 20
    browser, page, _, _ = guarded.open()
    browser.headers["x-forwarded-for"] = "203.0.113.5"
    r = guarded.post(browser, page, api_key="key-ada")
    assert r.status_code == 429 and int(r.headers["retry-after"]) > 0 and "Too many failed logins" in r.text  # a right one waits too
    browser.headers["x-forwarded-for"] = "203.0.113.6"
    assert guarded.post(browser, page, api_key="key-ada").is_redirect


def test_what_the_client_writes_into_the_header_is_not_its_address(guarded, backend):
    told = guesses(guarded, backend, [(f"198.51.100.{n}, 203.0.113.7", key(n)) for n in range(25)], 25)
    assert told.count(429) == 5


def test_an_ipv6_network_counts_as_one_address(guarded, backend):
    told = guesses(guarded, backend, [(f"2001:db8:1:2::{n + 1:x}", key(n)) for n in range(25)], 25)
    assert told.count(429) == 5
    assert guesses(guarded, backend, [("2001:db8:1:3::1", key(1)), ("::ffff:203.0.113.9", key(2))]) == [401, 401]


def test_behind_two_proxies(target, backend, tmp_path):
    with running(target, config(backend.url), backend, tmp_path, MCP_PROXY_HOPS="2") as s:
        told = guesses(s, backend, [(f"198.51.100.{n}, 203.0.113.7", key(n)) for n in range(25)], 25)
        assert told == [401] * 25
        told = guesses(s, backend, [(f"192.0.2.{n}, 203.0.113.8, 203.0.113.7", key(n)) for n in range(25)], 25)
        assert told.count(429) == 5
        told = guesses(s, backend, [("203.0.113.20", key(n)) for n in range(25)], 25)  # one proxy passed by
        assert told.count(429) == 5


def test_an_account_is_guarded_from_many_addresses(guarded, backend):
    def job(n, email):
        return f"203.0.113.{n % 200}", {"email": email, "password": "no"}

    told = guesses(guarded, backend, [job(n, ("Ada ", "ada")[n % 2]) for n in range(55)], 55)
    assert sorted(told) == [401] * 50 + [429] * 5
    assert guesses(guarded, backend, [job(1, "eve")]) == [401]


def test_logins_that_work_are_not_counted(guarded, backend):
    told = guesses(guarded, backend, [("203.0.113.5", {"api_key": "key-ada"}) for _ in range(25)], 5)
    assert told == [302] * 25


@pytest.mark.parametrize("hops", ["0", "-1", "x"])
def test_proxy_hops_are_a_number(target, backend, tmp_path, hops):
    with pytest.raises(AssertionError, match="MCP_PROXY_HOPS"), running(target, config(backend.url), backend, tmp_path, MCP_PROXY_HOPS=hops):
        pass


def test_linking_counts_too(target, backend, tmp_path):
    login = {"verify": config(backend.url)["login"]["verify"], "oidc": oidc(backend.url, link=True)}
    with running(target, proxy(backend.url, fields=[KEY_FIELD], login=login, revoke=None), backend, tmp_path) as s:
        browser, page, _, _ = s.open()
        ask = s.submit(browser, page, "oidc")
        browser.headers["x-forwarded-for"] = "203.0.113.5"
        assert guesses(s, backend, [("203.0.113.5", key(n)) for n in range(20)]) == [401] * 20
        assert s.post(browser, ask, api_key="key-ada").status_code == 429
        browser.headers["x-forwarded-for"] = "203.0.113.6"
        assert s.post(browser, ask, api_key="key-ada").is_redirect


# -- at the app itself (login.app) -----------------------------------------------------------------


def app_login(url: str, style: str = "json", **more) -> dict:
    """The `app` login at the fake app's own sign-in, with these settings changed."""
    return {
        "authorize_url": f"{url}/app/authorize",
        "token": {"url": f"{url}/app/token", "style": style},
        "client_id": "sesam-app",
        "client_secret": "app-secret",
        "name": "Pets",
        "take": {"user": "user.username", "api_key": "access_token"},
        "groups": "user.groups",
        "allowed_groups": ["pets"],
        **more,
    }


@pytest.fixture(scope="module")
def own(target, backend, tmp_path_factory):
    """A proxy whose way in is the app's own sign-in."""
    c = proxy(backend.url, fields=[], login={"app": app_login(backend.url)}, revoke=None, static_tokens=None)
    with running(target, c, backend, tmp_path_factory.mktemp("own")) as s:
        yield s


def test_the_app_signs_in_on_its_own_page_and_calls_carry_its_credential(own, backend):
    browser, page, _, _ = own.open()
    r = own.post(browser, page, "oidc")
    assert r.status_code == 303
    asked = httpx.URL(r.headers["location"])
    assert asked.path == "/app/authorize" and asked.params["client_id"] == "sesam-app" and asked.params["code_challenge_method"] == "S256"
    assert asked.params["redirect_uri"] == f"{own.base}/login/callback" and asked.params["state"] and "nonce" not in asked.params
    t = own.connect("oidc")
    sent = json.loads(backend.to("/app/token")[-1]["raw"])
    assert sent["grant_type"] == "authorization_code" and sent["client_secret"] == "app-secret" and sent["code_verifier"]
    assert sent["redirect_uri"] == f"{own.base}/login/callback"
    assert rpc(own, t.access, "tools/list").status_code == 200
    seen = backend.to("/mcp")[-1]["headers"]
    assert seen["x-api-key"] == "key-ada" and "authorization" not in seen
    assert not {"key-ada", "app-secret", "rt-"} & set(re.findall(r"key-ada|app-secret|rt-", own.log.read_text()))


def test_tools_from_a_spec_run_as_the_person_the_app_signed_in(target, backend, tmp_path):
    c = config(
        backend.url,
        fields=[],
        login={"app": app_login(backend.url, "form", groups=None, allowed_groups=[], allowed_users=["ada"])},
        revoke=None,
        static_tokens=None,
    )
    with running(target, c, backend, tmp_path) as s:
        t = s.connect("oidc")
        sent = backend.to("/app/token")[-1]
        assert sent["headers"]["content-type"].startswith("application/x-www-form-urlencoded")
        assert s.call(t.access, "listPets")["structuredContent"]
        assert backend.to("/api/pets")[-1]["headers"]["x-api-key"] == "key-ada"


@pytest.mark.parametrize(
    "answer, says",
    [
        ({"access_token": None}, "Pets gave no credential ('access_token')"),
        ({"access_token": ""}, "Pets gave no credential ('access_token')"),
        ({"user": {"groups": ["pets"]}}, "Pets gave no user name ('user.username')"),
        ({"user": {"username": "bob", "groups": ["other"]}}, "bob may not use Pets."),
    ],
)
def test_an_answer_without_a_credential_or_for_a_stranger_is_refused(own, backend, answer, says):
    backend.app_answer = answer
    browser, page, _, _ = own.open()
    r = own.submit(browser, page, "oidc")
    assert isinstance(r, Page) and r.status == 403 and says in unescape(r.text)


def test_the_apps_refusal_is_a_dead_end(own, backend):
    browser, page, _, _ = own.open()
    state = httpx.URL(own.post(browser, page, "oidc").headers["location"]).params["state"]
    r = browser.get(f"{own.base}/login/callback", params={"state": state, "code": "nope"})
    assert r.status_code == 400 and "Pets refused the sign-in (invalid_grant)" in r.text


def test_a_credential_that_ends_is_renewed_with_the_apps_refresh_token(own, backend):
    backend.app_answer = {"expires_in": 1}  # inside the margin: renewed at the first call
    t = own.connect("oidc")
    with ThreadPoolExecutor(4) as pool:
        answers = list(pool.map(lambda _: rpc(own, t.access, "tools/list").status_code, range(4)))
    assert answers == [200] * 4  # a refresh token the app had rotated already would have been refused
    assert [json.loads(r["raw"])["grant_type"] for r in backend.to("/app/token")][1:] and all(
        json.loads(r["raw"])["grant_type"] == "refresh_token" for r in backend.to("/app/token")[1:]
    )
    assert backend.to("/mcp")[-1]["headers"]["x-api-key"] == "key-anna"


def test_a_refresh_the_app_refuses_signs_the_person_out(own, backend):
    backend.app_answer = {"expires_in": 1}
    t = own.connect("oidc")
    backend.app_refreshes.clear()
    assert rpc(own, t.access, "tools/list").status_code == 401
    assert own.refresh(t).status_code in (400, 401)
    assert not [r for r in backend.to("/mcp")]


def test_without_a_refresh_token_an_ended_credential_signs_the_person_out(own, backend):
    backend.app_answer = {"expires_in": 1, "refresh_token": None}
    t = own.connect("oidc")
    assert rpc(own, t.access, "tools/list").status_code == 401
    assert own.refresh(t).status_code in (400, 401)


def test_without_an_end_the_credential_stays_until_the_app_refuses_it(own, backend):
    backend.app_answer = {"expires_in": None, "refresh_token": None}
    t = own.connect("oidc")
    assert rpc(own, t.access, "tools/list").status_code == 200
    assert not [r for r in backend.to("/app/token") if b"refresh" in r["raw"]]


# -- proxy mode --------------------------------------------------------------------------------------


def rpc(s, token, method, params=None, **headers):
    """A JSON-RPC request to the MCP endpoint as a plain HTTP client sends it, without the protocol's headers."""
    return httpx.post(
        f"{s.base}/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}},
        headers={"accept": "application/json, text/event-stream", "authorization": f"Bearer {token}", **headers},
        timeout=20,
    )


@pytest.fixture(scope="module")
def through(front):
    """An access token of Ada's at the proxy."""
    return front.connect(api_key="key-ada").access


def test_a_request_is_passed_on_with_the_credential(front, backend, through):
    r = httpx.post(
        f"{front.base}/mcp?a=1&b=%20",
        content=b'{"jsonrpc":"2.0","id":1,"method":"x"}',
        headers={
            "authorization": f"Bearer {through}",
            "x-api-key": "key-anna",
            "x-drop": "1",
            "connection": "x-drop",
            "mcp-session-id": "s9",
            "content-type": "application/json",
        },
    )
    assert r.json()["result"] == {"ok": True}
    seen = backend.to("/mcp")[-1]
    assert seen["raw"] == b'{"jsonrpc":"2.0","id":1,"method":"x"}' and seen["query"] == "a=1&b=%20"
    assert seen["headers"]["x-api-key"] == "key-ada" and seen["headers"]["mcp-session-id"] == "s9"
    assert seen["headers"]["x-basic"] == "Basic " + base64.b64encode(b"u:key-ada").decode()
    assert "x-drop" not in seen["headers"] and "authorization" not in seen["headers"]


@pytest.mark.parametrize("sse", [False, True])
def test_the_house_rules_follow_the_apps_own(front, through, sse):
    r = rpc(front, through, "initialize", {"sse": sse})
    assert body_of(r)["result"]["instructions"] == "The app's own.\n\nHouse rules." and r.headers["mcp-session-id"] == "s1"


def test_a_stream_arrives_as_it_is_sent(front, through):
    with httpx.stream("POST", f"{front.base}/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "stream"}, headers={"authorization": f"Bearer {through}"}) as r:
        began, chunks = time.monotonic(), []
        for chunk in r.iter_raw():
            chunks.append((chunk, time.monotonic() - began))
    assert b"".join(c for c, _ in chunks) == b"data: 1\n\ndata: 2\n\n" and chunks[0][1] < 0.8


def test_the_app_refusal_is_the_answer(front, backend):
    r = rpc(front, "key-nope", "tools/list")
    assert r.status_code == 401 and r.json() == {"error": "bad key"}


def test_without_a_login_nothing_is_passed_on(front, backend):
    for method in ("GET", "POST", "DELETE"):
        assert httpx.request(method, f"{front.base}/mcp").status_code == 401
    assert not backend.to("/mcp")


def test_an_unreachable_upstream(target, backend, tmp_path):
    with running(target, proxy(backend.url, upstream="http://localhost:9/mcp", health="http://localhost:9/"), backend, tmp_path) as s:
        t = s.connect(api_key="key-ada")
        r = rpc(s, t.access, "tools/list")
        assert r.status_code == 502 and r.json() == {"error": "upstream unreachable"}
        assert httpx.get(f"{s.base}/health").json() == {"status": "ok", "upstream": "unreachable"}


# -- tools from a spec ---------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def tools(pets, ada):
    """Ada's tools at the OpenAPI service, by name."""
    return {t["name"]: t for t in body_of(pets.rpc("tools/list", token=ada))["result"]["tools"]}


def test_which_operations_become_tools(tools):
    assert set(tools) == {
        "listPets",
        "createPet",
        "getPet",
        "updatePet",
        "deletePet",
        "searchPets",
        "movePet",
        "detachOwner",
        "addPhoto",
        "addPhotos",
        "addNote",
        "sendForm",
        "setTags",
        "getFile",
        "create_upload",
    }


def test_MCP_TOOLSETS_chooses(target, backend, tmp_path):
    with running(target, config(backend.url), backend, tmp_path, MCP_TOOLSETS="default,owners") as s:
        t = s.connect(api_key="key-ada").access
        names = {t["name"] for t in body_of(s.rpc("tools/list", token=t))["result"]["tools"]}
        assert {"listOwners", "listPets", "getFile"} <= names and "resetAll" not in names


def test_descriptions(tools):
    assert tools["getPet"]["description"] == "GET /pets/{petId}\n\nLook one up."
    assert tools["listPets"]["description"].startswith("GET /pets\n\nList pets.") and "nextCursor" in tools["listPets"]["description"]
    assert tools["deletePet"]["description"].endswith("this cannot be undone.")
    assert "cannot be undone" not in tools["detachOwner"]["description"]
    assert all("outputSchema" not in t or t["outputSchema"] is None for t in tools.values())


@pytest.mark.parametrize(
    "name, reads, destroys, again, world",
    [
        ("listPets", True, False, True, False),
        ("searchPets", True, False, True, False),
        ("createPet", False, False, False, True),
        ("updatePet", False, False, True, False),
        ("deletePet", False, True, True, False),
        ("detachOwner", False, False, True, False),
        ("movePet", False, True, True, False),
    ],
)
def test_annotations(tools, name, reads, destroys, again, world):
    a = tools[name]["annotations"]
    assert (a["readOnlyHint"], a["destructiveHint"], a["idempotentHint"], a["openWorldHint"]) == (reads, destroys, again, world)


def schema(tools, name):
    """A tool's input schema, and its properties."""
    s = tools[name]["inputSchema"]
    return s, s["properties"]


def test_inputs(tools):
    s, p = schema(tools, "listPets")
    assert set(p) == {"cursor", "tag", "ids"} and not s.get("required")  # X-Version is sent by this server
    s, p = schema(tools, "createPet")
    assert set(p) == {"name", "owner", "kind", "indoor", "breed"} and sorted(s["required"]) == ["kind", "name"]
    assert p["kind"]["enum"] == ["cat", "dog"] and "`cat` needs `indoor`" in p["kind"]["description"]
    owner = p["owner"]["properties"]  # references are inlined: not every client follows them
    assert "$ref" not in json.dumps(s) and set(owner["pet"]["properties"]) == {"name"}  # and what only the app sets is left out
    s, p = schema(tools, "updatePet")
    assert set(p) == {"petId", "name"} and p["name"]["type"] == ["string", "null"] and "nullable" not in p["name"]
    assert s["required"] == ["petId"] and s["additionalProperties"] is True
    s, p = schema(tools, "movePet")
    assert set(p) == {"id__path", "id"} and sorted(s["required"]) == ["id", "id__path"]
    assert schema(tools, "setTags")[0]["required"] == ["body"] and schema(tools, "addNote")[0]["required"] == ["body"]
    s, p = schema(tools, "addPhoto")
    assert set(p) == {"petId", "note", "title", "filename", "content_base64", "url", "upload_id"} and s["required"] == ["petId"]
    assert p["petId"]["type"] == "string"


def sent(pets, backend, ada, tool, **arguments):
    """Call a tool, which must not refuse: the request the app got."""
    backend.requests.clear()
    r = pets.call(ada, tool, **arguments)
    assert not r.get("isError"), r
    return backend.requests[-1]


@pytest.mark.parametrize(
    "tool, arguments, method, path, query, body",
    [
        (
            "listPets",
            {"cursor": "a b&c", "tag": ["x", "y"], "ids": ["1", "2"]},
            "GET",
            "/api/pets",
            [("cursor", "a b&c"), ("tag", "x"), ("tag", "y"), ("ids", "1,2")],
            None,
        ),
        ("listPets", {"cursor": None}, "GET", "/api/pets", [], None),
        ("getPet", {"petId": "a/b c.d"}, "GET", "/api/pets/a%2Fb%20c%2Ed", [], None),
        (
            "createPet",
            {"name": "Rex", "kind": "dog", "breed": "x", "owner": {"name": "A"}},
            "POST",
            "/api/pets",
            [],
            {"name": "Rex", "kind": "dog", "breed": "x", "owner": {"name": "A"}},
        ),
        (
            "createPet",
            {"name": "Rex", "kind": "dog", "colour": "red", "age": 3},
            "POST",
            "/api/pets",
            [],
            {"name": "Rex", "kind": "dog", "colour": "red", "age": 3},
        ),
        ("updatePet", {"petId": "p1", "name": None}, "PATCH", "/api/pets/p1", [], {"name": None}),
        ("movePet", {"id__path": "p1", "id": "p2"}, "PUT", "/api/pets/p1/move", [], {"id": "p2"}),
        ("setTags", {"body": ["a", "b"]}, "PUT", "/api/pets/tags", [], ["a", "b"]),
        ("searchPets", {}, "POST", "/api/pets/search", [], {}),
    ],
)
def test_calls(pets, backend, ada, tool, arguments, method, path, query, body):
    r = sent(pets, backend, ada, tool, **arguments)
    assert (r["method"], r["path"]) == (method, path) and httpx.QueryParams(r["query"]).multi_items() == query
    assert (json.loads(r["raw"]) if r["raw"] else None) == body
    if body is not None:
        assert r["headers"]["content-type"] == "application/json"
    h = r["headers"]
    assert h["x-api-key"] == "key-ada" and h["x-version"] == "v2.5.1" and h["x-static"] == "yes" and "authorization" not in h


def test_other_bodies(pets, backend, ada):
    r = sent(pets, backend, ada, "addNote", body="hällo")
    assert r["raw"] == "hällo".encode() and r["headers"]["content-type"].startswith("text/plain")
    r = sent(pets, backend, ada, "sendForm", a="1 &", b="ü")
    assert httpx.QueryParams(r["raw"].decode()).multi_items() == [("a", "1 &"), ("b", "ü")]
    assert r["headers"]["content-type"].startswith("application/x-www-form-urlencoded")


@pytest.mark.parametrize(
    "tool, arguments, says",
    [
        ("getPet", {"petId": ".."}, "dot segments"),
        ("getPet", {"petId": "%2e%2e"}, "dot segments"),
        ("getPet", {"petId": "a/../b"}, "dot segments"),
        ("getPet", {}, "petId"),
        ("getPet", {"petId": "p1", "x": 1}, "x"),
        ("listPets", {"X-Api-Key": "key-anna"}, "X-Api-Key"),
        ("setTags", {"body": [], "more": 1}, "more"),
    ],
)
def test_calls_that_are_never_sent(pets, backend, ada, tool, arguments, says):
    backend.requests.clear()
    r = pets.call(ada, tool, **arguments)
    assert r["isError"] and says in r["content"][0]["text"] and not backend.requests, r


def param(name, where, schema, **more):
    """A parameter of the spec in `where`, of this type; a path parameter is required."""
    return {
        "name": name,
        "in": where,
        "schema": {"type": "object" if schema == "object" else schema, **({"items": {}} if schema == "array" else {})},
        **({"required": True} if where == "path" else {}),
        **more,
    }


LIST, PAIRS = ["a b", "c,d"], {"x": "1", "y": True}
STYLES = [  # parameter, its value, what arrives (path, query or header)
    (param("p", "path", "array"), LIST, "a%20b,c%2Cd"),
    (param("p", "path", "object"), PAIRS, "x,1,y,true"),
    (param("p", "path", "object", explode=True), PAIRS, "x=1,y=true"),
    (param("p", "path", "string", style="label"), "v.1", ".v%2E1"),
    (param("p", "path", "array", style="label"), ["a", "b"], ".a,b"),
    (param("p", "path", "array", style="label", explode=True), ["a", "b"], ".a.b"),
    (param("p", "path", "string", style="matrix"), "v", ";p=v"),
    (param("p", "path", "array", style="matrix", explode=True), ["a", "b"], ";p=a;p=b"),
    (param("p", "path", "object", style="matrix"), PAIRS, ";p=x,1,y,true"),
    (param("p", "path", "string"), "a/b?c#d", "a%2Fb%3Fc%23d"),
    (param("q", "query", "array"), LIST, [("q", "a b"), ("q", "c,d")]),
    (param("q", "query", "array", explode=False), ["a", "b"], [("q", "a,b")]),
    (param("q", "query", "array", explode=False), [], []),
    (param("q", "query", "array", style="pipeDelimited"), ["a", "b"], [("q", "a|b")]),
    (param("q", "query", "array", style="spaceDelimited"), ["a", "b"], [("q", "a b")]),
    (param("q", "query", "boolean"), False, [("q", "false")]),
    (param("q", "query", "object"), PAIRS, [("x", "1"), ("y", "true")]),
    (param("q", "query", "object", explode=False), PAIRS, [("q", "x,1,y,true")]),
    (param("q", "query", "object", style="deepObject"), PAIRS, [("q[x]", "1"), ("q[y]", "true")]),
    (param("q", "query", "string"), None, []),
    (param("q", "query", "string"), "a&b=c+d ü", [("q", "a&b=c+d ü")]),
    (param("X-H", "header", "array"), ["a", "b"], "a,b"),
    (param("X-H", "header", "object", explode=True), PAIRS, "x=1,y=true"),
    (param("X-H", "header", "boolean"), True, "true"),
    (param("c", "cookie", "string"), "a b;c", "c=a%20b%3Bc"),
    (param("c", "cookie", "array"), ["a", "b"], "c=a; c=b"),
    (param("c", "cookie", "array", explode=False), ["a", "b,c"], "c=a,b%2Cc"),
    (param("c", "cookie", "object", explode=False), {"x": "1"}, "c=x,1"),
]


@pytest.fixture(scope="module")
def styled(target, backend, tmp_path_factory):
    """A service whose spec has one operation per parameter style of STYLES."""
    tmp = tmp_path_factory.mktemp("styles")
    paths = {
        f"/styles/{i}" + ("/{p}" if p["in"] == "path" else ""): {"get": {"operationId": f"style{i}", "parameters": [p], "responses": {}}}
        for i, (p, _, _) in enumerate(STYLES)
    }
    (tmp / "styles.yaml").write_text(
        json.dumps({"overlay": "1.0.0", "info": {"title": "t", "version": "1"}, "actions": [{"target": "$.paths", "update": paths}]})
    )
    c = config(backend.url)
    c["openapi"] = {**c["openapi"], "overlays": ["styles.yaml"], "toolsets": ["styles"]}
    with running(target, c, backend, tmp) as s:
        yield s


@pytest.mark.parametrize("i", range(len(STYLES)))
def test_parameter_styles(styled, backend, i):
    p, value, arrives = STYLES[i]
    styled.call("key-ada", f"style{i}", **{p["name"]: value})
    r = backend.requests[-1]
    if p["in"] == "path":
        assert r["path"].rsplit("/", 1)[1] == arrives
    elif p["in"] == "query":
        assert httpx.QueryParams(r["query"]).multi_items() == arrives
    else:
        assert r["headers"]["cookie" if p["in"] == "cookie" else p["name"].lower()] == arrives


def test_results(pets, ada):
    r = pets.call(ada, "listPets")
    assert r["structuredContent"] == {"result": [{"id": "p1", "name": "Rex"}]} and "Rex" in r["content"][0]["text"]
    assert pets.call(ada, "getPet", petId="p1")["structuredContent"] == {"ok": True}
    assert pets.call(ada, "getFile", id="text")["content"][0]["text"] == "hello"
    assert not pets.call(ada, "getFile", id="empty").get("isError")


def test_files(pets, ada):
    (image,) = pets.call(ada, "getFile", id="image")["content"]
    assert image["type"] == "image" and image["mimeType"] == "image/png" and base64.b64decode(image["data"]) == fake.PNG
    (pdf,) = pets.call(ada, "getFile", id="pdf")["content"]
    assert pdf["resource"]["uri"] == "file:///a%20b.pdf" and pdf["resource"]["mimeType"] == "application/pdf"
    assert base64.b64decode(pdf["resource"]["blob"]) == b"%PDF-1"
    (zipped,) = pets.call(ada, "getFile", id="nameless")["content"]
    assert zipped["resource"]["uri"] == "file:///getFile.zip"
    big = pets.call(ada, "getFile", id="big")
    assert big["isError"] and "limit of 1000 bytes" in big["content"][0]["text"]


@pytest.mark.parametrize(
    "token, file_id, says",
    [
        ("key-nope", "text", ["Pets no longer accepts this login (GET /files/text)", "sign in again"]),
        ("key-ada", "forbidden", ["Pets refused GET /files/forbidden (HTTP 403): not yours", "permission"]),
        ("key-ada", "gone", ["404", "no such file"]),
    ],
)
def test_refusals_of_the_app(pets, token, file_id, says):
    r = pets.call(token, "getFile", id=file_id)
    assert r["isError"] and all(s in r["content"][0]["text"] for s in says), r


def test_overlays(target, backend, tmp_path):
    (tmp_path / "fix.yaml").write_text(
        json.dumps(
            {
                "overlay": "1.0.0",
                "info": {"title": "t", "version": "1"},
                "actions": [
                    {"target": "$.paths['/broken']", "remove": True},
                    {"target": "$.paths['/pets'].get", "update": {"summary": "Patched.", "parameters": [fake.query("extra")]}},
                    {"target": "$.paths.*.get.parameters[?(@.name == 'tag')]", "update": {"description": "Which tags."}},
                    {"target": "$.paths['/nowhere']", "update": {"x": 1}},
                ],
            }
        )
    )
    c = config(backend.url)
    c["openapi"] = {**c["openapi"], "overlays": ["fix.yaml"], "toolsets": None}
    with running(target, c, backend, tmp_path) as s:
        listed = {t["name"]: t for t in body_of(s.rpc("tools/list", token="key-ada"))["result"]["tools"]}
    assert "getBroken" not in listed and "Patched." in listed["listPets"]["description"]
    assert "extra" in listed["listPets"]["inputSchema"]["properties"]
    assert listed["listPets"]["inputSchema"]["properties"]["tag"]["description"] == "Which tags."


def startup_error(s) -> str:
    """The text of the tool a service shows when it started without its spec."""
    r = body_of(s.rpc("tools/call", {"name": "startup_error", "arguments": {}}, token="x"))["result"]
    return r["content"][0]["text"]


@pytest.mark.parametrize(
    "change, says",
    [
        ({"spec": {"url": "URL/nothing", "wait": 0}}, "answered HTTP 401"),
        ({"overlays": ["missing.yaml"]}, "missing.yaml"),
        ({"headers": {"X": "{spec.info.nope}"}}, "info.nope"),
        ({"headers": {"X": {"value": "{spec.info.version}", "match": "^(x)"}}}, "does not match"),
    ],
)
def test_a_start_that_failed_explains_itself(target, backend, tmp_path, change, says):
    c = config(backend.url)
    c["openapi"] = {**c["openapi"], **json.loads(json.dumps(change).replace("URL", backend.url))}
    with running(target, c, backend, tmp_path) as s:
        assert says in startup_error(s)


def test_a_version_route_with_a_bundled_spec(target, backend, tmp_path):
    (tmp_path / "bundled.yaml").write_text(json.dumps(fake.SPEC))
    c = config(backend.url)
    for spec in (
        {"version_url": f"{backend.url}/version", "version_header": "X-Version", "template": f"{backend.url}/openapi.json?v={{version}}", "wait": 0},
        {"version_url": f"{backend.url}/nothing", "template": "http://localhost:9/{version}", "bundled": "bundled.yaml", "wait": 0},
    ):
        c["openapi"]["spec"] = spec
        backend.requests.clear()
        with running(target, c, backend, tmp_path) as s:
            assert "listPets" in s.rpc("tools/list", token="key-ada").text
        assert "bundled" in spec or backend.to("/openapi.json")[0]["query"] == "v=9"


def test_allowed_hosts(target, backend, tmp_path):
    with running(target, config(backend.url), backend, tmp_path, MCP_ALLOWED_HOSTS="pets.example") as s:
        assert s.rpc("tools/list", token="key-ada", host="pets.example").status_code == 200
        assert s.rpc("tools/list", token="key-ada", host="evil.example").status_code >= 400
        assert httpx.get(f"{s.base}/health").status_code == 200


# -- files into the app ---------------------------------------------------------------------------------


def parts(request) -> list[tuple[str, str | None, bytes]]:
    """A multipart request's parts: each one's field name, file name and bytes."""
    from email.parser import BytesParser

    m = BytesParser().parsebytes(b"content-type: " + request["headers"]["content-type"].encode() + b"\r\n\r\n" + request["raw"])
    return [(p.get_param("name", header="content-disposition"), p.get_filename(), p.get_payload(decode=True)) for p in m.get_payload()]


def b64(data: bytes) -> str:
    """The bytes in base64, as a tool takes them."""
    return base64.b64encode(data).decode()


def test_a_file_from_the_conversation(pets, backend, ada):
    r = sent(pets, backend, ada, "addPhoto", petId="p1", note="n", title="T", filename="a.png", content_base64=b64(fake.PNG))
    assert (r["method"], r["path"], r["query"]) == ("POST", "/api/pets/p1/photo", "note=n")
    assert sorted(parts(r)) == sorted([("photo", "a.png", fake.PNG), ("kind", None, b"photo"), ("title", None, b"T")])
    assert sorted(parts(sent(pets, backend, ada, "addPhotos", petId="p1", filename="a", content_base64=b64(b"x")))) == [("photos", "a", b"x")]


@pytest.mark.parametrize(
    "arguments, says",
    [
        ({}, "Give either content_base64 or url."),
        ({"content_base64": "eA=="}, "needs a filename"),
        ({"filename": "a", "content_base64": "!!"}, "not valid base64"),
        ({"filename": "a", "content_base64": "eA==", "url": "https://x/"}, "Give either"),
        ({"filename": "a", "content_base64": b64(b"x" * 2001)}, "limit of 2000 bytes"),
        ({"filename": "a", "content_base64": "eA==", "other": 1}, "takes no other"),
        ({"url": "http://files.example/a"}, "must be https on one of"),
        ({"url": "https://evil.example/a"}, "must be https on one of"),
        ({"url": "https://u@files.example/a"}, "must be https on one of"),
        ({"url": "https://files.example:8443/a"}, "must be https on one of"),
        ({"url": "https://localhost/a"}, "does not download from (private or local)"),
        ({"url": "https://files.example/a"}, "could not be resolved"),
    ],
)
def test_files_that_are_refused(pets, backend, ada, arguments, says):
    backend.requests.clear()
    r = pets.call(ada, "addPhoto", petId="p1", **arguments)
    assert r["isError"] and says in r["content"][0]["text"] and not backend.requests, r


def test_without_hosts_there_is_no_url(target, backend, tmp_path):
    c = config(backend.url)
    c["openapi"]["fetch_hosts"] = "${HOSTS:-}"
    with running(target, c, backend, tmp_path) as s:
        listed = {t["name"]: t for t in body_of(s.rpc("tools/list", token="key-ada"))["result"]["tools"]}
        assert "url" not in listed["addPhoto"]["inputSchema"]["properties"]
        assert "Give content_base64." in s.call("key-ada", "addPhoto", petId="p1", url="https://x/")["content"][0]["text"]


def upload(s, token, operation="addPhoto", params=None, **kw):
    """Send a file to the upload route of an operation, with its other arguments in the query."""
    headers = {"authorization": f"Bearer {token}"} if token else {}
    return httpx.post(
        f"{s.base}/upload/{operation}",
        headers=headers,
        params={"petId": "p1"} if params is None else params,
        **(kw or {"files": {"file": ("a.png", fake.PNG)}}),
    )


@pytest.mark.parametrize("raw", [False, True])
def test_the_upload_route(pets, backend, ada, raw):
    r = upload(pets, "key-ada" if raw else ada, params={"petId": "p1", "note": "n"}, files={"file": ("a.png", fake.PNG)}, data={"title": "T"})
    assert r.status_code == 200 and r.json() == {"ok": True} and r.headers["x-content-type-options"] == "nosniff"
    seen = backend.requests[-1]
    assert seen["query"] == "note=n" and seen["headers"]["x-api-key"] == "key-ada" and seen["headers"]["x-version"] == "v2.5.1"
    assert sorted(parts(seen)) == sorted([("photo", "a.png", fake.PNG), ("kind", None, b"photo"), ("title", None, b"T")])


@pytest.mark.parametrize(
    "kw, status",
    [
        ({"token": None}, 401),
        ({"token": "key-ada", "operation": "listPets"}, 404),
        ({"token": "key-ada", "params": {}}, 400),
        ({"token": "key-ada", "params": {"petId": "p1", "x": "1"}}, 400),
        ({"token": "key-ada", "data": {"title": "T"}}, 400),
        ({"token": "key-ada", "files": {"file": ("a", b"x")}, "data": {"other": "1"}}, 400),
        ({"token": "key-ada", "files": [("a", ("a", b"x")), ("b", ("b", b"y"))]}, 400),
        ({"token": "key-ada", "files": {"file": ("a", b"x" * 9000)}}, 413),
        ({"token": "key-nope"}, 403),
    ],
)
def test_uploads_that_are_refused(pets, backend, kw, status):
    backend.requests.clear()
    assert upload(pets, **kw).status_code == status
    assert status == 403 or not backend.requests


# -- uploads by URL ----------------------------------------------------------------------------------------


def test_an_upload_by_url(pets, backend, ada):
    assert pets.call(ada, "create_upload", filename="a.png", other=1)["isError"]
    made = pets.call(ada, "create_upload", filename="a.png", size=None)["structuredContent"]
    assert made["upload_url"].startswith(f"{pets.base}/uploads/") and made["max_bytes"] == 2000 and len(made["guidance"]) == 2
    r = pets.call(ada, "addPhoto", petId="p1", upload_id=made["upload_id"])
    assert r["isError"] and "no file yet" in r["content"][0]["text"]
    assert httpx.put(made["upload_url"], content=fake.PNG).status_code == 201
    r = pets.call(ada, "addPhoto", petId="p1", upload_id=made["upload_id"], content_base64="eA==", filename="a")
    assert r["isError"] and "upload_id without" in r["content"][0]["text"]
    seen = sent(pets, backend, ada, "addPhoto", petId="p1", title="T", upload_id=made["upload_id"])
    assert seen["headers"]["x-api-key"] == "key-ada"
    assert sorted(parts(seen)) == sorted([("photo", "a.png", fake.PNG), ("kind", None, b"photo"), ("title", None, b"T")])
    r = pets.call(ada, "addPhoto", petId="p1", upload_id=made["upload_id"])
    assert r["isError"] and "no upload" in r["content"][0]["text"]


def test_a_call_the_app_refuses_leaves_the_upload(pets, backend, ada):
    made = pets.call(ada, "create_upload", filename="a.png")["structuredContent"]
    assert httpx.put(made["upload_url"], content=fake.PNG).status_code == 201
    r = pets.call(ada, "addPhoto", petId="p1", upload_id=made["upload_id"], other=1)
    assert r["isError"] and "takes no other" in r["content"][0]["text"], r
    seen = sent(pets, backend, ada, "addPhoto", petId="p1", upload_id=made["upload_id"], filename="b.png")
    assert ("photo", "b.png", fake.PNG) in parts(seen)


@pytest.mark.parametrize("status", [400, 401, 403, 413, 500])
def test_a_file_the_app_itself_refuses_may_be_tried_again(pets, backend, ada, status, monkeypatch):
    made = pets.call(ada, "create_upload", filename="a.png")["structuredContent"]
    assert httpx.put(made["upload_url"], content=fake.PNG).status_code == 201
    with monkeypatch.context() as m:
        m.setattr(backend, "answer", lambda h, r, q: h.send(status, {"message": "not now"}))
        backend.requests.clear()
        assert pets.call(ada, "addPhoto", petId="p1", upload_id=made["upload_id"])["isError"] and backend.requests
    seen = sent(pets, backend, ada, "addPhoto", petId="p1", upload_id=made["upload_id"])
    assert ("photo", "a.png", fake.PNG) in parts(seen)


def test_an_apps_own_key_makes_no_upload(pets, backend, ada):
    made = pets.call(ada, "create_upload", filename="a.png")["structuredContent"]
    assert httpx.put(made["upload_url"], content=fake.PNG).status_code == 201
    for call in (("create_upload", {"filename": "a"}), ("addPhoto", {"petId": "p1", "upload_id": made["upload_id"]})):
        r = pets.call("key-ada", call[0], **call[1])
        assert r["isError"] and "need a sign-in" in r["content"][0]["text"], r


def test_create_upload_is_there_for_uploads_only(target, backend, tmp_path):
    def names(spec, where):
        (tmp_path / where).mkdir()
        (tmp_path / where / "spec.json").write_text(json.dumps(spec))
        c = config(backend.url)
        c["openapi"] = {"spec": {"file": "spec.json"}, "api_url": f"{backend.url}/api"}
        with running(target, c, backend, tmp_path / where) as s:
            listed = {t["name"]: t for t in body_of(s.rpc("tools/list", token="key-ada"))["result"]["tools"]}
        return {n: "upload_id" in t["inputSchema"].get("properties", {}) for n, t in listed.items()}

    form = {"requestBody": {"content": {"multipart/form-data": {"schema": {"type": "object", "properties": {"f": {"type": "string", "format": "binary"}}}}}}}
    spec = {"openapi": "3.0.3", "info": {"title": "t", "version": "1"}, "paths": {"/a": {"post": {"operationId": "add", "responses": {}, **form}}}}
    assert names(spec, "both") == {"add": True, "create_upload": False}
    assert names({**spec, "paths": {**spec["paths"], "/b": {"post": {"operationId": "create_upload", "responses": {}}}}}, "own") == {
        "add": False,
        "create_upload": False,
    }
    assert names({**spec, "paths": {"/c": {"get": {"operationId": "look", "responses": {}}}}}, "none") == {"look": False}


# -- the config file -------------------------------------------------------------------------------------


def test_check_accepts(target, backend, tmp_path):
    r = check(target, config(backend.url), tmp_path)
    assert r.returncode == 0 and "ok (openapi mode, Pets, sign-in: exchange + verify)" in r.stdout, r.stderr
    assert "ok (proxy mode" in check(target, proxy(backend.url), tmp_path).stdout


def changed(**at):
    """A change to a config: each `a__b__0__c=value` sets that place, and a value None removes it."""

    def change(c):
        for path, value in at.items():
            *keys, last = path.split("__")
            node = c
            for k in keys:
                node = node[int(k) if k.isdigit() else k]
            if value is None:
                node.pop(last, None)
            else:
                node[last] = value
        return c

    return change


APP = {
    "authorize_url": "https://a/authorize",
    "token": {"url": "https://a/token"},
    "client_id": "x",
    "take": {"user": "user", "token": "access_token"},
    "allowed_users": ["a"],
}
GOOD_LOGIN = {"oidc": {"issuer": "https://a/", "client_id": "x", "allowed_users": ["a"]}}
BAD = {
    "both targets": (changed(upstream="http://x/mcp", icons=None), "exactly one of upstream or openapi"),
    "no target": (changed(openapi=None, icons=None), "exactly one of upstream or openapi"),
    "unknown key": (changed(sevice_name="x"), "sevice_name"),
    "unknown nested key": (changed(openapi__tolsets=[]), "openapi.tolsets"),
    "no name": (changed(service_name=None), "service_name"),
    "no login": (changed(login={}), "login needs one of"),
    "two forms": (changed(login__users="a:b"), "at most one of"),
    "form without fields": (changed(login__verify__fields=[]), "each needs its fields"),
    "shared field": (changed(login__verify__fields=["email"]), "both use email"),
    "unknown field": (changed(login__verify__fields=["nope"]), "which is no field of the form"),
    "no fields": (changed(fields=[]), "login form needs at least one field"),
    "unknown variable": (changed(upstream_headers={"X": "{nope}"}), "upstream_headers uses {nope}"),
    "a take path written wrong": (changed(login__exchange__steps__1__take__api_key="result[id=7].key"), 'a list entry is picked with name[field="value"]'),
    "unknown in a step": (changed(login__exchange__steps__0__request__url="http://x/{api_key}"), "login.exchange.steps.0.request uses {api_key}"),
    "bad placeholder": (changed(upstream_headers={"X": "{api_key"}), "upstream_headers"),
    "unknown function": (changed(vars={"a": {"rot13": "{api_key}"}}), "vars.a"),
    "revoke takes a pasted key": (changed(revoke__url="http://x/"), "would also revoke a key the person pasted"),
    "static with users": (
        lambda c: {**c, "login": {"users": "a:$argon2id$x"}, "revoke": None, "upstream_headers": {}, "fields": c["fields"][:1]},
        "static_tokens can't be used with login.users",
    ),
    "plain password": (lambda c: {**c, "login": {"users": "a:pw"}, "revoke": None, "upstream_headers": {}, "static_tokens": None}, "not argon2id"),
    "no users": (lambda c: {**c, "login": {"users": ""}, "revoke": None, "upstream_headers": {}, "static_tokens": None}, "holds no users"),
    "everyone": (changed(login__oidc={"issuer": "https://a/", "client_id": "x"}), "allowed_groups or allowed_users"),
    "renew with the access token": (
        lambda c: {
            **c,
            "login": {
                "oidc": {
                    **GOOD_LOGIN["oidc"],
                    "credential": {
                        "token": "t",
                        "variable": "api_key",
                        "renew": True,
                        "request": {"url": "https://a/t", "headers": {"Authorization": "Bearer {access_token}"}},
                    },
                }
            },
            "fields": [],
            "revoke": None,
            "static_tokens": None,
        },
        "login.oidc.credential.renew: the request uses {access_token}",
    ),
    "fields with a provider alone": (
        lambda c: {**c, "login": GOOD_LOGIN, "revoke": None, "static_tokens": None, "upstream_headers": {}},
        "fields can't be used with login.oidc alone",
    ),
    "link without a form": (
        lambda c: {**c, "login": {"oidc": {**GOOD_LOGIN["oidc"], "link": True}}, "fields": [], "revoke": None, "static_tokens": None, "upstream_headers": {}},
        "login.oidc.link needs a form",
    ),
    "app for everyone": (
        lambda c: {**c, "login": {"app": {**APP, "allowed_users": []}}, "fields": [], "revoke": None, "static_tokens": None, "upstream_headers": {}},
        "login.app needs allowed_groups or allowed_users",
    ),
    "app without a credential": (
        lambda c: {**c, "login": {"app": {**APP, "take": {"user": "user"}}}, "fields": [], "revoke": None, "static_tokens": None, "upstream_headers": {}},
        "take needs the credential besides user",
    ),
    "app without who": (
        lambda c: {
            **c,
            "login": {"app": {**APP, "take": {"token": "access_token"}}},
            "fields": [],
            "revoke": None,
            "static_tokens": None,
            "upstream_headers": {},
        },
        "take needs user",
    ),
    "app groups without where": (
        lambda c: {**c, "login": {"app": {**APP, "allowed_groups": ["g"]}}, "fields": [], "revoke": None, "static_tokens": None, "upstream_headers": {}},
        "allowed_groups needs groups",
    ),
    "app and oidc": (
        lambda c: {**c, "login": {"app": APP, **GOOD_LOGIN}, "fields": [], "revoke": None, "static_tokens": None, "upstream_headers": {}},
        "one of oidc, app or email",
    ),
    "fields with the app alone": (
        lambda c: {**c, "login": {"app": APP}, "revoke": None, "static_tokens": None, "upstream_headers": {}},
        "fields can't be used with login.app alone",
    ),
    "upstream check with openapi": (lambda c: {**c, "login": {"upstream": {}}, "revoke": None}, "with openapi use login.verify"),
    "credential in a static header": (changed(openapi__headers={"authorization": "x"}), "carries the person's credential"),
    "no spec source": (changed(openapi__spec={"wait": 1}), "spec needs url"),
    "template alone": (changed(openapi__spec={"template": "x"}), "spec needs url"),
    "bad match": (changed(openapi__headers={"X": {"value": "x", "match": "a"}}), "exactly one group"),
    "bad icon": (changed(fields__0__icon="star"), "fields.0"),
    "bad link": (changed(fields__0__link={"text": "x", "url": "javascript:x"}), "http(s) URL"),
    "bad type": (changed(fields__0__type="date"), "fields.0.type"),
    "bad theme variable": (changed(theme={"light": {"nope": "x"}}), "nope"),
    "bad theme value": (changed(theme={"light": {"accent": "red}body{"}}), "not a plain CSS value"),
    "no logo": (changed(theme={"logo": "no.svg", "logo_ratio": 1}), "no.svg"),
    "unset variable": (changed(service_name="${NOPE}"), "${NOPE}"),
    "no bytes": (changed(openapi__max_file_bytes=0), "max_file_bytes"),
    "redacted twice": (changed(openapi__redact={"remove": ["a"], "mask": {"a": {"first": 1}}}), "a is both to remove and to mask"),
    "bad mask": (changed(openapi__redact={"mask": {"a": {"first": -1}}}), "openapi.redact.mask.a.first"),
    "discovery is a yes or no": (changed(openapi__discovery="maybe"), "openapi.discovery"),
    "direct without discovery": (changed(openapi__direct=["getPet"]), "openapi.direct needs openapi.discovery"),
    "direct as a discovery tool": (changed(openapi__discovery=True, openapi__direct=["call_read"]), "which is the name of a discovery tool"),
}


@pytest.mark.parametrize("name", BAD)
def test_check_refuses(target, tmp_path, name):
    change, says = BAD[name]
    r = check(target, change(copy.deepcopy(config("http://app"))), tmp_path)
    assert r.returncode == 1 and says in r.stderr, (r.returncode, r.stdout, r.stderr)
    assert "Traceback" not in r.stderr and "    at " not in r.stderr


def test_check_reads_variables_as_they_are(target, tmp_path):
    c = changed(service_name="${NAME:-${OTHER:-x}}")(config("http://app"))
    assert "Pets & ${X}" in check(target, c, tmp_path, NAME="Pets & ${X}").stdout
    assert "fallback" in check(target, c, tmp_path, OTHER="fallback").stdout
    assert check(target, "a: [", tmp_path).returncode == 1


@pytest.mark.parametrize(
    "env, says",
    [
        ({"MCP_BASE_URL": ""}, "MCP_BASE_URL"),
        ({"MCP_OAUTH_SECRET": ""}, "MCP_OAUTH_SECRET"),
        ({"MCP_BASE_URL": "http://pets.example"}, "not a valid OAuth issuer"),
        ({"MCP_PORT": "x"}, "MCP_PORT"),
    ],
)
def test_a_start_without_its_settings(target, backend, tmp_path, env, says):
    with pytest.raises(AssertionError, match=says), running(target, proxy(backend.url), backend, tmp_path, **env):
        pass


def test_an_operation_with_an_upload_id_of_its_own_keeps_it(target, backend, tmp_path):
    def form(**more):
        properties = {"f": {"type": "string", "format": "binary"}, **more}
        return {"post": {"responses": {}, "requestBody": {"content": {"multipart/form-data": {"schema": {"type": "object", "properties": properties}}}}}}

    def op(name, **more):
        return {"post": {**form(**more)["post"], "operationId": name}}

    own = {"/own": op("own", upload_id={"type": "string"})}
    for where, paths, offered in (
        ("alone", own, False),
        ("beside", {**own, "/a": op("add")}, True),
        ("theirs", {**own, "/c": {"post": {"operationId": "create_upload", "responses": {}}}}, False),
    ):
        (tmp_path / where).mkdir()
        (tmp_path / where / "spec.json").write_text(json.dumps({"openapi": "3.0.3", "info": {"title": "t", "version": "1"}, "paths": paths}))
        c = config(backend.url)
        c["openapi"] = {"spec": {"file": "spec.json"}, "api_url": f"{backend.url}/api"}
        with running(target, c, backend, tmp_path / where) as s:
            token = s.connect(api_key="key-ada").access
            tools = {t["name"]: t for t in body_of(s.rpc("tools/list", token=token))["result"]["tools"]}
            assert {"filename", "content_base64", "upload_id"} <= set(tools["own"]["inputSchema"]["properties"])
            assert tools["own"]["inputSchema"]["properties"]["upload_id"].get("description") is None
            assert ("create_upload" in tools) == (offered or where == "theirs")
            backend.requests.clear()
            s.call(token, "own", filename="a", content_base64=b64(b"x"), upload_id="theirs-7")
            assert sorted(parts(backend.to("/api/own")[0])) == sorted([("f", "a", b"x"), ("upload_id", None, b"theirs-7")])


@pytest.mark.parametrize("given", [["x"], {"a": 1}, 5])
def test_an_upload_id_is_a_text(pets, ada, given):
    r = pets.call(ada, "addPhoto", petId="p1", upload_id=given)
    assert r["isError"] and "no upload" in r["content"][0]["text"]


def test_a_fastapi_file_field_is_a_file(target, backend, tmp_path):
    """OpenAPI 3.1 as FastAPI writes it: a file is `contentMediaType`, not `format: binary`; with a `contentEncoding` it is text."""
    octets = {"type": "string", "contentMediaType": "application/octet-stream"}
    body = {
        "type": "object",
        "required": ["file"],
        "properties": {"file": {**octets, "title": "File"}, "note": {"type": "string", "contentMediaType": "text/plain", "contentEncoding": "base64"}},
    }
    many = {"type": "object", "properties": {"files": {"type": "array", "items": octets}}}

    def op(name, schema):
        return {
            "post": {
                "operationId": name,
                "responses": {},
                "requestBody": {"required": True, "content": {"multipart/form-data": {"schema": {"$ref": f"#/components/schemas/{schema}"}}}},
            }
        }

    spec = {
        "openapi": "3.1.0",
        "info": {"title": "t", "version": "1"},
        "paths": {"/one": op("one", "Body_one"), "/many": op("many", "Body_many")},
        "components": {"schemas": {"Body_one": body, "Body_many": many}},
    }
    (tmp_path / "spec.json").write_text(json.dumps(spec))
    c = config(backend.url)
    c["openapi"] = {"spec": {"file": "spec.json"}, "api_url": f"{backend.url}/api"}
    with running(target, c, backend, tmp_path) as s:
        token = s.connect(api_key="key-ada").access
        tools = {t["name"]: t for t in body_of(s.rpc("tools/list", token=token))["result"]["tools"]}
        for name in ("one", "many"):
            assert {"filename", "content_base64", "upload_id"} <= set(tools[name]["inputSchema"]["properties"]), tools[name]
        assert "file" not in tools["one"]["inputSchema"]["properties"] and "note" in tools["one"]["inputSchema"]["properties"]
        assert "create_upload" in tools
        backend.requests.clear()
        s.call(token, "one", filename="a.3mf", content_base64=b64(b"x"), note="bg==")
        assert sorted(parts(backend.to("/api/one")[0])) == sorted([("file", "a.3mf", b"x"), ("note", None, b"bg==")])
        s.call(token, "many", filename="b.3mf", content_base64=b64(b"y"))
        assert parts(backend.to("/api/many")[0]) == [("files", "b.3mf", b"y")]

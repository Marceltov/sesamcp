import io

from sesamcp.signin import LoginField, LoginRejected

from tests.signin.conftest import FIELDS, REDIRECT, authorize, login, register, whoami


def start(http):
    """A new client's pending sign-in."""
    return authorize(http, register(http)["client_id"])[0]


def post(http, pending, **form):
    """Send the sign-in form of this pending sign-in."""
    return http.post("/login", data={"id": pending, **form}, follow_redirects=False)


def test_get_shows_the_form(client):
    page = client.get("/login", params={"id": start(client)})
    assert page.status_code == 200 and 'name="password"' in page.text


def test_rejection_shows_message_401(client):
    r = post(client, start(client), password="nope")
    assert r.status_code == 401 and "Wrong password." in r.text and 'name="password"' in r.text


def test_failed_login_waits_delay(app_factory, monkeypatch):
    slept = []

    async def fake_sleep(seconds):
        slept.append(seconds)

    monkeypatch.setattr("sesamcp.signin.provider.asyncio.sleep", fake_sleep)
    with app_factory(failed_login_delay=1.0) as c:
        post(c, start(c), password="nope")
    assert slept == [1.0]


def test_link_ends_after_max_attempts(client):
    pending = start(client)
    for _ in range(5):
        assert post(client, pending, password="nope").status_code == 401
    r = post(client, pending, password="pw")
    assert r.status_code == 400 and "location" not in r.headers


def test_resubmitted_form_gets_already_completed_page(client):
    pending = start(client)
    assert post(client, pending, password="pw").status_code == 302
    again = post(client, pending, password="pw")
    assert again.status_code == 200 and "already completed" in again.text


def test_unknown_or_expired_link_is_400(client):
    assert client.get("/login", params={"id": "nope"}).status_code == 400
    assert client.get("/login").status_code == 400


def test_check_login_crash_is_502_and_not_counted(app_factory):
    calls = []

    async def flaky(form):
        calls.append(1)
        if len(calls) <= 5:
            raise RuntimeError("service down")
        return {"ok": True}

    with app_factory(check_login=flaky) as c:
        pending = start(c)
        for _ in range(5):
            r = post(c, pending, password="pw")
            assert r.status_code == 502 and "Could not reach Test." in r.text and "service down" not in r.text
        assert post(c, pending, password="pw").status_code == 302


def test_form_values_reach_check_as_strings(app_factory):
    seen = []

    async def record(form):
        seen.append(dict(form))
        raise LoginRejected("no")

    fields = [*FIELDS, LoginField("code", "Code"), LoginField("token", "Token")]
    with app_factory(check_login=record, fields=fields) as c:
        pending = start(c)
        c.post("/login", data={"id": pending, "password": "pw"}, files={"token": ("t.txt", io.BytesIO(b"x"))}, follow_redirects=False)
    assert seen == [{"password": "pw", "code": "", "token": ""}]


def test_login_with_the_helper_still_works(client):
    assert login(client)["token_type"].lower() == "bearer"


def test_check_login_can_ask_who_is_logging_in(app_factory):
    seen = []

    async def record(form, client):
        seen.append(client)
        return {"name": f"MCP: {client.client_name}"}

    with app_factory(check_login=record) as c:
        tokens = login(c)
        assert whoami(c, tokens["access_token"]) == {"name": "MCP: claude.ai"}
    assert seen[0].client_id == tokens["client_id"] and seen[0].redirect_uri == REDIRECT


def test_page_shows_the_real_redirect_host(app_factory):
    """userinfo in the redirect URI must not pass for the host: claude.ai@evil.example goes to evil.example."""
    tricky = "http://claude.ai@localhost:9/cb"
    with app_factory() as c:
        client_id = register(c, redirect_uris=[tricky])["client_id"]
        r = c.get(
            "/authorize",
            params={"response_type": "code", "client_id": client_id, "redirect_uri": tricky, "code_challenge": "x" * 43, "code_challenge_method": "S256"},
            follow_redirects=False,
        )
        page = c.get(r.headers["location"]).text
    assert '<b class="host">localhost:9</b>' in page and "claude.ai@" not in page


def test_the_providers_theme_reaches_the_form_and_the_dead_ends(app_factory):
    from sesamcp.signin import PageTheme

    http = app_factory(theme=PageTheme(light={"accent": "#0f172a"}))
    assert ":root{--accent:#0f172a}" in http.get("/login", params={"id": start(http)}).text
    assert ":root{--accent:#0f172a}" in http.get("/login", params={"id": "unknown"}).text

"""Link once: the first sign-in at the provider asks for the app's key once; later ones use it."""

import httpx
import pytest
from sesamcp.signin import LoginRejected
from sesamcp.signin.oidc import OidcClient

from tests.signin.conftest import FIELDS, REDIRECT, authorize, register
from tests.signin.fake_oidc import ISSUER, FakeProvider
from tests.signin.test_oidc import LOGIN

FORM_CALLS = []
REVOKED = []


async def check_form(form):
    """The form's check, which records the key: a key starting `key-` is accepted."""
    FORM_CALLS.append(form["password"])
    if form["password"].startswith("key-"):
        return {"credential": form["password"]}
    raise LoginRejected("This key is not accepted.")


async def needs_link(claims):
    """The provider sign-in's check: no credential, so the person links a key."""
    return None  # the app has no credential to give for an identity: link one


async def on_revoke(grant):
    """Record a revoked grant."""
    REVOKED.append(grant)


@pytest.fixture
def idp():
    """The fake provider."""
    return FakeProvider()


@pytest.fixture
def make(app_factory, idp, monkeypatch):
    """Makes a sign-in app whose provider sign-in links an API key, with any of its settings changed."""
    FORM_CALLS.clear()
    REVOKED.clear()
    real_init = OidcClient.__init__
    monkeypatch.setattr(OidcClient, "__init__", lambda self, login, transport=None: real_init(self, login, httpx.MockTransport(idp.handler)))

    def factory(**overrides):
        args = dict(fields=FIELDS, check_login=check_form, oidc=LOGIN, check_identity=needs_link, link=True, on_revoke=on_revoke)
        return app_factory(**{**args, **overrides})

    return factory


def sign_in(http, idp, relink=False):
    """register, authorize, continue with the provider, come back: the callback's response."""
    pid = authorize(http, register(http)["client_id"])[0]
    data = {"id": pid, "way": "oidc", **({"relink": "1"} if relink else {})}
    r = http.post("/login", data=data, follow_redirects=False)
    url = httpx.URL(r.headers["location"])
    idp.codes["the-code"] = url.params["nonce"]
    return http.get("/login/callback", params={"code": "the-code", "state": url.params["state"]}, follow_redirects=False)


def link_id(page: str) -> str:
    """The link form's id on the page."""
    marker = 'name="id" value="'
    start = page.index(marker) + len(marker)
    return page[start : page.index('"', start)]


def link(http, page, key):
    """Send the link form with this key."""
    return http.post("/login/link", data={"id": link_id(page), "password": key}, follow_redirects=False)


def test_first_sign_in_asks_to_link(make, idp):
    with make() as c:
        r = sign_in(c, idp)
        assert r.status_code == 200 and 'name="password"' in r.text and 'action="/login/link"' in r.text
        assert "marcel" in r.text and "once" in r.text
        done = link(c, r.text, "key-1")
        assert done.status_code == 302 and done.headers["location"].startswith(REDIRECT)
        assert FORM_CALLS == ["key-1"]


def test_second_sign_in_uses_link(make, idp):
    with make() as c:
        link(c, sign_in(c, idp).text, "key-1")
        again = sign_in(c, idp)
        assert again.status_code == 302 and FORM_CALLS == ["key-1"]


def test_relink_replaces_link(make, idp):
    with make() as c:
        page = c.get("/login", params={"id": authorize(c, register(c)["client_id"])[0]}).text
        assert 'name="relink"' in page
        link(c, sign_in(c, idp).text, "key-1")
        r = sign_in(c, idp, relink=True)
        assert r.status_code == 200 and 'action="/login/link"' in r.text
        link(c, r.text, "key-2")
        assert sign_in(c, idp).status_code == 302 and FORM_CALLS == ["key-1", "key-2"]


def test_unlink_forgets(idp, monkeypatch, tmp_path):
    import asyncio

    from fastmcp import FastMCP
    from sesamcp.signin import LoginOAuthProvider, build_store
    from starlette.testclient import TestClient

    from tests.signin.conftest import BASE

    real_init = OidcClient.__init__
    monkeypatch.setattr(OidcClient, "__init__", lambda self, login, transport=None: real_init(self, login, httpx.MockTransport(idp.handler)))
    FORM_CALLS.clear()
    provider = LoginOAuthProvider(
        base_url=BASE,
        store=build_store(tmp_path, secret="k", salt="t"),
        service_name="Test",
        fields=FIELDS,
        check_login=check_form,
        token_prefix="tst_",
        failed_login_delay=0,
        oidc=LOGIN,
        check_identity=needs_link,
        link=True,
    )
    app = FastMCP("t", auth=provider).http_app(path="/mcp", stateless_http=True, host_origin_protection=False)
    with TestClient(app, base_url=BASE) as c:
        link(c, sign_in(c, idp).text, "key-1")
        assert sign_in(c, idp).status_code == 302
        asyncio.run(provider.unlink(ISSUER, "u-1"))
        assert sign_in(c, idp).status_code == 200  # asks to link again


def test_no_sub_no_link(make, idp):
    idp.claims.pop("sub")
    idp.userinfo_sub = None
    with make() as c:
        r = sign_in(c, idp)
        assert r.status_code in (400, 403) and 'action="/login/link"' not in r.text


def test_link_form_rejected_keeps_asking(make, idp):
    with make() as c:
        page = sign_in(c, idp).text
        r = link(c, page, "wrong")
        assert r.status_code == 401 and "This key is not accepted." in r.text and 'action="/login/link"' in r.text
        assert link(c, page, "key-1").status_code == 302


def test_identity_grant_skips_link(make, idp):
    async def has_credential(claims):
        return {"credential": "from-provider"}

    with make(check_identity=has_credential) as c:
        assert sign_in(c, idp).status_code == 302 and FORM_CALLS == []


def test_link_needs_form_and_provider(app_factory):
    with pytest.raises(ValueError, match="link"):
        app_factory(link=True)


def test_linked_grant_is_not_revoked(make, idp):
    with make() as c:
        client_id = register(c)["client_id"]
        pid, verifier = authorize(c, client_id)
        r = c.post("/login", data={"id": pid, "way": "oidc"}, follow_redirects=False)
        url = httpx.URL(r.headers["location"])
        idp.codes["the-code"] = url.params["nonce"]
        page = c.get("/login/callback", params={"code": "the-code", "state": url.params["state"]}).text
        code = httpx.URL(link(c, page, "key-1").headers["location"]).params["code"]
        tokens = c.post(
            "/token", data={"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT, "client_id": client_id, "code_verifier": verifier}
        ).json()
        assert c.post("/revoke", data={"token": tokens["access_token"], "client_id": client_id}).status_code == 200
        assert REVOKED == []  # a linked key outlives one connector: it is what the next sign-in uses

"""A form and an identity provider on one login page: the button's `way` decides which is taken."""

import httpx
import pytest
from sesamcp.signin import LoginRejected
from sesamcp.signin.oidc import OidcClient

from tests.signin.conftest import FIELDS, authorize, register
from tests.signin.fake_oidc import FakeProvider
from tests.signin.test_oidc import LOGIN

CALLS = []


async def check_form(form):
    """The form's check, which records the call: the password "pw" gives a credential."""
    CALLS.append(("form", dict(form)))
    if form["password"] == "pw":
        return {"credential": "from-form"}
    raise LoginRejected("Wrong password.")


async def check_identity(claims):
    """The provider sign-in's check, which records the call: the user is the preferred username."""
    CALLS.append(("identity", claims.get("preferred_username")))
    return {"user": claims["preferred_username"]}


@pytest.fixture
def idp():
    """The fake provider."""
    return FakeProvider()


@pytest.fixture
def both(app_factory, idp, monkeypatch):
    """A sign-in app with both ways in, the form and the provider."""
    CALLS.clear()
    real_init = OidcClient.__init__
    monkeypatch.setattr(OidcClient, "__init__", lambda self, login, transport=None: real_init(self, login, httpx.MockTransport(idp.handler)))
    with app_factory(fields=FIELDS, check_login=check_form, oidc=LOGIN, check_identity=check_identity) as c:
        yield c


def pending(http):
    """A new client's pending sign-in."""
    return authorize(http, register(http)["client_id"])[0]


def test_page_shows_both(both):
    page = both.get("/login", params={"id": pending(both)}).text
    assert "Continue with Authentik" in page and 'name="password"' in page
    assert 'name="way" value="oidc"' in page and 'name="way" value="form"' in page
    assert page.index("Continue with Authentik") < page.index('name="password"')
    assert "Use an API key or password instead" in page


def test_way_decides(both):
    pid = pending(both)
    r = both.post("/login", data={"id": pid, "way": "oidc", "password": "pw"}, follow_redirects=False)
    assert r.status_code == 303 and httpx.URL(r.headers["location"]).host == "idp.example"
    assert CALLS == []
    pid = pending(both)
    r = both.post("/login", data={"id": pid, "way": "form", "password": "pw"}, follow_redirects=False)
    assert r.status_code == 302 and CALLS == [("form", {"password": "pw"})]


def test_identity_check_used_after_provider(both, idp):
    pid = pending(both)
    r = both.post("/login", data={"id": pid, "way": "oidc"}, follow_redirects=False)
    url = httpx.URL(r.headers["location"])
    idp.codes["the-code"] = url.params["nonce"]
    r = both.get("/login/callback", params={"code": "the-code", "state": url.params["state"]}, follow_redirects=False)
    assert r.status_code == 302 and CALLS == [("identity", "marcel")]


def test_form_only_unchanged(client):
    page = client.get("/login", params={"id": pending(client)}).text
    assert 'name="password"' in page and "Continue with" not in page


def test_oidc_only_unchanged(app_factory, idp, monkeypatch):
    real_init = OidcClient.__init__
    monkeypatch.setattr(OidcClient, "__init__", lambda self, login, transport=None: real_init(self, login, httpx.MockTransport(idp.handler)))
    with app_factory(fields=[], oidc=LOGIN, check_login=check_identity) as c:
        page = c.get("/login", params={"id": pending(c)}).text
        assert "Continue with Authentik" in page and 'name="password"' not in page
        r = c.post("/login", data={"id": pending(c)}, follow_redirects=False)  # no `way`: the provider
        assert r.status_code == 303

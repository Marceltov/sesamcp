"""login.oidc.credential: after the sign-in, the provider's access token buys the upstream's credential."""

import asyncio
import base64
import textwrap
import time

import httpx
import pytest
from sesamcp.app import build_provider, build_proxy_app
from sesamcp.config import Config, ConfigError, load_config
from sesamcp.login import RENEWABLE, build_hooks, grant_variables
from sesamcp.signin import LoginRejected
from sesamcp.signin.app import EXPIRES
from sesamcp.signin.oidc import OidcClient
from starlette.testclient import TestClient

from tests.examples import example
from tests.fake_oidc import CLIENT_ID, CLIENT_SECRET, ISSUER, FakeProvider
from tests.test_app import BASE, REDIRECT, mcp, start_login

ENV = dict(OIDC_ISSUER=ISSUER, OIDC_CLIENT_ID=CLIENT_ID, OIDC_CLIENT_SECRET=CLIENT_SECRET)
CLAIMS = {"preferred_username": "marcel", "groups": ["opencloud-users"], "access_token": "at"}


def opencloud_oidc(url="http://oc"):
    """The OpenCloud example that signs in at a provider, for an OpenCloud at `url`."""
    return example("opencloud-oidc", OPENCLOUD_MCP_URL=f"{url}/mcp", OPENCLOUD_URL=url, **ENV)


def cloud(seen: list, status=200, answer=None):
    """A fake OpenCloud: /auth-app/tokens makes an app token for a bearer token, /mcp echoes the headers."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/auth-app/tokens":
            seen.append(request)
            return httpx.Response(status, json=answer if answer is not None else {"token": "app-token-1", "label": "Claude", "expiration_date": "2027-02-17"})
        return httpx.Response(200, json={"headers": dict(request.headers)})

    return httpx.MockTransport(handler)


def test_example_loads_and_keeps_only_user_and_token():
    proxy = opencloud_oidc()
    assert proxy.login.oidc.credential.variable == "token"
    assert grant_variables(proxy) == {"user", "token"}


async def test_the_access_token_buys_an_app_token():
    seen = []
    check = build_hooks(opencloud_oidc(), httpx.AsyncClient(transport=cloud(seen))).check_login
    assert await check(dict(CLAIMS)) == {"user": "marcel", "token": "app-token-1"}
    sent = seen[0]
    assert sent.method == "POST" and sent.headers["authorization"] == "Bearer at"
    assert str(sent.url) == "http://oc/auth-app/tokens?expiry=2160h&label=Claude"


async def test_who_may_not_get_in_buys_nothing():
    seen = []
    check = build_hooks(opencloud_oidc(), httpx.AsyncClient(transport=cloud(seen))).check_login
    with pytest.raises(LoginRejected, match="may not use"):
        await check({**CLAIMS, "groups": ["family"]})
    assert seen == []


@pytest.mark.parametrize(
    "status, answer, message",
    [
        (401, {}, "refused"),
        (200, {"label": "no token here"}, "holds no 'token'"),
        (200, [], "holds no 'token'"),
    ],
)
async def test_a_refused_or_odd_answer_is_shown(status, answer, message):
    check = build_hooks(opencloud_oidc(), httpx.AsyncClient(transport=cloud([], status, answer))).check_login
    with pytest.raises(LoginRejected, match=message):
        await check(dict(CLAIMS))


async def test_an_unreachable_service_is_named():
    def down(_):
        raise httpx.ConnectError("down")

    check = build_hooks(opencloud_oidc(), httpx.AsyncClient(transport=httpx.MockTransport(down))).check_login
    with pytest.raises(LoginRejected, match="unreachable"):
        await check(dict(CLAIMS))


def test_the_provider_is_asked_for_the_access_token(tmp_path):
    provider = build_provider(Config(service=opencloud_oidc(), base_url=BASE, oauth_secret="s"), httpx.AsyncClient(), tmp_path / "oauth")
    assert provider.oidc.pass_access_token
    plain = example("authentik", OPENBB_MCP_URL="http://up/mcp", **ENV)
    provider = build_provider(Config(service=plain, base_url=BASE, oauth_secret="s"), httpx.AsyncClient(), tmp_path / "o2")
    assert not provider.oidc.pass_access_token  # without a credential, nothing from the provider is passed on


def load(tmp_path, yaml):
    """The whole config of this YAML."""
    path = tmp_path / "proxy.yaml"
    path.write_text(textwrap.dedent(yaml))
    return load_config({"SESAMCP_CONFIG": str(path), "MCP_BASE_URL": BASE, "MCP_OAUTH_SECRET": "s", **ENV})


def test_the_request_may_use_only_the_access_token_and_user(tmp_path):
    yaml = """
    service_name: X
    upstream: http://up/mcp
    login:
      oidc:
        issuer: "${OIDC_ISSUER}"
        client_id: c
        allowed_users: [marcel]
        credential: {request: {url: "http://up/t?u={user}&p={password}"}, token: token}
    upstream_headers: {Authorization: "Bearer {token}"}
    """
    with pytest.raises(ConfigError, match=r"login.oidc.credential.request uses \{password\}"):
        load(tmp_path, yaml)
    assert load(tmp_path, yaml.replace("&p={password}", "")).service.login.oidc.credential.token == "token"


class AppTokensThenReal(httpx.AsyncBaseTransport):
    """/auth-app/tokens from the fake OpenCloud; every other request to the real (fake Trilium) server, which
    echoes the headers it got: in-process transports buffer and break the proxy's streaming."""

    def __init__(self, seen: list):
        """`seen` collects the app-token requests."""
        self.tokens, self.real = cloud(seen), httpx.AsyncHTTPTransport()

    async def handle_async_request(self, request):
        """Send /auth-app/tokens to the fake OpenCloud, the rest to the real server."""
        if request.url.path == "/auth-app/tokens":
            return await self.tokens.handle_async_request(request)
        return await self.real.handle_async_request(request)


def test_whole_flow_signs_in_once_and_forwards_the_app_token(trilium, tmp_path, monkeypatch):
    idp = FakeProvider()
    idp.claims["groups"] = ["opencloud-users"]
    real_init = OidcClient.__init__
    monkeypatch.setattr(OidcClient, "__init__", lambda self, login, transport=None: real_init(self, login, transport=httpx.MockTransport(idp.handler)))
    seen = []
    app = build_proxy_app(
        Config(service=opencloud_oidc(trilium[0]), base_url=BASE, oauth_secret="s"),
        store_dir=tmp_path / "oauth",
        transport=AppTokensThenReal(seen),
        failed_login_delay=0,
    )
    with TestClient(app, base_url=BASE) as c:
        client_id, pending, verifier = start_login(c)
        r = c.post("/login", data={"id": pending}, follow_redirects=False)
        url = httpx.URL(r.headers["location"])
        assert set(url.params["scope"].split()) == {"openid", "profile", "email", "roles"}
        idp.codes["code-1"] = url.params["nonce"]
        r = c.get("/login/callback", params={"code": "code-1", "state": url.params["state"]}, follow_redirects=False)
        code = httpx.URL(r.headers["location"]).params["code"]
        tokens = c.post(
            "/token", data={"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT, "client_id": client_id, "code_verifier": verifier}
        ).json()
        assert "refresh_token" in tokens
        echoed = mcp(c, f"Bearer {tokens['access_token']}").json()
        refreshed = c.post("/token", data={"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"], "client_id": client_id}).json()
        again = mcp(c, f"Bearer {refreshed['access_token']}").json()
    basic = "Basic " + base64.b64encode(b"marcel:app-token-1").decode()
    assert echoed["headers"]["authorization"] == basic and again["headers"]["authorization"] == basic
    assert len(seen) == 1  # one app token per sign-in, not per request or refresh


# -- renew: a credential made with {user} alone (Mealie's reverse-proxy login) is made again ---------------------------

MEALIE_ENV = dict(MEALIE_URL="http://mealie:9000", MEALIE_REVERSE_PROXY_SECRET="rp-secret", **ENV)


def mealie():
    """The Mealie example that signs in at a provider."""
    return example("mealie-oidc", **MEALIE_ENV)


def reverse_proxy(seen: list, answer: dict | None = None, status: int = 200):
    """A fake Mealie: /api/auth/reverse-proxy makes a new session token for X-Forwarded-User at every call."""

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        body = answer if answer is not None else {"access_token": f"mealie-{len(seen)}", "token_type": "bearer", "expires_in": 172800}
        return httpx.Response(status, json=body)

    return httpx.MockTransport(handler)


def test_the_mealie_example_renews_and_never_asks_for_the_access_token(tmp_path):
    proxy = mealie()
    assert proxy.login.oidc.credential.renew and grant_variables(proxy) == {"user", "token"}
    provider = build_provider(Config(service=proxy, base_url=BASE, oauth_secret="s"), httpx.AsyncClient(), tmp_path / "o")
    assert not provider.oidc.pass_access_token and provider.remint


async def test_the_credential_is_made_with_the_user_and_the_secret_and_marked_renewable():
    seen = []
    hooks = build_hooks(mealie(), httpx.AsyncClient(transport=reverse_proxy(seen)))
    grant = await hooks.check_login({"email": "marcel@example.org", "groups": ["mealie-users"]})
    assert grant["user"] == "marcel@example.org" and grant["token"] == "mealie-1" and grant[RENEWABLE] == "1"
    assert int(grant[EXPIRES]) - time.time() == pytest.approx(172800, abs=5)
    sent = seen[0]
    assert sent.method == "GET" and str(sent.url) == "http://mealie:9000/api/auth/reverse-proxy"
    assert sent.headers["x-forwarded-user"] == "marcel@example.org" and sent.headers["x-mealie-reverse-proxy-secret"] == "rp-secret"
    assert "authorization" not in sent.headers


async def test_remint_makes_it_again_only_for_a_grant_the_provider_vouched_for():
    seen = []
    hooks = build_hooks(mealie(), httpx.AsyncClient(transport=reverse_proxy(seen)))
    grant = await hooks.check_login({"email": "marcel@example.org", "groups": ["mealie-users"]})
    again = await hooks.remint({**grant, EXPIRES: "1"})
    assert again["token"] == "mealie-2" and again["user"] == "marcel@example.org" and int(again[EXPIRES]) > time.time()
    assert seen[-1].headers["x-forwarded-user"] == "marcel@example.org"
    assert await hooks.remint({"user": "marcel@example.org", "token": "typed"}) is None  # no mark: another way in made it
    assert len(seen) == 2


async def test_without_renew_there_is_nothing_to_make_again():
    hooks = build_hooks(opencloud_oidc(), httpx.AsyncClient(transport=cloud([])))
    assert hooks.remint is None
    assert RENEWABLE not in await hooks.check_login(dict(CLAIMS))


def test_renew_is_refused_when_the_request_needs_the_access_token(tmp_path):
    yaml = """
    service_name: X
    upstream: http://up/mcp
    login:
      oidc:
        issuer: "${OIDC_ISSUER}"
        client_id: c
        allowed_users: [marcel]
        credential: {request: {url: "http://up/t", headers: {Authorization: "Bearer {access_token}"}}, token: token, renew: true}
    upstream_headers: {Authorization: "Bearer {token}"}
    """
    with pytest.raises(ConfigError, match=r"renew: the request uses \{access_token\}"):
        load(tmp_path, yaml)
    assert load(tmp_path, yaml.replace("renew: true", "renew: false")).service.login.oidc.credential.renew is False


async def signed_in(tmp_path, transport):
    """A signed-in token for Mealie, issued without the sign-in pages."""
    provider = build_provider(Config(service=mealie(), base_url=BASE, oauth_secret="s"), httpx.AsyncClient(transport=transport), tmp_path / "oauth")
    hooks = build_hooks(mealie(), httpx.AsyncClient(transport=transport))
    grant = await hooks.check_login({"email": "marcel@example.org", "groups": ["mealie-users"]})
    tokens = await provider._issue("client", [], grant, None)  # noqa: SLF001 - a signed-in token without the sign-in pages
    return provider, grant, tokens


async def test_a_refused_credential_is_made_again_once_for_calls_at_once(tmp_path):
    seen = []
    provider, grant, tokens = await signed_in(tmp_path, reverse_proxy(seen))
    first, second = await asyncio.gather(provider.reissue(tokens.access_token, grant), provider.reissue(tokens.access_token, grant))
    assert first == second and first["token"] == "mealie-2" and len(seen) == 2
    assert (await provider.load_access_token(tokens.access_token)).claims["grant"]["token"] == "mealie-2"
    refreshed = await provider.store.get(tokens.refresh_token, collection="refresh")
    assert refreshed["grant"]["token"] == "mealie-2"  # the next pair keeps it too


async def test_a_credential_that_cannot_be_made_again_leaves_the_login_as_it_was(tmp_path):
    seen = []
    provider, grant, tokens = await signed_in(tmp_path, reverse_proxy(seen))
    provider.remint = build_hooks(mealie(), httpx.AsyncClient(transport=reverse_proxy([], {}, 401))).remint
    assert await provider.reissue(tokens.access_token, grant) is None
    assert (await provider.load_access_token(tokens.access_token)).claims["grant"] == grant


async def test_a_credential_that_ends_is_made_again_before_it_does(tmp_path):
    seen = []
    provider, grant, tokens = await signed_in(tmp_path, reverse_proxy(seen))
    data = await provider.store.get(tokens.access_token, collection="access")
    await provider.store.put(tokens.access_token, {**data, "grant": {**grant, EXPIRES: str(int(time.time()) + 5)}}, collection="access")
    loaded = await provider.load_access_token(tokens.access_token)
    assert loaded.claims["grant"]["token"] == "mealie-2" and len(seen) == 2
    assert (await provider.load_access_token(tokens.access_token)).claims["grant"]["token"] == "mealie-2"

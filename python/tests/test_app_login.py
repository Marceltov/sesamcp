"""login.app: the person signs in on the app's own page, and the app's token answer holds the credential."""

import json
import time

import httpx
import pytest
from sesamcp.config import Config, ConfigError, load_service_config
from sesamcp.login import build_hooks, build_provider, grant_variables
from sesamcp.signin import LoginRejected
from sesamcp.signin.app import EXPIRES, REFRESH, AppClient, AppLogin, AppRefused
from sesamcp.signin.oidc import OidcError

from tests.examples import example

ENV = dict(BAMBUDDY_URL="http://bambuddy:8000", BAMBUDDY_PUBLIC_URL="https://bambuddy.example", BAMBUDDY_CLIENT_ID="bba_1", BAMBUDDY_CLIENT_SECRET="bbs_1")
ANSWER = {
    "access_token": "tok-1",
    "refresh_token": "rt-1",
    "expires_in": 3600,
    "user": {"username": "marcel", "groups": ["Administrators"], "permissions": ["printers:read"]},
}


def bambuddy():
    """The Bambuddy example config."""
    return example("bambuddy", **ENV)


def test_the_example_loads_and_keeps_who_and_the_credential():
    service = bambuddy()
    assert service.login.kind == "app" and service.login.app.token.style == "json"
    assert grant_variables(service) == {"user", "token"}


def test_a_login_needs_whom_it_allows_and_the_credential(tmp_path):
    def check(change):
        text = tmp_path / "c.yaml"
        data = {
            "service_name": "B",
            "upstream": "http://b/mcp",
            "upstream_headers": {"X": "{token}"},
            "login": {
                "app": {
                    "authorize_url": "https://b/a",
                    "token": {"url": "https://b/t"},
                    "client_id": "x",
                    "take": {"user": "u", "token": "t"},
                    "allowed_users": ["m"],
                    **change,
                }
            },
        }
        text.write_text(json.dumps(data))
        return load_service_config(text, {})

    assert check({}).login.app.token.style == "form"
    for change, says in [
        ({"allowed_users": []}, "needs allowed_groups or allowed_users"),
        ({"take": {"user": "u"}}, "credential besides user"),
        ({"take": {"token": "t"}}, "take needs user"),
        ({"take": {"user": "u", "a-b": "t"}}, "no variable name"),
        ({"allowed_groups": ["g"]}, "needs groups"),
    ]:
        with pytest.raises(ConfigError, match=says):
            check(change)


async def test_the_answer_becomes_the_grant():
    hooks = build_hooks(bambuddy(), httpx.AsyncClient())
    grant = await hooks.check_login(dict(ANSWER))
    assert grant["user"] == "marcel" and grant["token"] == "tok-1" and grant[REFRESH] == "rt-1"
    assert abs(int(grant[EXPIRES]) - (time.time() + 3600)) < 5
    assert all(isinstance(v, str) for v in grant.values())


@pytest.mark.parametrize(
    "answer, says",
    [
        ({**ANSWER, "access_token": None}, "gave no credential"),
        ({"user": ANSWER["user"], "issued_at": "2026-12-02"}, "gave no credential"),  # what Bambuddy 1.3.2 answers
        ({**ANSWER, "user": {"groups": ["Administrators"]}}, "gave no user name"),
        ({**ANSWER, "user": {"username": "eve", "groups": ["Viewers"]}}, "eve may not use Bambuddy"),
    ],
)
async def test_an_answer_without_a_credential_or_for_a_stranger_is_refused(answer, says):
    hooks = build_hooks(bambuddy(), httpx.AsyncClient())
    with pytest.raises(LoginRejected, match=says):
        await hooks.check_login(answer)


async def test_a_renewal_keeps_who_and_the_refresh_token_the_app_keeps():
    hooks = build_hooks(bambuddy(), httpx.AsyncClient())
    grant = await hooks.check_login(dict(ANSWER))
    renewed = await hooks.renew(grant, {"access_token": "tok-2"})
    assert renewed["token"] == "tok-2" and renewed["user"] == "marcel" and renewed[REFRESH] == "rt-1" and EXPIRES not in renewed
    with pytest.raises(LoginRejected, match="gave no credential"):
        await hooks.renew(grant, {"refresh_token": "rt-2"})


def client(handler, **login) -> AppClient:
    """An AppClient for an app login with these settings changed, its requests answered by `handler`."""
    app = AppLogin(**{"authorize_url": "https://app/connect/authorize?x=1", "token_url": "https://app/token", "client_id": "c", "client_secret": "s", **login})
    return AppClient(app, transport=httpx.MockTransport(handler))


async def test_the_authorize_url_asks_for_a_code_with_pkce_and_no_nonce():
    url = httpx.URL(await client(None, scopes=("read",)).authorize_url(state="st", nonce="n", challenge="ch", redirect_uri="https://m/cb"))
    assert url.params == httpx.QueryParams(
        {
            "x": "1",
            "response_type": "code",
            "client_id": "c",
            "redirect_uri": "https://m/cb",
            "state": "st",
            "code_challenge": "ch",
            "code_challenge_method": "S256",
            "scope": "read",
        }
    )


@pytest.mark.parametrize("style", ["json", "form"])
async def test_the_token_request_is_json_or_a_form(style):
    seen = []

    def answer(request):
        seen.append(request)
        return httpx.Response(200, json=ANSWER)

    got = await client(answer, token_style=style).exchange(code="co", verifier="v", redirect_uri="https://m/cb")
    assert got == ANSWER
    body = json.loads(seen[0].content) if style == "json" else dict(httpx.QueryParams(seen[0].content.decode()))
    assert body == {
        "grant_type": "authorization_code",
        "code": "co",
        "redirect_uri": "https://m/cb",
        "code_verifier": "v",
        "client_id": "c",
        "client_secret": "s",
    }


async def test_a_public_client_sends_no_secret_and_a_refresh_says_so():
    seen = []

    def answer(request):
        seen.append(dict(httpx.QueryParams(request.content.decode())))
        return httpx.Response(200, json={"access_token": "t"})

    await client(answer, client_secret=None).refresh("rt")
    assert seen == [{"grant_type": "refresh_token", "refresh_token": "rt", "client_id": "c"}]


async def test_a_refusal_and_an_unreachable_app_are_told_apart():
    with pytest.raises(AppRefused, match="refused the sign-in \\(invalid_grant\\)"):
        await client(lambda r: httpx.Response(400, json={"error": "invalid_grant"})).exchange(code="c", verifier="v", redirect_uri="u")

    def down(_):
        raise httpx.ConnectError("down")

    with pytest.raises(OidcError, match="could not be reached") as caught:
        await client(down).refresh("rt")
    assert not isinstance(caught.value, AppRefused)
    with pytest.raises(OidcError, match="no JSON object"):
        await client(lambda r: httpx.Response(200, json=[1])).refresh("rt")


async def _signed_in(provider, grant: dict) -> str:
    token = await provider._issue("client", [], grant, None)  # noqa: SLF001 - a signed-in token without the sign-in pages
    return token.access_token


@pytest.mark.parametrize("outcome, stays", [("refused", False), ("unreachable", True)])
async def test_an_app_that_refuses_a_renewal_ends_the_pair_and_one_that_is_down_does_not(tmp_path, outcome, stays):
    provider = build_provider(Config(service=bambuddy(), base_url="https://mcp.example", oauth_secret="s"), httpx.AsyncClient(), tmp_path)

    def handler(_):
        if outcome == "unreachable":
            raise httpx.ConnectError("down")
        return httpx.Response(400, json={"error": "invalid_grant"})

    provider.oidc_client.http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    access = await _signed_in(provider, {"user": "marcel", "token": "old", REFRESH: "rt", EXPIRES: "1"})
    assert await provider.load_access_token(access) is None
    assert (await provider.store.get(access, collection="access") is not None) == stays


async def test_a_renewal_reaches_the_token_and_its_refresh_pair(tmp_path):
    provider = build_provider(Config(service=bambuddy(), base_url="https://mcp.example", oauth_secret="s"), httpx.AsyncClient(), tmp_path)
    provider.oidc_client.http = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"access_token": "new", "refresh_token": "rt-2", "expires_in": 3600}))
    )
    access = await _signed_in(provider, {"user": "marcel", "token": "old", REFRESH: "rt", EXPIRES: "1"})
    loaded = await provider.load_access_token(access)
    assert loaded.claims["grant"]["token"] == "new" and loaded.claims["grant"][REFRESH] == "rt-2"
    data = await provider.store.get(access, collection="access")
    pair = await provider.store.get(data["refresh"], collection="refresh")
    assert pair["grant"]["token"] == "new"
    assert (await provider.load_access_token(access)).claims["grant"]["token"] == "new"  # not renewed again

"""login.verify (one request decides a pasted key) and login.oidc.link (the identity check asks for a link)."""

import httpx
import pytest
from sesamcp.config import load_service_config
from sesamcp.login import build_hooks
from sesamcp.signin import LoginRejected

CONFIG = """service_name: App
upstream: http://app/mcp
fields: [{name: api_key, label: API key, type: password, required: true}]
login:
  verify:
    request: {method: GET, url: "http://app/api/me", headers: {Authorization: "Bearer {api_key}"}}
    error: code
  oidc: {issuer: "https://idp.example/", client_id: c, allowed_groups: [team], link: true}
messages: {BAD_KEY: That key was revoked.}
upstream_headers: {Authorization: "Bearer {api_key}"}
"""


def hooks(tmp_path, handler, text=CONFIG):
    """The hooks of this config, its requests answered by `handler`."""
    path = tmp_path / "c.yaml"
    path.write_text(text)
    service = load_service_config(path, {})
    return build_hooks(service, httpx.AsyncClient(transport=httpx.MockTransport(handler)))


async def test_verify_accepts_2xx_and_keeps_values(tmp_path):
    seen = []

    def handler(request):
        seen.append((request.method, str(request.url), request.headers["authorization"]))
        return httpx.Response(200, json={"id": 1})

    grant = await hooks(tmp_path, handler).check_login({"api_key": "k1"})
    assert grant == {"api_key": "k1"} and seen == [("GET", "http://app/api/me", "Bearer k1")]


async def test_verify_refusal_message(tmp_path):
    h = hooks(tmp_path, lambda r: httpx.Response(401, json={"code": "BAD_KEY"}))
    with pytest.raises(LoginRejected, match=r"That key was revoked\."):
        await h.check_login({"api_key": "k1"})
    h = hooks(tmp_path, lambda r: httpx.Response(403, text="no"))
    with pytest.raises(LoginRejected, match="HTTP 403"):
        await h.check_login({"api_key": "k1"})


async def test_verify_unreachable(tmp_path):
    def handler(request):
        raise httpx.ConnectError("down")

    with pytest.raises(LoginRejected, match="unreachable"):
        await hooks(tmp_path, handler).check_login({"api_key": "k1"})


async def test_oidc_link_returns_none_identity(tmp_path):
    h = hooks(tmp_path, lambda r: httpx.Response(200))
    assert h.link is True
    assert await h.check_identity({"preferred_username": "anna", "groups": ["team"]}) is None
    with pytest.raises(LoginRejected, match="may not use App"):
        await h.check_identity({"preferred_username": "bob", "groups": ["other"]})


async def test_oidc_without_link_returns_user(tmp_path):
    text = (
        "service_name: App\nupstream: http://app/mcp\nupstream_headers: {X-User: '{user}'}\n"
        "login:\n  oidc: {issuer: 'https://idp.example/', client_id: c, allowed_groups: [team]}\n"
    )
    h = hooks(tmp_path, lambda r: httpx.Response(200), text)
    assert h.link is False
    assert await h.check_identity({"preferred_username": "anna", "groups": ["team"]}) == {"user": "anna"}


def test_build_provider_wires_both_ways(tmp_path):
    from sesamcp.config import Config
    from sesamcp.login import build_provider

    path = tmp_path / "c.yaml"
    path.write_text(CONFIG)
    service = load_service_config(path, {})
    provider = build_provider(Config(service=service, base_url="http://localhost:8000", oauth_secret="s"), httpx.AsyncClient(), tmp_path / "o")
    assert provider.link is True and provider.oidc is not None and provider.fields
    assert provider.check_identity is not provider.check_login

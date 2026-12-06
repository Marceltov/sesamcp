"""An MCP client and an OAuth client written out by hand: what is sent is in the test suite, not in a library's defaults."""

import base64
import hashlib
import json
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import httpx

PROTOCOL = "2026-07-28"
REDIRECT = "https://client.example/cb"


def pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    return verifier, base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()


def body_of(r: httpx.Response) -> dict:
    """The JSON-RPC answer, plain or as the one event of a stream."""
    if r.headers.get("content-type", "").startswith("text/event-stream"):
        return json.loads([line[5:] for line in r.text.splitlines() if line.startswith("data:")][-1])
    return r.json()


@dataclass
class Tokens:
    client_id: str
    access: str
    refresh: str
    raw: dict


@dataclass
class Server:
    base: str
    sign_in: Callable
    log: Path

    @property
    def resource(self) -> str:
        return f"{self.base}/mcp"

    def protected_resource(self) -> dict:
        challenge = httpx.post(self.resource, json={}).headers["www-authenticate"]
        return httpx.get(challenge.split('resource_metadata="')[1].split('"')[0]).raise_for_status().json()

    def metadata(self) -> dict:
        issuer = httpx.URL(self.protected_resource()["authorization_servers"][0])
        path = issuer.path.rstrip("/")
        return httpx.get(issuer.copy_with(path=f"/.well-known/oauth-authorization-server{path}")).raise_for_status().json()

    def register(self, **extra) -> httpx.Response:
        return httpx.post(
            self.metadata()["registration_endpoint"],
            json={
                "client_name": "Claude",
                "redirect_uris": [REDIRECT],
                "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                **extra,
            },
        )

    def new_client(self, **extra) -> str:
        r = self.register(**extra)
        assert r.status_code in (200, 201), r.text
        return r.json()["client_id"]

    def authorize(self, browser: httpx.Client, client_id: str, challenge: str, **changed) -> httpx.Response:
        scope = " ".join(s for s in ("openid", "offline_access") if s in (self.metadata().get("scopes_supported") or []))
        params = {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": REDIRECT,
            "state": "st",
            "scope": scope or None,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "resource": self.resource,
            **changed,
        }
        return browser.get(
            self.metadata()["authorization_endpoint"], headers={"accept": "text/html"}, params={k: v for k, v in params.items() if v is not None}
        )

    def page(self, answer: httpx.Response) -> str:
        assert answer.status_code in (302, 303, 307), (answer.status_code, answer.text[:300])
        return str(httpx.URL(self.base).join(answer.headers["location"]))

    def code(self, person: str = "ada@example.com", client_id: str | None = None, **changed) -> tuple[str, str, dict]:
        """(client id, verifier, what came back to the client) of a sign-in."""
        client_id = client_id or self.new_client()
        verifier, challenge = pkce()
        with httpx.Client() as browser:
            back = self.sign_in(browser, self.page(self.authorize(browser, client_id, challenge, **changed)), person)
        assert back and back.startswith(REDIRECT), back
        return client_id, verifier, dict(httpx.URL(back).params)

    def token(self, **form) -> httpx.Response:
        return httpx.post(self.metadata()["token_endpoint"], data={k: v for k, v in form.items() if v is not None})

    def trade(self, client_id: str, verifier: str, code: str, **changed) -> httpx.Response:
        return self.token(
            **{
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": REDIRECT,
                "client_id": client_id,
                "code_verifier": verifier,
                "resource": self.resource,
                **changed,
            }
        )

    def refresh(self, t: Tokens, **changed) -> httpx.Response:
        return self.token(**{"grant_type": "refresh_token", "refresh_token": t.refresh, "client_id": t.client_id, "resource": self.resource, **changed})

    def tokens(self, person: str = "ada@example.com", client_id: str | None = None) -> Tokens:
        client_id, verifier, back = self.code(person, client_id)
        r = self.trade(client_id, verifier, back["code"])
        assert r.status_code == 200, r.text
        return Tokens(client_id, r.json()["access_token"], r.json()["refresh_token"], r.json())

    def rpc(self, method: str, params: dict | None = None, token: str | None = None, **headers) -> httpx.Response:
        params = params or {}
        send = {
            "accept": "application/json, text/event-stream",
            "mcp-protocol-version": PROTOCOL,
            "mcp-method": method,
            **({"mcp-name": params["name"]} if "name" in params else {}),
            **({"authorization": f"Bearer {token}"} if token else {}),
            **headers,
        }
        meta = {
            "io.modelcontextprotocol/protocolVersion": PROTOCOL,
            "io.modelcontextprotocol/clientCapabilities": {},
            "io.modelcontextprotocol/clientInfo": {"name": "conformance", "version": "0"},
        }
        return httpx.post(self.resource, headers=send, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": {**params, "_meta": meta}})

    def call(self, token: str, tool: str, **arguments) -> dict:
        r = self.rpc("tools/call", {"name": tool, "arguments": arguments}, token)
        assert r.status_code == 200, (r.status_code, r.text)
        return body_of(r)["result"]

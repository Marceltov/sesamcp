"""Sign in at the app itself, when the app is its own OAuth authorization server (`login.app`).

The browser goes to the app's own page with the authorization code flow (PKCE S256 and `state`), comes back
to `/login/callback`, and the code is redeemed at the app's token endpoint with the client secret. There is no
ID token: the token endpoint's JSON answer is what `check_identity` gets, and it holds the credential that every
call then carries. The round trip is the same as for an OpenID Connect provider (signin/oidc.py), so the
provider drives both with one path; only what is asked and what comes back differ.

Nothing of the answer is logged; only the grant `check_identity` returns is kept.
"""

import ssl
from dataclasses import dataclass, field
from typing import Literal
from urllib.parse import urlencode

import httpx
import truststore

from sesamcp.signin.oidc import OidcError

# What a grant of an app login keeps beside the credential: the app's refresh token, and when the credential
# ends (seconds since the epoch). Neither is a placeholder's name, so neither reaches the app.
REFRESH, EXPIRES = "@refresh", "@expires"
EARLY = 30  # seconds before its end a credential is renewed


class AppRefused(OidcError):
    """The app answered, and said no: its refresh token is dead, the person has to sign in again."""


@dataclass(frozen=True)
class AppLogin:
    """The app's authorize page and token endpoint. `token_style` is how the token request is sent: a form
    (RFC 6749) or a JSON body (Bambuddy). Register `<base_url>/login/callback` at the app as the redirect URI.
    Without `client_secret` the client is public and relies on PKCE alone."""

    authorize_url: str
    token_url: str
    client_id: str
    client_secret: str | None = field(default=None, repr=False)
    token_style: Literal["json", "form"] = "form"
    scopes: tuple[str, ...] = ()
    name: str = "the app"
    verify_tls: bool = True
    pass_access_token: bool = False  # the whole answer is the claims already


class AppClient:
    """The redirect, the code exchange and a refresh at one app."""

    def __init__(self, login: AppLogin, transport: httpx.AsyncBaseTransport | None = None):
        """TLS is checked against the system's trust store unless the login switches it off; `transport` is for tests."""
        self.login = login
        verify: ssl.SSLContext | bool = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT) if login.verify_tls else False
        self.http = httpx.AsyncClient(verify=verify, transport=transport, timeout=httpx.Timeout(15))

    async def authorize_url(self, *, state: str, nonce: str, challenge: str, redirect_uri: str) -> str:
        """The app's page; `nonce` belongs to OpenID Connect and is not sent."""
        query = {
            "response_type": "code",
            "client_id": self.login.client_id,
            "redirect_uri": redirect_uri,
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        if self.login.scopes:
            query["scope"] = " ".join(self.login.scopes)
        sep = "&" if "?" in self.login.authorize_url else "?"
        return f"{self.login.authorize_url}{sep}{urlencode(query)}"

    async def exchange(self, *, code: str, verifier: str, redirect_uri: str) -> dict:
        """Trade the code from the redirect for the app's token answer; an AppRefused or OidcError says why not."""
        return await self._token(
            {"grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri, "code_verifier": verifier}, "refused the sign-in"
        )

    async def refresh(self, refresh_token: str) -> dict:
        """A new token answer for a refresh token, when the credential is due; an AppRefused or OidcError says why not."""
        return await self._token({"grant_type": "refresh_token", "refresh_token": refresh_token}, "refused the refresh")

    async def claims(self, tokens: dict, nonce: str) -> dict:
        """The token answer is all the app says: who it is and the credential."""
        return tokens

    async def _token(self, data: dict, refused: str) -> dict:
        name = self.login.name
        data = {**data, "client_id": self.login.client_id}
        if self.login.client_secret:
            data["client_secret"] = self.login.client_secret
        body = {"json": data} if self.login.token_style == "json" else {"data": data}
        try:
            r = await self.http.post(self.login.token_url, headers={"Accept": "application/json"}, **body)
        except httpx.HTTPError as e:
            raise OidcError(f"{name} could not be reached ({type(e).__name__}).") from None
        try:
            answer = r.json()
        except ValueError:
            answer = None
        if not r.is_success:
            code = answer.get("error") if isinstance(answer, dict) and isinstance(answer.get("error"), str) else r.status_code
            raise AppRefused(f"{name} {refused} ({code}).")
        if not isinstance(answer, dict):
            raise OidcError(f"{name} answered the sign-in with no JSON object.")
        return answer

    async def aclose(self) -> None:
        """Close the HTTP client, at shutdown."""
        await self.http.aclose()

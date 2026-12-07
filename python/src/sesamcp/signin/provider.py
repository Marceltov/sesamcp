"""OAuth 2.1 authorization server whose login is a form checked by the service behind the MCP server.

FastMCP and the MCP SDK serve discovery, dynamic client registration, /authorize and /token (PKCE) on
top of these methods. This module adds /login (the one page a person sees) and replaces /revoke: the
SDK's handler demands a client_secret, so public clients (claude.ai) could never revoke. Every
code and token maps to a *grant*: whatever `check_login` returned for that login, for example a
service token minted from the submitted password. Tool code reads it from
`get_access_token().claims["grant"]`.

Codes and tokens are bound to the resource the client asked for (RFC 8707): one issued for another
server is refused here. The code redirect names this server in `iss` (RFC 9207).
"""

import asyncio
import base64
import binascii
import hashlib
import hmac
import inspect
import logging
import secrets
import time
import unicodedata
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from urllib.parse import urlsplit

from fastmcp.server.auth import AccessToken, OAuthProvider
from fastmcp.server.auth.auth import ClientRegistrationOptions, RevocationOptions
from key_value.aio.protocols import AsyncKeyValue
from mcp.server.auth.handlers.metadata import MetadataHandler
from mcp.server.auth.provider import (
    AuthorizationCode,
    AuthorizationParams,
    RefreshToken,
    RegistrationError,
    TokenError,
    construct_redirect_uri,
)
from mcp.server.auth.routes import build_metadata, cors_middleware
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response
from starlette.routing import Route

from sesamcp.access import Access
from sesamcp.signin.app import EARLY, EXPIRES, REFRESH, AppClient, AppLogin, AppRefused
from sesamcp.signin.email import PER_INBOX, PER_SENDER, EmailLogin, code_hash, mail_address, new_code, typed_code
from sesamcp.signin.email import TTL as CODE_TTL
from sesamcp.signin.limit import HOPS_HINT, PER_ACCOUNT, PER_ADDRESS, Limit, address, too_few_hops
from sesamcp.signin.oidc import OidcClient, OidcError, OidcLogin, pkce_pair
from sesamcp.signin.pages import LoginField, PageTheme, code_page, dead_end_page, login_page

log = logging.getLogger("sesamcp")

STATIC_CLIENT_ID = "static"

METADATA_PATH = "/.well-known/oauth-authorization-server"


@dataclass(frozen=True)
class LoginClient:
    """The client a login is for, as it registered itself. `client_name` is what the client calls
    itself (falls back to the client id), so treat it as a label, not as proof of identity."""

    client_id: str
    client_name: str
    redirect_uri: str


CheckLogin = Callable[..., Awaitable[dict]]  # (form) or (form, client: LoginClient) -> grant
CheckIdentity = Callable[..., Awaitable[dict | None]]  # (claims) or (claims, client) -> grant (None: link, see link=)
OnRevoke = Callable[[dict], Awaitable[None]]
Renew = Callable[[dict, dict], Awaitable[dict]]  # (grant, the app's refresh answer) -> the grant with the new credential
Remint = Callable[[dict], Awaitable[dict | None]]  # grant -> the grant with its credential made again, None: it can't be
VerifyStatic = Callable[[str], Awaitable[dict | None]]


class LoginRejected(Exception):
    """Raised by `check_login` when the service says no; the message is shown on the login page."""


class LoginOAuthProvider(OAuthProvider):
    """The MCP SDK's OAuth server with sesamcp's sign-in: the login page, an identity provider or a code by email, and tokens that carry the person's grant."""

    def __init__(
        self,
        *,
        base_url: str,
        store: AsyncKeyValue,
        service_name: str,
        fields: Sequence[LoginField],
        check_login: CheckLogin,
        token_prefix: str,
        on_revoke: OnRevoke | None = None,
        verify_static: VerifyStatic | None = None,
        pending_ttl: int = 600,
        code_ttl: int = 300,
        access_ttl: int = 3600,
        refresh_ttl: int = 30 * 24 * 3600,
        failed_login_delay: float = 1.0,
        max_login_attempts: int = 5,
        oidc: OidcLogin | AppLogin | None = None,
        theme: PageTheme | None = None,
        check_identity: CheckIdentity | None = None,
        form_group: str = "Use an API key or password instead",
        link: bool = False,
        access: Access | None = None,
        proxy_hops: int = 1,
        email: EmailLogin | None = None,
        renew: Renew | None = None,
        remint: Remint | None = None,
    ):
        """`check_login` turns the form into a grant, `check_identity` a provider's claims; `token_prefix` marks sesamcp's own tokens.

        The rest are the other ways in, and the limits.
        """
        super().__init__(
            base_url=base_url, client_registration_options=ClientRegistrationOptions(enabled=True), revocation_options=RevocationOptions(enabled=True)
        )
        self.store = store
        self.service_name = service_name
        self.fields = list(fields)
        if oidc and email:
            raise ValueError("pass oidc= or email=, not both")
        if not oidc and not email and not self.fields:
            raise ValueError("a form login needs at least one field (or pass oidc= to sign in at a provider, or email=)")
        if email and email.link and not self.fields:
            raise ValueError("email's link=True needs form fields: the form is how a key is linked once")
        if link and not (oidc and self.fields):
            raise ValueError("link=True needs oidc= and form fields: the form is how a key is linked once")
        if check_identity and not oidc:
            raise ValueError("check_identity needs oidc=: it checks who the provider signed in")
        self.oidc = oidc
        self.email = email
        self.theme = theme
        # The app's own sign-in (login.app) takes the same round trip as a provider's; only the client differs.
        self.oidc_client = AppClient(oidc) if isinstance(oidc, AppLogin) else OidcClient(oidc) if oidc else None
        self.renew = renew
        self.remint = remint
        self._renewing = asyncio.Lock()  # the app may rotate its refresh token: one renewal at a time
        self.check_login = check_login
        # Without fields the provider is the only way in, and check_login checks its claims (as before).
        self.check_identity = check_identity or (None if self.fields else check_login)
        self.form_group = form_group
        self.link = link or bool(email and email.link)
        self.access = access
        self.token_prefix = token_prefix
        self.on_revoke = on_revoke
        self.verify_static = verify_static
        self.pending_ttl, self.code_ttl = pending_ttl, code_ttl
        self.access_ttl, self.refresh_ttl = access_ttl, refresh_ttl
        self.failed_login_delay = failed_login_delay
        self.max_login_attempts = max_login_attempts
        self.proxy_hops = proxy_hops
        self._limit = Limit()
        self._warned = False
        self._mails = Limit()
        self._counting = asyncio.Lock()  # a login's row is read and written as one step
        u = urlsplit(str(self.base_url))
        self._origin, self._https = f"{u.scheme}://{u.netloc}", u.scheme == "https"

    # -- clients and codes ------------------------------------------------------------------

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        """The registered client by its id, or None."""
        data = await self.store.get(client_id, collection="clients")
        return OAuthClientInformationFull.model_validate(data) if data else None

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        """Register a client, refused when its name could disguise itself on the login page or the registration is too large."""
        # The name is shown on the login page, so no control or format characters (a bidi override could disguise it).
        # A registration is a row anyone can make, so it stays small.
        name, uris = client_info.client_name, client_info.redirect_uris or []
        if name and (len(name) > 100 or any(unicodedata.category(c) in ("Cc", "Cf") for c in name)):
            raise RegistrationError("invalid_client_metadata", "client_name: at most 100 printable characters.")
        if len(uris) > 5 or any(len(str(u)) > 512 for u in uris) or len(client_info.model_dump_json()) > 16 * 1024:
            raise RegistrationError("invalid_client_metadata", "This registration is too large.")
        for uri in uris:
            if not _safe_redirect(str(uri)):
                raise RegistrationError("invalid_redirect_uri", "A redirect URI is https, http on this computer (localhost), or an app's own scheme.")
        await self.store.put(client_info.client_id, client_info.model_dump(mode="json"), collection="clients")

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        """Keep the authorization request as a pending login, and send the browser to the login page for it."""
        pending_id = secrets.token_urlsafe(32)
        await self.store.put(
            pending_id, {"client_id": client.client_id, "params": params.model_dump(mode="json"), "attempts": 0}, collection="pending", ttl=self.pending_ttl
        )
        return f"{str(self.base_url).rstrip('/')}/login?id={pending_id}"

    async def load_authorization_code(self, client: OAuthClientInformationFull, authorization_code: str) -> AuthorizationCode | None:
        """The authorization code, when it is this client's."""
        data = await self.store.get(authorization_code, collection="codes")
        if not data or data["code"]["client_id"] != client.client_id:
            return None
        return AuthorizationCode.model_validate(data["code"])

    async def exchange_authorization_code(self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode) -> OAuthToken:
        """Trade an authorization code for tokens, once: of two exchanges at the same moment, one gets them."""
        async with self._counting:  # of two that come at once, one gets tokens
            data = await self.store.get(authorization_code.code, collection="codes")
            if not data:
                raise TokenError("invalid_grant", "Authorization code not found or already used.")
            await self.store.delete(authorization_code.code, collection="codes")
        if not await self._stands(data["grant"]):
            raise TokenError("invalid_grant", "This connection was revoked.")
        return await self._issue(client.client_id, authorization_code.scopes, data["grant"], authorization_code.resource)

    # -- tokens -----------------------------------------------------------------------------

    async def load_refresh_token(self, client: OAuthClientInformationFull, refresh_token: str) -> RefreshToken | None:
        """The refresh token, when it is this client's."""
        data = await self.store.get(refresh_token, collection="refresh")
        if not data or data["client_id"] != client.client_id:
            return None
        return RefreshToken(token=refresh_token, client_id=data["client_id"], scopes=data["scopes"], expires_at=data["expires_at"])

    async def exchange_refresh_token(self, client: OAuthClientInformationFull, refresh_token: RefreshToken, scopes: list[str]) -> OAuthToken:
        """A new token pair for a refresh token that is for this server and whose connection stands; the old pair dies."""
        data = await self.store.get(refresh_token.token, collection="refresh")
        if not data:
            raise TokenError("invalid_grant", "Refresh token not found or already used.")
        if not self._for_us(data.get("resource")):
            # Bound to another server, or to our old URL (base URL changed): make the client log in again.
            raise TokenError("invalid_grant", "Refresh token was issued for another resource.")
        if not await self._stands(data["grant"]):
            raise TokenError("invalid_grant", "This connection was revoked.")
        if not set(scopes) <= set(refresh_token.scopes):
            raise TokenError("invalid_scope", "Requested scopes exceed the original grant.")
        async with self._counting:  # of two that come at once, one gets the new pair
            if not await self.store.get(refresh_token.token, collection="refresh"):
                raise TokenError("invalid_grant", "Refresh token not found or already used.")
            await self._drop(data["access"], refresh_token.token)  # rotate: the old pair dies, the grant lives on
        return await self._issue(client.client_id, scopes or refresh_token.scopes, data["grant"], data.get("resource"))

    async def load_access_token(self, token: str) -> AccessToken | None:
        """The access token with the person's grant, when it is for this server, its connection stands, and a grant due for renewal could be renewed."""
        data = await self.store.get(token, collection="access")
        if not data or not self._for_us(data.get("resource")) or not await self._stands(data["grant"]):
            return None
        grant = data["grant"]
        if _due(grant) and (grant := await self._renewed(token)) is None:
            return None
        return AccessToken(
            token=token,
            client_id=data["client_id"],
            scopes=data["scopes"],
            expires_at=data["expires_at"],
            resource=data.get("resource"),
            claims={"grant": grant},
        )

    async def _renewed(self, token: str) -> dict | None:
        """The grant with the app's credential renewed (login.app), or None. A refusal of the app ends the
        pair, so the client's refresh fails and the person signs in again; an app that could not be reached
        leaves it, and the next call tries again."""
        async with self._renewing:
            data = await self.store.get(token, collection="access")
            if not data:
                return None
            grant = data["grant"]
            if not _due(grant):
                return grant  # another call renewed it meanwhile
            if self.remint:  # login.oidc.credential.renew: made again before it ends
                try:
                    new = await self.remint(grant)
                except LoginRejected as e:
                    log.warning("the credential could not be made again: %s", e)
                    new = None
                except Exception:
                    log.exception("making the credential again failed")
                    new = None
                if new is None:
                    return grant  # used as it is: the app decides, and a refusal makes it again
                await self._regrant(token, data, new)
                return new
            new = None
            if self.renew and isinstance(self.oidc_client, AppClient) and grant.get(REFRESH):
                try:
                    new = await self.renew(grant, await self.oidc_client.refresh(grant[REFRESH]))
                except AppRefused as e:
                    log.warning("the app's credential could not be renewed: %s", e)
                except OidcError as e:
                    log.warning("the app's credential could not be renewed: %s", e)
                    return None
                except LoginRejected as e:
                    log.warning("the app's refresh answer is no use: %s", e)
                except Exception:
                    log.exception("renewing the app's credential failed")
                    return None
            if new is None:
                await self._drop(token, data["refresh"])
                return None
            await self._regrant(token, data, new)
            return new

    async def reissue(self, token: str, refused: dict) -> dict | None:
        """The grant of an access token with its credential made again, after the app refused the one in `refused`
        (login.oidc.credential.renew); None when it can't be, and then nothing changes: the call fails as it did, and
        the person signs in again. Two calls refused at once make it once."""
        if not self.remint:
            return None
        async with self._renewing:
            data = await self.store.get(token, collection="access")
            if not data:
                return None
            if data["grant"] != refused:
                return data["grant"]  # another call made it again meanwhile
            try:
                new = await self.remint(data["grant"])
            except LoginRejected as e:
                log.warning("the credential could not be made again: %s", e)
                return None
            except Exception:
                log.exception("making the credential again failed")
                return None
            if new is not None:
                await self._regrant(token, data, new)
            return new

    async def _regrant(self, token: str, data: dict, grant: dict) -> None:
        """The pair of an access token keeps `grant` from now on: its refresh token gives it to the next pair."""
        now = int(time.time())
        await self.store.put(token, {**data, "grant": grant}, collection="access", ttl=max(1, data["expires_at"] - now))
        pair = await self.store.get(data["refresh"], collection="refresh")
        if pair:
            await self.store.put(data["refresh"], {**pair, "grant": grant}, collection="refresh", ttl=max(1, pair["expires_at"] - now))

    async def verify_token(self, token: str) -> AccessToken | None:
        """Our own token, or a raw credential `verify_static` accepts; never a stale token of ours passed on as a credential."""
        if token.startswith(self.token_prefix):
            # Ours, or a stale one of ours: never hand it to verify_static as a service credential.
            return await self.load_access_token(token)
        if self.verify_static is None:
            return None
        try:
            grant = await self.verify_static(token)
        except Exception:
            log.exception("verify_static failed")
            return None
        return AccessToken(token=token, client_id=STATIC_CLIENT_ID, scopes=[], claims={"grant": grant}) if grant is not None else None

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        """Drop the token and its pair, and call `on_revoke` with the grant unless it holds a linked key."""
        if isinstance(token, RefreshToken):
            data = await self.store.get(token.token, collection="refresh")
            pair = (data["access"], token.token) if data else None
        else:
            data = await self.store.get(token.token, collection="access")
            pair = (token.token, data["refresh"]) if data else None
        if not pair:
            return
        await self._drop(*pair)
        if self.on_revoke and not data["grant"].get("linked"):  # a linked key is the next sign-in's
            try:
                await self.on_revoke(data["grant"])
            except Exception:  # the pair is gone already; a failed clean-up only leaves a stray credential
                log.exception("on_revoke failed")

    # -- the login page ---------------------------------------------------------------------

    def get_routes(self, mcp_path: str | None = None) -> list[Route]:
        """The SDK's OAuth routes, with the metadata and /revoke made sesamcp's own, and the login page's routes."""
        routes = []
        for r in super().get_routes(mcp_path):
            path = getattr(r, "path", None)
            if path == METADATA_PATH:
                routes.append(self._metadata_route(r))
            elif path != "/revoke":
                routes.append(r)
        extra = [Route("/login/callback", self._callback, methods=["GET"])] if self.oidc else []
        if self.email:
            extra.append(Route("/login/code", self._code, methods=["POST"]))
        if self.link:
            extra.append(Route("/login/link", self._link, methods=["POST"]))
        return [*routes, Route("/login", self._login, methods=["GET", "POST"]), *extra, Route("/revoke", self._revoke, methods=["POST"])]

    def _metadata_route(self, route: Route) -> Route:
        """FastMCP's metadata, plus the RFC 9207 flag: /login sends `iss`, and a server that does has to
        say so. The SDK bakes the document into the handler, so it is rebuilt the way FastMCP builds it."""
        metadata = build_metadata(
            self.base_url,
            self.service_documentation_url,
            self.client_registration_options or ClientRegistrationOptions(),
            self.revocation_options or RevocationOptions(),
        )
        metadata.issuer = self.issuer_url
        metadata.authorization_response_iss_parameter_supported = True
        # Public clients (claude.ai) are the rule here, and the SDK's lists leave them out.
        metadata.token_endpoint_auth_methods_supported = ["none", "client_secret_post", "client_secret_basic"]
        metadata.revocation_endpoint_auth_methods_supported = ["none", "client_secret_post", "client_secret_basic"]
        return Route(
            route.path,
            endpoint=cors_middleware(MetadataHandler(metadata).handle, ["GET", "OPTIONS"]),
            methods=route.methods or ["GET", "OPTIONS"],
            name=route.name,
            include_in_schema=route.include_in_schema,
        )

    async def _revoke(self, request: Request) -> Response:
        """RFC 7009 for public and confidential clients. A token that isn't the caller's is left alone, and
        the answer is 200 either way, so the endpoint reveals nothing about other clients' tokens."""
        form = await request.form()
        client_id, secret = form.get("client_id"), form.get("client_secret")
        basic = request.headers.get("authorization", "")
        if basic.lower().startswith("basic "):
            try:
                client_id, _, secret = base64.b64decode(basic[6:]).decode().partition(":")
            except (binascii.Error, UnicodeDecodeError):
                return JSONResponse({"error": "invalid_client"}, status_code=401)
        client = await self.get_client(client_id) if isinstance(client_id, str) and client_id else None
        if client is None:
            return JSONResponse({"error": "invalid_client"}, status_code=401)
        if client.token_endpoint_auth_method != "none" and not (
            isinstance(secret, str) and client.client_secret and hmac.compare_digest(secret.encode(), client.client_secret.encode())
        ):
            return JSONResponse({"error": "invalid_client"}, status_code=401)
        token = form.get("token")
        if isinstance(token, str) and token:
            for collection in ("refresh", "access"):
                data = await self.store.get(token, collection=collection)
                if data and data["client_id"] == client.client_id:
                    found = (
                        RefreshToken(token=token, client_id=client.client_id, scopes=data["scopes"])
                        if collection == "refresh"
                        else AccessToken(token=token, client_id=client.client_id, scopes=data["scopes"])
                    )
                    await self.revoke_token(found)
                    break
        return Response(status_code=200)

    def _dead_end(self, heading: str, what: str, status: int, *, interrupted: bool = True) -> Response:
        return dead_end_page(self.service_name, heading, what, status, interrupted=interrupted, theme=self.theme)

    def _expired(self) -> Response:
        return self._dead_end(
            "Login link expired or already used",
            f"Login links work once, for {self.pending_ttl // 60} minutes, and end after {self.max_login_attempts} failed attempts.",
            400,
        )

    def _already_done(self) -> Response:
        # A browser re-submitted a login that already succeeded (seen with claude.ai's connector flow).
        return self._dead_end(
            "Login already completed",
            "Your login was accepted a moment ago and the browser sent the form a second "
            "time. If your app now shows the connector without tools, it dropped that "
            "finished login.",
            200,
        )

    def _elsewhere(self) -> Response:
        return self._dead_end(
            "Sign-in started in another browser",
            "A sign-in can only be finished in the browser that started it. Go back to your app and start the login again.",
            400,
            interrupted=False,
        )

    def _foreign(self, request: Request) -> Response | None:
        """The answer to a form another site sent, or None. A browser says where a form comes from; what says
        nothing is no browser, and has no person's cookies to misuse."""
        site, origin = request.headers.get("sec-fetch-site"), request.headers.get("origin")
        if site in ("same-origin", "none") if site else origin in (None, self._origin):
            return None
        return self._dead_end(
            "Login not sent from this page", "Another site sent this login. Go back to your app and start the login again.", 403, interrupted=False
        )

    # A round at the provider belongs to the browser that started it: a cookie of that round, whose hash waits in
    # the store. Without it, whoever is handed the provider's address would sign in for the one who started it.

    def _cookie(self, state: str) -> str:
        return f"{'__Host-' if self._https else ''}sesamcp-{hashlib.sha256(state.encode()).hexdigest()[:16]}"

    def _same_browser(self, request: Request, data: dict) -> bool:
        value = request.cookies.get(data.get("cookie", ""), "")
        return hmac.compare_digest(_digest(value), data.get("browser", ""))

    def _bind(self, response: Response, cookie: str, value: str) -> Response:
        response.set_cookie(cookie, value, max_age=self.pending_ttl, path="/", secure=self._https, httponly=True, samesite="lax")
        return response

    def _address(self, request: Request) -> str | None:
        peer, forwarded = request.client.host if request.client else None, request.headers.getlist("x-forwarded-for")
        if not self._warned and too_few_hops(peer, forwarded, self.proxy_hops):
            self._warned = True
            log.warning(HOPS_HINT)
        return address(peer, forwarded, self.proxy_hops)

    def _keys(self, request: Request, values: dict) -> dict[str, int]:
        """Whom a try counts against: the address it came from, and the account it names."""
        keys = {}
        if who := self._address(request):
            keys[f"address {who}"] = PER_ADDRESS
        named = [values[f.name].strip().lower() for f in self.fields if f.type != "password"]
        if any(named):
            keys[f"account {_digest(chr(0).join(named))}"] = PER_ACCOUNT
        return keys

    def _too_many(self, wait: int, page: Response) -> Response:
        page.headers["Retry-After"] = str(wait)
        return page

    async def _attempt(self, key: str, collection: str) -> bool:
        """Counts an attempt before it is checked, so that attempts sent at once can't exceed the limit."""
        async with self._counting:
            data = await self.store.get(key, collection=collection)
            if not data or data.get("done") or data["attempts"] >= self.max_login_attempts:
                return False
            await self.store.put(key, {**data, "attempts": data["attempts"] + 1}, collection=collection, ttl=self.pending_ttl)
            return True

    async def _uncount(self, key: str, collection: str) -> None:
        """The service could not be asked: that was no attempt."""
        async with self._counting:
            data = await self.store.get(key, collection=collection)
            if data and not data.get("done"):
                await self.store.put(key, {**data, "attempts": max(0, data["attempts"] - 1)}, collection=collection, ttl=self.pending_ttl)

    async def _context(self, pending_id: str, pending: dict):
        """Who the pending login is for, and the page that shows it."""
        params = AuthorizationParams.model_validate(pending["params"])
        client = await self.get_client(pending["client_id"])
        redirect = str(params.redirect_uri)
        who = LoginClient(client_id=pending["client_id"], client_name=(client.client_name if client else None) or pending["client_id"], redirect_uri=redirect)

        def page(error: str = "", status: int = 200) -> Response:
            return login_page(
                service_name=self.service_name,
                fields=self.fields,
                pending_id=pending_id,
                client_name=who.client_name,
                redirect_host=_host(redirect),
                error=error,
                status=status,
                oidc_name=self.oidc.name if self.oidc else None,
                theme=self.theme,
                form_group=self.form_group,
                oidc_extra=RELINK_BOX if self.link else "",
                email=self.email is not None,
            )

        return params, who, page

    async def _check(self, values: dict, who: LoginClient) -> dict:
        return await self._call(self.check_login, values, who)

    async def _call(self, fn: Callable, values: dict, who: LoginClient):
        return await (fn(values, who) if _takes_two_arguments(fn) else fn(values))

    async def _login(self, request: Request) -> Response:
        if request.method == "POST" and (foreign := self._foreign(request)):
            return foreign
        form = await request.form() if request.method == "POST" else request.query_params
        pending_id = form.get("id", "")
        pending = await self.store.get(pending_id, collection="pending") if isinstance(pending_id, str) and pending_id else None
        if not pending:
            return self._expired()
        if pending.get("done"):
            return self._already_done()
        if pending["attempts"] >= self.max_login_attempts:
            return self._expired()
        params, who, page = await self._context(pending_id, pending)

        if request.method == "GET":
            return page()

        if self.oidc_client and (not self.fields or form.get("way") == "oidc"):
            return await self._to_provider(pending_id, page, relink=form.get("relink") == "1")

        if self.email and (not self.fields or form.get("way") == "email"):
            to = mail_address(typed) if isinstance(typed := form.get("email", ""), str) else None
            if not to:
                return page("That is no email address.", 400)
            return await self._send_code(request, pending_id, to, form.get("relink") == "1", page)

        # Only declared fields, only text: a missing field is "", an uploaded file is dropped.
        values = {f.name: v if isinstance(v := form.get(f.name, ""), str) else "" for f in self.fields}
        keys = self._keys(request, values)
        tried = self._limit.reserve(keys)
        if isinstance(tried, int):
            return self._too_many(tried, page(_wait(tried), 429))
        if not await self._attempt(pending_id, "pending"):
            self._limit.give_back(keys, tried)
            return self._expired()
        try:
            grant = await self._check(values, who)
            self._limit.give_back(keys, tried)
        except LoginRejected as rejected:
            await asyncio.sleep(self.failed_login_delay)
            return page(str(rejected), 401)
        except Exception:
            self._limit.give_back(keys, tried)
            await self._uncount(pending_id, "pending")
            log.exception("check_login failed")  # never log the form
            return page(f"Could not reach {self.service_name}.", 502)
        return await self._complete(pending_id, params, grant)

    def _callback_url(self) -> str:
        return f"{str(self.base_url).rstrip('/')}/login/callback"

    async def _to_provider(self, pending_id: str, page, relink: bool = False) -> Response:
        """Send the browser to the provider. The state, PKCE verifier and nonce wait in the store, once."""
        state, nonce = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        verifier, challenge = pkce_pair()
        try:
            url = await self.oidc_client.authorize_url(state=state, nonce=nonce, challenge=challenge, redirect_uri=self._callback_url())
        except OidcError as e:
            return page(str(e), 502)
        cookie, value = self._cookie(state), secrets.token_urlsafe(32)
        await self.store.put(
            state,
            {"pending_id": pending_id, "verifier": verifier, "nonce": nonce, "relink": relink, "cookie": cookie, "browser": _digest(value)},
            collection="oidc",
            ttl=self.pending_ttl,
        )
        return self._bind(RedirectResponse(url, status_code=303), cookie, value)

    # -- a code by email ------------------------------------------------------------------------

    async def _send_code(self, request: Request, pending_id: str, to: str, relink: bool, page) -> Response:
        """A round of its own: a code for this browser. For an address that may not sign in everything is the same but the mail."""
        keys = {f"inbox {_digest(to)}": PER_INBOX}
        if who := self._address(request):
            keys[f"sender {who}"] = PER_SENDER
        tried = self._mails.reserve(keys)
        if isinstance(tried, int):
            return self._too_many(tried, page(_wait(tried, "codes"), 429))
        round_id, code, value = secrets.token_urlsafe(32), new_code(), secrets.token_urlsafe(32)
        cookie, allowed = self._cookie(round_id), self.email.allows(to)
        data = {
            "pending_id": pending_id,
            "email": to,
            "relink": relink,
            "attempts": 0,
            "until": time.time() + CODE_TTL,
            "code": code_hash(round_id, code) if allowed else "",
            "cookie": cookie,
            "browser": _digest(value),
        }
        await self.store.put(round_id, data, collection="mailed", ttl=CODE_TTL)
        pending = await self.store.get(pending_id, collection="pending")
        if not pending or pending.get("done"):
            return self._expired()
        _, who, _ = await self._context(pending_id, pending)
        if allowed:
            self.email.post(to, code, who.client_name)
        return self._bind(self._code_page(round_id, to, who), cookie, value)

    def _code_page(self, round_id: str, to: str, who: LoginClient, error: str = "", status: int = 200) -> Response:
        return code_page(
            service_name=self.service_name,
            round_id=round_id,
            address=to,
            client_name=who.client_name,
            redirect_host=_host(who.redirect_uri),
            error=error,
            status=status,
            theme=self.theme,
        )

    async def _code(self, request: Request) -> Response:
        """The code from the mail, in the browser that asked for it; or the wish for a new one."""
        if foreign := self._foreign(request):
            return foreign
        form = await request.form()
        round_id = form.get("id", "")
        data = await self.store.get(round_id, collection="mailed") if isinstance(round_id, str) and round_id else None
        if not data or data["until"] < time.time() or data["attempts"] >= self.max_login_attempts:
            return self._expired()
        if not self._same_browser(request, data):
            return self._elsewhere()
        pending = await self.store.get(data["pending_id"], collection="pending")
        if not pending or pending.get("attempts", 0) >= self.max_login_attempts:
            return self._expired()
        if pending.get("done"):
            return self._already_done()
        to = data["email"]
        params, who, _ = await self._context(data["pending_id"], pending)

        def page(error: str = "", status: int = 200) -> Response:
            return self._code_page(round_id, to, who, error, status)

        if form.get("way") == "again":
            answer = await self._send_code(request, data["pending_id"], to, data["relink"], page)
            if answer.status_code == 200:
                async with self._counting:
                    await self.store.delete(round_id, collection="mailed")
            return answer
        keys = {f"account {_digest(f'email{chr(0)}{to}')}": PER_ACCOUNT}
        if sender := self._address(request):
            keys[f"address {sender}"] = PER_ADDRESS
        tried = self._limit.reserve(keys)
        if isinstance(tried, int):
            return self._too_many(tried, page(_wait(tried), 429))
        if not await self._attempt(round_id, "mailed"):
            self._limit.give_back(keys, tried)
            return self._expired()
        typed = form.get("code", "")
        if not hmac.compare_digest(code_hash(round_id, typed_code(typed if isinstance(typed, str) else "")), data["code"]):
            await asyncio.sleep(self.failed_login_delay)
            return page("This code is wrong.", 401)
        self._limit.give_back(keys, tried)
        async with self._counting:  # of two that were right at once, one goes on
            if not await self.store.get(round_id, collection="mailed"):
                return self._already_done()
            await self.store.delete(round_id, collection="mailed")
        if not self.link:
            return await self._complete(data["pending_id"], params, {"email": to})
        return await self._linked_or_form(data, link_key("email", to), to, pending_id=data["pending_id"])

    async def _callback(self, request: Request) -> Response:
        """The provider sends the browser back here. The state works once (V2); then the code is traded,
        the ID token checked, and its claims go to `check_login`."""
        q = request.query_params
        state = q.get("state", "")
        data = await self.store.get(state, collection="oidc") if state else None
        if data:
            if not self._same_browser(request, data):
                return self._elsewhere()  # before the state is used up: the browser that started it may still come
            async with self._counting:
                data = await self.store.get(state, collection="oidc")
                await self.store.delete(state, collection="oidc")
        pending = await self.store.get(data["pending_id"], collection="pending") if data else None
        if not data or not pending or pending.get("attempts", 0) >= self.max_login_attempts:
            return self._expired()
        if pending.get("done"):
            return self._already_done()
        name = self.oidc.name
        if error := q.get("error"):
            return self._dead_end(
                f"Sign-in at {name} not completed", f'{name} answered "{error}". Go back to your app and start the login again.', 400, interrupted=False
            )
        params, who, page = await self._context(data["pending_id"], pending)
        try:
            tokens = await self.oidc_client.exchange(code=q.get("code", ""), verifier=data["verifier"], redirect_uri=self._callback_url())
            claims = await self.oidc_client.claims(tokens, data["nonce"])
            if self.oidc.pass_access_token:
                if not isinstance(tokens.get("access_token"), str):
                    raise OidcError(f"{name} sent no access token.")
                claims = {**claims, "access_token": tokens["access_token"]}
        except OidcError as e:
            log.warning("sign-in at the provider failed: %s", e)
            return self._dead_end(f"Sign-in at {name} failed", f"{e} Go back to your app and start the login again.", 400, interrupted=False)
        try:
            grant = await self._call(self.check_identity, claims, who)
        except LoginRejected as rejected:
            await asyncio.sleep(self.failed_login_delay)
            return page(str(rejected), 403)
        except Exception:
            log.exception("check_login failed")  # never log the claims
            return page(f"Could not reach {self.service_name}.", 502)
        if grant is None:
            return await self._linked_or_ask(data, claims, page)
        return await self._complete(data["pending_id"], params, grant)

    # -- link once ------------------------------------------------------------------------------

    async def _linked_or_ask(self, data: dict, claims: dict, page) -> Response:
        """The provider knows who this is, the app has no credential for it: use the key linked to this
        identity, or ask for it once (the form's fields, checked by check_login)."""
        name = self.oidc.name
        sub = claims.get("sub")
        if not self.link or not isinstance(sub, str) or not sub:
            what = "sent no account id (sub)" if self.link else f"gave no {self.service_name} login"
            return self._dead_end(f"Sign-in at {name} not enough", f"{name} {what} for this account.", 403, interrupted=False)
        user = claims.get("preferred_username") or claims.get("email") or sub
        return await self._linked_or_form(data, link_key(self.oidc.issuer, sub), str(user), pending_id=data["pending_id"])

    async def _linked_or_form(self, data: dict, key: str, user: str, *, pending_id: str) -> Response:
        if not data.get("relink"):
            linked = await self.store.get(key, collection="links")
            if linked:
                pending = await self.store.get(pending_id, collection="pending")
                if not pending or pending.get("done"):
                    return self._already_done()
                params = AuthorizationParams.model_validate(pending["params"])
                return await self._complete(pending_id, params, linked["grant"])
        linking_id = secrets.token_urlsafe(32)
        await self.store.put(
            linking_id,
            {"pending_id": pending_id, "key": key, "user": user, "attempts": 0, "cookie": data["cookie"], "browser": data["browser"]},
            collection="linking",
            ttl=self.pending_ttl,
        )
        return await self._link_page(linking_id, pending_id, user)

    async def _link_page(self, linking_id: str, pending_id: str, user: str, error: str = "", status: int = 200) -> Response:
        pending = await self.store.get(pending_id, collection="pending")
        if not pending or pending.get("done"):
            return self._expired()
        params, who, _ = await self._context(pending_id, pending)
        return login_page(
            service_name=self.service_name,
            fields=self.fields,
            pending_id=linking_id,
            client_name=who.client_name,
            redirect_host=_host(str(params.redirect_uri)),
            error=error,
            status=status,
            theme=self.theme,
            action="/login/link",
            note=f"Signed in as {user}. Link your {self.service_name} login once: from then on, a code by email is enough."
            if self.email
            else f"Signed in at {self.oidc.name} as {user}. Link your {self.service_name} login once: from then on, signing in at {self.oidc.name} is enough.",
        )

    async def _link(self, request: Request) -> Response:
        if foreign := self._foreign(request):
            return foreign
        form = await request.form()
        linking_id = form.get("id", "")
        data = await self.store.get(linking_id, collection="linking") if isinstance(linking_id, str) and linking_id else None
        pending = await self.store.get(data["pending_id"], collection="pending") if data else None
        if not data or not pending or pending.get("attempts", 0) >= self.max_login_attempts:
            return self._expired()
        if not self._same_browser(request, data):
            return self._elsewhere()
        if pending.get("done"):
            return self._already_done()
        params, who, _ = await self._context(data["pending_id"], pending)
        values = {f.name: v if isinstance(v := form.get(f.name, ""), str) else "" for f in self.fields}
        keys = self._keys(request, values)
        tried = self._limit.reserve(keys)
        if isinstance(tried, int):
            return self._too_many(tried, await self._link_page(linking_id, data["pending_id"], data["user"], _wait(tried), 429))
        if not await self._attempt(linking_id, "linking"):
            self._limit.give_back(keys, tried)
            return self._expired()
        try:
            grant = await self._check(values, who)
            self._limit.give_back(keys, tried)
        except LoginRejected as rejected:
            await asyncio.sleep(self.failed_login_delay)
            return await self._link_page(linking_id, data["pending_id"], data["user"], str(rejected), 401)
        except Exception:
            self._limit.give_back(keys, tried)
            await self._uncount(linking_id, "linking")
            log.exception("check_login failed")  # never log the form
            return await self._link_page(linking_id, data["pending_id"], data["user"], f"Could not reach {self.service_name}.", 502)
        async with self._counting:
            if not await self.store.get(linking_id, collection="linking"):
                return self._already_done()
            await self.store.delete(linking_id, collection="linking")
        grant = {**grant, "linked": True}
        await self.store.put(data["key"], {"grant": grant}, collection="links")
        return await self._complete(data["pending_id"], params, grant)

    async def unlink(self, issuer: str, sub: str) -> None:
        """Forget the key linked to this identity: the next sign-in asks for one again."""
        await self.store.delete(link_key(issuer, sub), collection="links")

    async def _complete(self, pending_id: str, params: AuthorizationParams, grant: dict) -> Response:
        """A login was accepted: one code for the client, and the pending login marked done."""
        async with self._counting:  # of two that were right at once, one gets a code
            pending = await self.store.get(pending_id, collection="pending")
            if not pending or pending.get("done"):
                return self._already_done()
            # Keep a short-lived marker instead of deleting, so a replayed form gets an honest answer.
            await self.store.put(pending_id, {"done": True}, collection="pending", ttl=self.pending_ttl)
        redirect = str(params.redirect_uri)
        if self.access:
            client = await self.get_client(pending["client_id"])
            name = (client.client_name if client else None) or pending["client_id"]
            grant = await self.access.connect(grant, pending["client_id"], name)
        code = AuthorizationCode(
            code=self.token_prefix + secrets.token_urlsafe(32),
            client_id=pending["client_id"],
            scopes=params.scopes or [],
            expires_at=time.time() + self.code_ttl,
            code_challenge=params.code_challenge,
            redirect_uri=params.redirect_uri,
            redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
            resource=params.resource,
        )
        await self.store.put(code.code, {"code": code.model_dump(mode="json"), "grant": grant}, collection="codes", ttl=self.code_ttl)
        # RFC 9207: clients compare `iss` byte for byte with the metadata's `issuer`, so send exactly that.
        return RedirectResponse(construct_redirect_uri(redirect, code=code.code, state=params.state, iss=str(self.issuer_url)), status_code=302)

    # -- helpers ----------------------------------------------------------------------------

    async def _stands(self, grant: dict) -> bool:
        return self.access is None or await self.access.stands(grant)

    def _for_us(self, resource: str | None) -> bool:
        """RFC 8707 audience check: the base URL or the MCP endpoint. Clients that sent no resource pass."""
        if not resource:
            return True
        ours = {str(u).rstrip("/") for u in (self.base_url, self._resource_url) if u}
        return resource.rstrip("/") in ours

    async def _issue(self, client_id: str, scopes: list[str], grant: dict, resource: str | None) -> OAuthToken:
        access = self.token_prefix + secrets.token_urlsafe(32)
        refresh = self.token_prefix + secrets.token_urlsafe(32)
        now = int(time.time())
        common = {"client_id": client_id, "scopes": scopes, "grant": grant, "resource": resource}
        await self.store.put(access, {**common, "refresh": refresh, "expires_at": now + self.access_ttl}, collection="access", ttl=self.access_ttl)
        await self.store.put(refresh, {**common, "access": access, "expires_at": now + self.refresh_ttl}, collection="refresh", ttl=self.refresh_ttl)
        return OAuthToken(access_token=access, token_type="Bearer", expires_in=self.access_ttl, refresh_token=refresh, scope=" ".join(scopes) or None)

    async def _drop(self, access: str, refresh: str) -> None:
        await self.store.delete(access, collection="access")
        await self.store.delete(refresh, collection="refresh")


RELINK_BOX = '<label class="relink"><input type="checkbox" name="relink" value="1"> Link a different key</label>'


def _due(grant: dict) -> bool:
    """Whether the app's credential in a grant ends (or ended) now (login.app with `expires_in`)."""
    try:
        return EXPIRES in grant and float(grant[EXPIRES]) - EARLY <= time.time()
    except (TypeError, ValueError):
        return True


def link_key(issuer: str, sub: str) -> str:
    """Where the key linked to an identity is stored: the provider's issuer and the person's `sub`, hashed."""
    return hashlib.sha256(f"{issuer}\n{sub}".encode()).hexdigest()


def _wait(seconds: int, what: str = "failed logins") -> str:
    minutes = -(-seconds // 60)
    return f"Too many {what}. Try again in {minutes} minute{'s' if minutes > 1 else ''}."


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


LOOPBACK = ("localhost", "127.0.0.1", "::1")
SCRIPTING_SCHEMES = ("javascript", "data", "vbscript", "file", "blob", "about")


def _safe_redirect(uri: str) -> bool:
    """Where a code may go: https, this computer, or an installed app's own scheme; never something a browser would run."""
    u = urlsplit(uri)
    if u.scheme == "http":
        return u.hostname in LOOPBACK
    return bool(u.scheme) and u.scheme not in SCRIPTING_SCHEMES


def _host(url: str) -> str:
    """Where a redirect really goes: host and port, never the userinfo, which can pose as a host
    (`https://claude.ai@evil.example/` goes to evil.example)."""
    u = urlsplit(url)
    if not u.hostname:
        return url
    return f"{u.hostname}:{u.port}" if u.port else u.hostname


def _takes_two_arguments(fn: Callable) -> bool:
    """Whether `check_login` wants the client as well as the form. One-argument callbacks (v0.1) still work."""
    try:
        params = inspect.signature(fn).parameters.values()
    except (TypeError, ValueError):
        return False
    positional = [p for p in params if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)]
    return len(positional) >= 2 or any(p.kind is p.VAR_POSITIONAL for p in params)

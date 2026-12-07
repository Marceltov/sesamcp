"""How a login is checked, from the config, and the provider that asks for it.

The form (at most one check):
- users: the form is checked against a fixed list of argon2id hashes; the grant is {"user": name}.
- upstream: the form's values, rendered into the upstream headers, are tried with one initialize request.
- exchange: the form is sent to a login URL, and a field of the JSON answer becomes a variable.
- verify: the form's values fill one request (e.g. GET /api/me with the key); a 2xx accepts them.

And, beside it or alone:
- oidc: the person signs in at an OpenID Connect provider (mcp-login-oauth does the round trip and checks
  the ID token); the proxy lets them in when their name or one of their groups is allowed. With
  `credential`, the provider's access token then buys the upstream's credential (one request, e.g. an app
  token of the service), which the grant keeps; the access token itself is used once and dropped. With
  `link`, the provider says who it is and the person links their key through the form, once. With
  `credential.renew` (a request without the access token), the credential is made again when the app refuses it.
- app: the app is its own authorization server. The person signs in on the app's own page (authorization code
  with PKCE, signin/app.py), SesaMCP redeems the code at the app's token endpoint with its client secret, and
  `take` names where the answer holds who it is and the credential every call carries. An answer without the
  credential refuses the login. A refresh token and `expires_in` in the answer keep the credential fresh.
- email: the person types a code sent to their address (signin/email.py); the grant is {"email": address}, or with
  `link` the key they link once.

Passwords and tokens from the form are never logged.
"""

import asyncio
import contextlib
import hmac
import logging
import re
import secrets
import time
from collections.abc import Awaitable, Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import date
from pathlib import Path

import httpx
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from sesamcp.config import Config, Exchange, HttpRequest, ServiceConfig, Verify, form_ways, grant_names, parse_users
from sesamcp.credentials import Ambiguous, compute_vars, headers_for, pick, placeholders, render, render_json, take
from sesamcp.signin import EmailLogin, LoginClient, LoginOAuthProvider, LoginRejected, OidcLogin, build_store
from sesamcp.signin.app import EXPIRES, REFRESH, AppLogin
from sesamcp.signin.email import parse_smtp

MAX_CLIENT_NAME = 64  # a client names itself; apps limit what a key may be called
TOKEN_PREFIX, STORE_SALT = "sesamcp_", "sesamcp-oauth"

log = logging.getLogger("sesamcp")

_HASHER = PasswordHasher()
# A check takes a moment and 64 MiB: not on the event loop, and few at a time.
_VERIFIERS = ThreadPoolExecutor(max_workers=2, thread_name_prefix="sesamcp-password")
# Checked for an unknown user name, so it takes as long as a wrong password and doesn't reveal names.
_DUMMY_HASH = _HASHER.hash("not a password anyone has")
WRONG_USER_OR_PASSWORD = "Wrong user name or password."

INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 0,
    "method": "initialize",
    "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "sesamcp", "version": "login-check"}},
}


def hash_password(password: str) -> str:
    """The argon2id hash of a password, as `users:` in the config takes it."""
    return _HASHER.hash(password)


@dataclass(frozen=True)
class LoginHooks:
    """How a sign-in is checked and kept, as the config's `login` says: what the sign-in pages and the token checks call."""

    check_login: Callable[[dict], Awaitable[dict]]  # the form; the identity check when there is no form
    check_identity: Callable[[dict], Awaitable[dict | None]] | None  # the provider's claims; None: no provider
    on_revoke: Callable[[dict], Awaitable[None]] | None
    verify_static: Callable[[str], Awaitable[dict | None]] | None
    link: bool = False
    renew: Callable[[dict, dict], Awaitable[dict]] | None = None  # login.app: the grant after a refresh
    remint: Callable[[dict], Awaitable[dict | None]] | None = None  # oidc.credential.renew: the credential made again


def grant_variables(proxy: ServiceConfig) -> set[str]:
    """What a grant keeps: only the names the upstream headers, vars and revoke use (plus the user name)."""
    used = placeholders(proxy.upstream_headers) | placeholders(proxy.vars)
    if proxy.revoke:
        used |= placeholders(proxy.revoke.model_dump())
    keep = used & grant_names(proxy)
    # a linked grant keeps what the form check keeps
    names_from_form = used & set().union(*form_ways(proxy))
    keep |= names_from_form if proxy.login.form_kind else set()
    if proxy.login.email and not proxy.login.email.link:
        keep |= {"email"}
    return keep | {"user"} if proxy.login.form_kind == "users" or proxy.login.oidc or proxy.login.app else keep


ACCOUNT = "@account"  # no placeholder's name


def _account(key: str, names: list[str]) -> dict[str, str]:
    """Who signed in, where each sign-in gets a key of its own: a hash only this deployment can make, so their sign-ins count as one person's."""
    names = [n.strip().lower() for n in names]
    return {ACCOUNT: hmac.digest(key.encode(), ("account\0" + "\0".join(names)).encode(), "sha256").hex()} if key and any(names) else {}


def form_values(proxy: ServiceConfig, form: dict) -> dict[str, str]:
    """The form's values by field; text fields are trimmed (a pasted code), passwords never are."""
    return {f.name: (v.strip() if (f.type != "password" if f.trim is None else f.trim) else v) for f in proxy.fields for v in [form.get(f.name, "")]}


def _said(proxy: ServiceConfig, r: httpx.Response, paths: list[str]) -> str | None:
    """The app's own words for a refusal."""
    for path in paths:
        try:
            text = pick(r.json(), path)
        except (ValueError, KeyError):
            continue
        if isinstance(text, list) and all(isinstance(t, str) for t in text):
            text = " ".join(text)
        if isinstance(text, str) and text.strip():
            return f"{proxy.service_name}: {text.strip()[:300]}"
    return None


def _refusal(proxy: ServiceConfig, r: httpx.Response, field: str | None, reason: list[str]) -> str:
    code = None
    if field:
        with contextlib.suppress(ValueError, KeyError):
            code = pick(r.json(), field)
    for key in (code, r.status_code):
        if key is not None and str(key) in proxy.messages:
            return proxy.messages[str(key)]
    return _said(proxy, r, reason) or f"The login was refused (HTTP {r.status_code})."


def _header(value: str) -> bytes:
    """A header's bytes; what no header can hold is no key the app could know."""
    if not re.fullmatch(r"[\t\x20-\x7e\x80-\xff]*", value):
        raise LoginRejected("This login holds characters that cannot be sent.")
    return value.encode("latin-1")


async def _send(client: httpx.AsyncClient, request: HttpRequest, variables: dict) -> httpx.Response:
    return await client.request(
        request.method,
        render(request.url, variables),
        headers=[(k.encode(), _header(render(v, variables))) for k, v in request.headers.items()],
        json=render_json(request.json_body, variables) if request.json_body is not None else None,
    )


def _form_check(proxy: ServiceConfig, client: httpx.AsyncClient, keep: set[str], secret: str = ""):
    def trimmed(values: dict) -> dict:
        return {k: v for k, v in values.items() if k in keep}

    if proxy.login.form_kind == "users":
        users = parse_users(proxy.login.users or "")

        async def check_login(form: dict) -> dict:
            name, password = form.get("user", "").strip(), form.get("password", "")
            try:
                verified = await asyncio.get_running_loop().run_in_executor(_VERIFIERS, _HASHER.verify, users.get(name, _DUMMY_HASH), password)
                ok = verified and name in users
            except (VerificationError, InvalidHashError):
                ok = False
            if not ok:
                raise LoginRejected(WRONG_USER_OR_PASSWORD)
            return {"user": name}

        return check_login

    if proxy.login.form_kind == "upstream":

        async def check_login(form: dict) -> dict:
            values = form_values(proxy, form)
            try:
                headers = [(k, _header(v.decode("latin-1"))) for k, v in headers_for(proxy, values)]
            except UnicodeEncodeError:
                raise LoginRejected("This login holds characters that cannot be sent.") from None
            try:
                r = await client.post(proxy.upstream, json=INITIALIZE, headers=[(b"accept", b"application/json, text/event-stream"), *headers])
            except httpx.HTTPError as e:
                log.warning("login check: the upstream is unreachable: %s", type(e).__name__)
                raise LoginRejected("The service is unreachable, try again later.") from None
            if not r.is_success:
                raise LoginRejected(f"The service refused these credentials (HTTP {r.status_code}).")
            return trimmed(values)

        return check_login

    verify, exchange = proxy.login.verify, proxy.login.exchange
    labels = {f.name: f.label for f in proxy.fields}

    async def ask(request: HttpRequest, variables: dict, way: Verify | Exchange) -> httpx.Response:
        try:
            r = await _send(client, request, variables)
        except httpx.HTTPError as e:
            log.warning("login check: the login URL is unreachable: %s", type(e).__name__)
            raise LoginRejected("The service is unreachable, try again later.") from None
        if not r.is_success:
            raise LoginRejected(_refusal(proxy, r, way.error, way.reason))
        return r

    def filled(values: dict, names: list[str]) -> list[str]:
        return [n for n in names if values[n].strip()]

    def missing(values: dict, names: list[str]) -> None:
        if empty := [labels[n] for n in names if not values[n].strip()]:
            raise LoginRejected(f"Also fill in: {', '.join(empty)}.")

    async def by_key(values: dict) -> dict:
        await ask(verify.request, values, verify)
        return trimmed(values)

    async def by_exchange(values: dict, client_name: str) -> dict:
        variables = {**values, "client_name": client_name[:MAX_CLIENT_NAME], "date": date.today().isoformat(), "random": secrets.token_hex(2)}
        for step in exchange.steps:
            r = await ask(step.request, variables, exchange)
            for name, path in step.take.items():
                try:
                    value = take(r.json(), path)
                except Ambiguous:
                    raise LoginRejected(f"The login answer holds more than one entry for {path!r}.") from None
                except (ValueError, KeyError):
                    value = None
                if not isinstance(value, (str, int)) or value == "":
                    raise LoginRejected(f"The login answer holds no {path!r}.")
                variables[name] = str(value)
        return {**trimmed(variables), **_account(secret, [values.get(f.name, "") for f in proxy.fields if f.name in exchange.fields and f.type != "password"])}

    async def check_login(form: dict, who: LoginClient | None = None) -> dict:
        values = form_values(proxy, form)
        name = who.client_name if who else ""
        if not (verify and exchange):
            return await by_key(values) if verify else await by_exchange(values, name)
        key, password = filled(values, verify.fields), filled(values, exchange.fields)
        if bool(key) == bool(password):
            either, other = (", ".join(labels[n] for n in names) for names in (verify.fields, exchange.fields))
            raise LoginRejected(f"Fill in either {either}, or {other}.")
        if key:
            missing(values, verify.fields)
            # only this way's values: the other way's empty fields are no part of the grant
            return await by_key({n: values[n] for n in verify.fields})
        missing(values, [n for n in exchange.fields if n not in exchange.optional])
        return await by_exchange({n: values[n] for n in exchange.fields}, name)

    return check_login


def _identity_check(proxy: ServiceConfig, client: httpx.AsyncClient, key: str = ""):
    """login.oidc: who the provider signed in, and with `credential` the upstream's credential made for them. Gives
    (check_login, remint): remint makes a grant's credential again, with `credential.renew`."""
    oidc = proxy.login.oidc
    allowed_users, allowed_groups = set(oidc.allowed_users), set(oidc.allowed_groups)
    credential = oidc.credential

    async def check_login(claims: dict) -> dict:
        name = claims.get(oidc.user_claim)
        name = name.strip() if isinstance(name, str) else ""
        groups = claims.get("groups")
        groups = {g for g in groups if isinstance(g, str)} if isinstance(groups, list) else set()
        if not name:
            raise LoginRejected(f"{oidc.name} sent no {oidc.user_claim} for this account.")
        if name not in allowed_users and not groups & allowed_groups:
            raise LoginRejected(f"{name} may not use {proxy.service_name}.")
        if oidc.link:
            return None  # allowed, and the key comes from the link (or is asked for once)
        if not credential:
            return {"user": name}
        inputs = {"user": name}
        if uses_access_token(oidc):
            access = claims.get("access_token")
            if not isinstance(access, str) or not access:
                raise LoginRejected(f"{oidc.name} sent no access token to create the {proxy.service_name} login.")
            inputs["access_token"] = access
        renewable = {RENEWABLE: "1"} if credential.renew else {}
        return {"user": name, **await mint(inputs), **_account(key, [name]), **renewable}

    async def mint(inputs: dict) -> dict[str, str]:
        """The upstream's credential, from one request with {user} (and at the sign-in {access_token}); with renew, and
        `expires_in` in the answer, when it ends, so it is made again shortly before."""
        try:
            r = await _send(client, credential.request, inputs)
        except httpx.HTTPError as e:
            log.warning("login: the credential URL is unreachable: %s", type(e).__name__)
            raise LoginRejected("The service is unreachable, try again later.") from None
        if not r.is_success:
            raise LoginRejected(f"{proxy.service_name} refused to create a login for {inputs['user']} (HTTP {r.status_code}).")
        try:
            token = r.json()[credential.token]
        except (ValueError, KeyError, TypeError):
            raise LoginRejected(f"The answer holds no {credential.token!r}.") from None
        if not isinstance(token, str) or not token:
            raise LoginRejected(f"The answer holds no {credential.token!r}.")
        out = {credential.variable: token}
        expires = r.json().get("expires_in")
        if credential.renew and isinstance(expires, (int, float)) and not isinstance(expires, bool) and expires > 0:
            out[EXPIRES] = str(int(time.time() + expires))
        return out

    async def remint(grant: dict) -> dict | None:
        """The grant with its credential made again (credential.renew). None for a grant it can't renew: one that
        another way in made, whose user name the provider never vouched for."""
        user = grant.get("user")
        if grant.get(RENEWABLE) != "1" or not isinstance(user, str) or not user:
            return None
        return {**{k: v for k, v in grant.items() if k != EXPIRES}, **await mint({"user": user})}

    return check_login, remint if credential and credential.renew else None


def uses_access_token(oidc) -> bool:
    """Whether the credential request needs the provider's access token, which is then asked for at the sign-in."""
    return bool(oidc.credential) and "access_token" in placeholders(oidc.credential.request.model_dump())


# Marks a grant whose credential login.oidc.credential made with renew on. No placeholder's name: it never reaches the app.
RENEWABLE = "@renew"


def _app_check(proxy: ServiceConfig, key: str = ""):
    """login.app: the token answer says who it is and holds the credential; both are taken by `take`."""
    app = proxy.login.app
    allowed_users, allowed_groups = set(app.allowed_users), set(app.allowed_groups)

    def took(answer: dict, paths: dict[str, str], what: str) -> dict[str, str]:
        out = {}
        for name, path in paths.items():
            try:
                value = pick(answer, path)
            except KeyError:
                value = None
            if isinstance(value, bool) or not isinstance(value, (str, int)) or str(value).strip() == "":
                raise LoginRejected(f"{app.name} gave no {what} ({path!r}), so {proxy.service_name} cannot call it as this person.")
            out[name] = str(value).strip() if name == "user" else str(value)
        return out

    def lifetime(answer: dict, refresh: str | None = None) -> dict[str, str]:
        """The app's refresh token (a new one, or the one it keeps) and when the credential ends."""
        out = {}
        if isinstance(new := answer.get("refresh_token"), str) and new:
            refresh = new
        if refresh:
            out[REFRESH] = refresh
        expires = answer.get("expires_in")
        if isinstance(expires, (int, float)) and not isinstance(expires, bool) and expires > 0:
            out[EXPIRES] = str(int(time.time() + expires))
        return out

    async def check_login(answer: dict) -> dict:
        user = took(answer, {"user": app.take["user"]}, "user name")["user"]
        groups = set()
        if app.groups:
            try:
                found = pick(answer, app.groups)
            except KeyError:
                found = []
            groups = {g for g in found if isinstance(g, str)} if isinstance(found, list) else set()
        if user not in allowed_users and not groups & allowed_groups:
            raise LoginRejected(f"{user} may not use {proxy.service_name}.")
        credential = took(answer, app.credential, "credential")
        return {"user": user, **credential, **_account(key, [user]), **lifetime(answer)}

    async def renew(grant: dict, answer: dict) -> dict:
        kept = {k: v for k, v in grant.items() if k not in (REFRESH, EXPIRES)}
        return {**kept, **took(answer, app.credential, "credential"), **lifetime(answer, grant.get(REFRESH))}

    return check_login, renew


def build_hooks(proxy: ServiceConfig, client: httpx.AsyncClient, key: str = "") -> LoginHooks:
    """The login hooks the config's `login` describes; `client` makes the requests to the app and the identity provider."""
    keep = grant_variables(proxy)
    renew = remint = check_identity = None
    if proxy.login.app:
        check_identity, renew = _app_check(proxy, key)
    elif proxy.login.oidc:
        check_identity, remint = _identity_check(proxy, client, key)
    # Without a form the provider is the only way in, and check_login is its check.
    check_login = _form_check(proxy, client, keep, key) if proxy.login.form_kind else check_identity

    on_revoke = None
    if proxy.revoke:
        revoke = proxy.revoke

        needed = placeholders(revoke.model_dump()) - set(proxy.vars)

        async def on_revoke(grant: dict) -> None:
            if needed <= set(grant):  # a pasted key has no id to revoke: it stays the person's
                await _send(client, revoke, compute_vars(proxy.vars, grant))

    verify_static = None
    if proxy.static_tokens:
        variable = proxy.static_tokens

        async def verify_static(token: str) -> dict | None:
            token = token.removeprefix("Bearer ").strip()
            return {variable: token} if token else None  # the upstream decides whether it's valid

    return LoginHooks(
        check_login=check_login,
        check_identity=check_identity,
        on_revoke=on_revoke,
        verify_static=verify_static,
        link=bool(proxy.login.oidc and proxy.login.oidc.link),
        renew=renew,
        remint=remint,
    )


def build_provider(config: Config, client: httpx.AsyncClient, store_dir: Path, **overrides) -> LoginOAuthProvider:
    """The sign-in for this config: its form, its provider, or both."""
    service = config.service
    hooks = build_hooks(service, client, config.oauth_secret)
    args = dict(
        base_url=config.base_url,
        store=build_store(store_dir, secret=config.oauth_secret, salt=STORE_SALT),
        service_name=service.service_name,
        fields=[f.to_login_field() for f in service.fields],
        check_login=hooks.check_login,
        on_revoke=hooks.on_revoke,
        verify_static=hooks.verify_static,
        token_prefix=TOKEN_PREFIX,
        proxy_hops=config.proxy_hops,
        theme=service.theme.page_theme if service.theme else None,
    )
    if oidc := service.login.oidc:
        args["oidc"] = OidcLogin(
            issuer=oidc.issuer,
            client_id=oidc.client_id,
            client_secret=oidc.client_secret,
            scopes=tuple(oidc.scopes),
            name=oidc.name,
            verify_tls=oidc.verify_tls,
            pass_access_token=uses_access_token(oidc),
        )
        args["remint"] = hooks.remint
        if service.login.form_kind:
            args.update(check_identity=hooks.check_identity, link=hooks.link)
    if app := service.login.app:
        args["oidc"] = AppLogin(
            authorize_url=app.authorize_url,
            token_url=app.token.url,
            client_id=app.client_id,
            client_secret=app.client_secret,
            token_style=app.token.style,
            scopes=tuple(app.scopes),
            name=app.name,
            verify_tls=app.verify_tls,
        )
        args["renew"] = hooks.renew
        if service.login.form_kind:
            args["check_identity"] = hooks.check_identity
    if email := service.login.email:
        args["email"] = EmailLogin(allowed=email.allowed, service_name=service.service_name, smtp=parse_smtp(email.smtp), sender=email.sender, link=email.link)
    return LoginOAuthProvider(**{**args, **overrides})

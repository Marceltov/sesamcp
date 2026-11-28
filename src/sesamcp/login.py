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
  `link`, the provider says who it is and the person links their key through the form, once.

Passwords and tokens from the form are never logged.
"""

import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from pathlib import Path

import httpx
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from sesamcp.config import Config, HttpRequest, ServiceConfig, grant_names, parse_users
from sesamcp.credentials import compute_vars, headers_for, placeholders, render, render_json
from sesamcp.signin import LoginOAuthProvider, LoginRejected, OidcLogin, build_store

log = logging.getLogger("sesamcp")
ProxyConfig = ServiceConfig

_HASHER = PasswordHasher()
# Checked for an unknown user name, so it takes as long as a wrong password and doesn't reveal names.
_DUMMY_HASH = _HASHER.hash("not a password anyone has")
WRONG_USER_OR_PASSWORD = "Wrong user name or password."

INITIALIZE = {"jsonrpc": "2.0", "id": 0, "method": "initialize",
              "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                         "clientInfo": {"name": "sesamcp", "version": "login-check"}}}


def hash_password(password: str) -> str:
    return _HASHER.hash(password)


@dataclass(frozen=True)
class LoginHooks:
    check_login: Callable[[dict], Awaitable[dict]]  # the form; the identity check when there is no form
    check_identity: Callable[[dict], Awaitable[dict | None]] | None  # the provider's claims; None: no provider
    on_revoke: Callable[[dict], Awaitable[None]] | None
    verify_static: Callable[[str], Awaitable[dict | None]] | None
    link: bool = False


def grant_variables(proxy: ProxyConfig) -> set[str]:
    """What a grant keeps: only the names the upstream headers, vars and revoke use (plus the user name)."""
    used = placeholders(proxy.upstream_headers) | placeholders(proxy.vars)
    if proxy.revoke:
        used |= placeholders(proxy.revoke.model_dump())
    keep = used & grant_names(proxy)
    # a linked grant keeps what the form check keeps
    names_from_form = used & ({f.name for f in proxy.fields}
                              | ({proxy.login.exchange.variable} if proxy.login.exchange else set()))
    keep |= names_from_form if proxy.login.form_kind else set()
    return keep | {"user"} if proxy.login.form_kind == "users" or proxy.login.oidc else keep


upstream_headers = headers_for  # mcp-login-proxy's name


def form_values(proxy: ProxyConfig, form: dict) -> dict[str, str]:
    """The form's values by field; text fields are trimmed (a pasted code), passwords never are."""
    return {f.name: (v if f.type == "password" else v.strip())
            for f in proxy.fields for v in [form.get(f.name, "")]}


def _refusal(proxy: ProxyConfig, r: httpx.Response, field: str | None) -> str:
    code = None
    if field:
        try:
            code = r.json().get(field)
        except (ValueError, AttributeError):
            pass
    return proxy.messages.get(str(code)) if code is not None and str(code) in proxy.messages \
        else f"The login was refused (HTTP {r.status_code})."


async def _send(client: httpx.AsyncClient, request: HttpRequest, variables: dict) -> httpx.Response:
    return await client.request(request.method, render(request.url, variables),
                                headers={k: render(v, variables) for k, v in request.headers.items()},
                                json=render_json(request.json_body, variables)
                                if request.json_body is not None else None)


def _form_check(proxy: ServiceConfig, client: httpx.AsyncClient, keep: set[str]):
    def trimmed(values: dict) -> dict:
        return {k: v for k, v in values.items() if k in keep}

    if proxy.login.form_kind == "users":
        users = parse_users(proxy.login.users or "")

        async def check_login(form: dict) -> dict:
            name, password = form.get("user", "").strip(), form.get("password", "")
            try:
                ok = _HASHER.verify(users.get(name, _DUMMY_HASH), password) and name in users
            except (VerificationError, InvalidHashError):
                ok = False
            if not ok:
                raise LoginRejected(WRONG_USER_OR_PASSWORD)
            return {"user": name}

        return check_login

    if proxy.login.form_kind == "upstream":
        async def check_login(form: dict) -> dict:
            values = form_values(proxy, form)
            headers = [(k.decode(), v.decode()) for k, v in upstream_headers(proxy, values)]
            try:
                r = await client.post(proxy.upstream, json=INITIALIZE, headers=[
                    ("accept", "application/json, text/event-stream"), *headers])
            except httpx.HTTPError as e:
                log.warning("login check: the upstream is unreachable: %s", type(e).__name__)
                raise LoginRejected("The service is unreachable, try again later.") from None
            if not r.is_success:
                raise LoginRejected(f"The service refused these credentials (HTTP {r.status_code}).")
            return trimmed(values)

        return check_login

    if proxy.login.form_kind == "verify":
        verify = proxy.login.verify

        async def check_login(form: dict) -> dict:
            values = form_values(proxy, form)
            try:
                r = await _send(client, verify.request, values)
            except httpx.HTTPError as e:
                log.warning("login check: the verify URL is unreachable: %s", type(e).__name__)
                raise LoginRejected("The service is unreachable, try again later.") from None
            if not r.is_success:
                raise LoginRejected(_refusal(proxy, r, verify.error))
            return trimmed(values)
        return check_login

    exchange = proxy.login.exchange

    async def check_login(form: dict) -> dict:
        values = form_values(proxy, form)
        try:
            r = await _send(client, exchange.request, values)
        except httpx.HTTPError as e:
            log.warning("login check: the login URL is unreachable: %s", type(e).__name__)
            raise LoginRejected("The service is unreachable, try again later.") from None
        if not r.is_success:
            raise LoginRejected(_refusal(proxy, r, exchange.error))
        try:
            token = r.json()[exchange.token]
        except (ValueError, KeyError, TypeError):
            raise LoginRejected(f"The login answer holds no {exchange.token!r}.") from None
        return trimmed({**values, exchange.variable: str(token)})
    return check_login


def _identity_check(proxy: ServiceConfig, client: httpx.AsyncClient):
    oidc = proxy.login.oidc
    allowed_users, allowed_groups = set(oidc.allowed_users), set(oidc.allowed_groups)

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
        if not oidc.credential:
            return {"user": name}
        access = claims.get("access_token")
        if not isinstance(access, str) or not access:
            raise LoginRejected(f"{oidc.name} sent no access token to create the {proxy.service_name} login.")
        credential = oidc.credential
        try:
            r = await _send(client, credential.request, {"access_token": access, "user": name})
        except httpx.HTTPError as e:
            log.warning("login: the credential URL is unreachable: %s", type(e).__name__)
            raise LoginRejected("The service is unreachable, try again later.") from None
        if not r.is_success:
            raise LoginRejected(f"{proxy.service_name} refused to create a login for {name} "
                                f"(HTTP {r.status_code}).")
        try:
            token = r.json()[credential.token]
        except (ValueError, KeyError, TypeError):
            raise LoginRejected(f"The answer holds no {credential.token!r}.") from None
        if not isinstance(token, str) or not token:
            raise LoginRejected(f"The answer holds no {credential.token!r}.")
        return {"user": name, credential.variable: token}
    return check_login


def build_hooks(proxy: ServiceConfig, client: httpx.AsyncClient) -> LoginHooks:
    keep = grant_variables(proxy)
    check_identity = _identity_check(proxy, client) if proxy.login.oidc else None
    # Without a form the provider is the only way in, and check_login is its check (mcp-login-proxy's meaning).
    check_login = _form_check(proxy, client, keep) if proxy.login.form_kind else check_identity

    on_revoke = None
    if proxy.revoke:
        revoke = proxy.revoke

        async def on_revoke(grant: dict) -> None:
            await _send(client, revoke, compute_vars(proxy.vars, grant))

    verify_static = None
    if proxy.static_tokens:
        variable = proxy.static_tokens

        async def verify_static(token: str) -> dict | None:
            token = token.removeprefix("Bearer ").strip()
            return {variable: token} if token else None  # the upstream decides whether it's valid

    return LoginHooks(check_login=check_login, check_identity=check_identity, on_revoke=on_revoke,
                      verify_static=verify_static, link=bool(proxy.login.oidc and proxy.login.oidc.link))


def build_provider(config: Config, client: httpx.AsyncClient, store_dir: Path, **overrides) -> LoginOAuthProvider:
    """The sign-in for this config: its form, its provider, or both, with the store keyed by store_salt."""
    service = config.service
    hooks = build_hooks(service, client)
    args = dict(base_url=config.base_url,
                store=build_store(store_dir, secret=config.oauth_secret, salt=service.store_salt),
                service_name=service.service_name,
                fields=[f.to_login_field() for f in service.fields],
                check_login=hooks.check_login, on_revoke=hooks.on_revoke,
                verify_static=hooks.verify_static, token_prefix=service.token_prefix,
                theme=service.theme.page_theme if service.theme else None)
    if oidc := service.login.oidc:
        args["oidc"] = OidcLogin(issuer=oidc.issuer, client_id=oidc.client_id, client_secret=oidc.client_secret,
                                 scopes=tuple(oidc.scopes), name=oidc.name, verify_tls=oidc.verify_tls,
                                 pass_access_token=oidc.credential is not None)
        if service.login.form_kind:
            args.update(check_identity=hooks.check_identity, link=hooks.link)
    return LoginOAuthProvider(**{**args, **overrides})

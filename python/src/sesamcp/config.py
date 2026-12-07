"""Configuration of the service: a few environment variables, and one YAML file for everything else.

The file (SESAMCP_CONFIG, default /config/sesamcp.yaml) says what sesamcp stands in
front of (`upstream`, an MCP server, or `openapi`, an API described by a spec), what the login page asks,
how a login is checked, and what is added to each request to the app. `${NAME}` in it is replaced from the
environment when it's loaded, so secrets stay out of the file.
See docs/configuration.md.
"""

import base64
import mimetypes
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import yaml
from mcp.server.auth.routes import validate_issuer_url
from pydantic import AnyHttpUrl, BaseModel, ConfigDict, Field, PrivateAttr, ValidationError, field_validator, model_validator

from sesamcp.credentials import VAR_FUNCTIONS, placeholders, take_path
from sesamcp.signin import LoginField, PageTheme
from sesamcp.signin.email import allowed_entry, check_from, parse_smtp
from sesamcp.tools.urls import yaml_where


class ConfigError(Exception):
    """The configuration can't be used: the message says which setting and why, for the person who wrote it."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)


class Link(_Strict):
    """A link on a login field's label line, e.g. to the app's page where the key is made."""

    text: str
    url: str


class Bullets(_Strict):
    """A short list under a login field, e.g. the scopes a token needs."""

    label: str
    items: list[str]


class FormField(_Strict):
    """One field of the login form, as the config writes it; `to_login_field` turns it into what the page shows."""

    name: str
    label: str
    type: Literal["text", "password", "email"] = "text"
    required: bool = False
    autocomplete: str | None = None
    hint: str | None = None
    icon: str | None = None  # key, lock, user or mail, before the label
    link: Link | None = None  # where to get the value, on the label's line
    path: list[str] = []  # the way there in the upstream's UI
    bullets: Bullets | None = None  # what the value needs, e.g. a token's scopes
    inputmode: str | None = None  # e.g. numeric
    group: str | None = None  # fields of one group fold under this line
    trim: bool | None = None  # spaces around the value go; default: for every type but password

    @model_validator(mode="after")
    def _valid(self):
        self.to_login_field()  # LoginField's own checks, at startup
        return self

    def to_login_field(self) -> LoginField:
        """The field as the sign-in pages take it; its own checks run here, so a bad field stops the start."""
        return LoginField(
            self.name,
            self.label,
            type=self.type,
            required=self.required,
            autocomplete=self.autocomplete,
            hint=self.hint,
            icon=self.icon,
            link=(self.link.text, self.link.url) if self.link else None,
            path=tuple(self.path),
            bullets=(self.bullets.label, tuple(self.bullets.items)) if self.bullets else None,
            group=self.group,
            inputmode=self.inputmode,
        )


class Theme(_Strict):
    """The upstream's design on the login pages (mcp-login-oauth's PageTheme). `logo` is the path of an
    image file in the container, read once at startup and inlined."""

    light: dict[str, str] = {}
    dark: dict[str, str] = {}
    logo: Path | None = None
    logo_ratio: float | None = None
    logo_tint: bool = True
    logo_name: bool = False
    _page_theme: PageTheme = PrivateAttr()

    @model_validator(mode="after")
    def _build(self):
        logo = None
        if self.logo:
            kind = mimetypes.guess_type(self.logo.name)[0]
            if not kind or not kind.startswith("image/"):
                raise ValueError(f"logo {self.logo} is not an image file (.svg, .png, …)")
            try:
                logo = f"data:{kind};base64,{base64.b64encode(self.logo.read_bytes()).decode()}"
            except OSError as e:
                raise ValueError(f"can't read the logo {self.logo}: {e.strerror}") from None
        self._page_theme = PageTheme(
            light=self.light, dark=self.dark, logo=logo, logo_ratio=self.logo_ratio, logo_tint=self.logo_tint, logo_name=self.logo_name
        )
        return self

    @property
    def page_theme(self) -> PageTheme:
        """The theme as the sign-in pages take it, the logo read in as a data URL."""
        return self._page_theme


class HttpRequest(_Strict):
    """A request sesamcp makes to the app itself, e.g. to revoke a key or in a step of an exchange; its strings may hold placeholders."""

    method: str = "POST"
    url: str
    headers: dict[str, str] = {}
    json_body: dict[str, Any] | None = Field(default=None, alias="json")


class Step(_Strict):
    """One request of an exchange, and what its JSON answer gives: variable -> dotted path, where
    `name[field="value"]` picks the one entry of a list whose field has that value."""

    request: HttpRequest
    take: dict[str, str]

    @field_validator("take")
    @classmethod
    def _paths(cls, take):
        """Every take path is written right: a selector is name[field="value"]."""
        for path in take.values():
            take_path(path)
        return take


class Exchange(_Strict):
    """The form's values are traded for a credential in one or more requests; each step's variables are
    there for the next one. `fields` is this way's part of the form when verify has the other."""

    steps: list[Step] = Field(min_length=1)
    fields: list[str] = []
    optional: list[str] = []  # of `fields`: may stay empty (a two-factor code)
    error: str | None = None  # the dotted path of a refusal's code, looked up in `messages`
    reason: list[str] = []  # dotted paths of the app's own words, shown when `messages` has none

    @property
    def taken(self) -> set[str]:
        """Every variable the steps take from the app's answers."""
        return {name for step in self.steps for name in step.take}


class Verify(_Strict):
    """A pasted credential is checked with one request: the form's values fill it, a 2xx accepts, and
    the values become the grant (e.g. GET /api/me with `Authorization: Bearer {api_key}`)."""

    request: HttpRequest
    fields: list[str] = []  # this way's part of the form when exchange has the other
    error: str | None = None  # the dotted path of a refusal's code, looked up in `messages`
    reason: list[str] = []  # dotted paths of the app's own words, shown when `messages` has none

    @model_validator(mode="before")
    @classmethod
    def _get_by_default(cls, data):
        # checking a key reads (GET /api/me); exchange's POST default would be wrong here
        request = data.get("request") if isinstance(data, dict) else None
        if isinstance(request, dict) and "method" not in request:
            data = {**data, "request": {**request, "method": "GET"}}
        return data


class Credential(_Strict):
    """After the sign-in, one request with the provider's access token ({access_token}) and the user name
    ({user}) whose JSON answer holds the upstream's credential, e.g. an app token."""

    request: HttpRequest
    token: str  # the JSON field of the answer that holds the credential
    variable: str = "token"  # the variable it becomes, e.g. {token}
    renew: bool = False  # made again when the upstream refuses it (401); the request may not use {access_token}


CREDENTIAL_INPUTS = {"access_token", "user"}


class Oidc(_Strict):
    """Sign-in at an OpenID Connect provider (Authentik, Keycloak, …), and who of its users may come in."""

    issuer: str  # exactly as the provider publishes it; Authentik: https://<host>/application/o/<slug>/
    client_id: str
    client_secret: str | None = None
    name: str = "single sign-on"  # "Continue with <name>"
    scopes: list[str] = ["openid", "profile", "email"]
    user_claim: str = "preferred_username"
    allowed_groups: list[str] = []
    allowed_users: list[str] = []
    verify_tls: bool = True
    credential: Credential | None = None
    link: bool = False  # no credential from the provider: the person links an app key once (the form)


class AppToken(_Strict):
    """The app's token endpoint: a JSON body, or a form as RFC 6749 has it."""

    url: str
    style: Literal["json", "form"] = "form"


class App(_Strict):
    """The app is its own authorization server: the person signs in on the app's own page (authorization code
    with PKCE), and the app's answer at its token endpoint holds a credential, which every call carries."""

    authorize_url: str  # the app's page the browser goes to
    token: AppToken
    client_id: str
    client_secret: str | None = Field(default=None, repr=False)  # none: a public client, PKCE alone
    name: str = "the app"  # "Continue with <name>"
    scopes: list[str] = []  # sent as `scope` when there are any
    take: dict[str, str]  # variable -> dotted path in the token answer; `user` is who it is, the rest the credential
    groups: str | None = None  # dotted path of the person's groups in the answer
    allowed_groups: list[str] = []
    allowed_users: list[str] = []
    verify_tls: bool = True

    @field_validator("take")
    @classmethod
    def _who_and_what(cls, take):
        if "user" not in take:
            raise ValueError("take needs user: who signed in")
        if len(take) < 2:
            raise ValueError("take needs the credential besides user, e.g. {token: access_token}")
        if bad := sorted(n for n in take if not n.isidentifier()):
            raise ValueError(f"take: {', '.join(bad)} is no variable name")
        return take

    @property
    def credential(self) -> dict[str, str]:
        """The variables of `take` that make the credential: all but `user`."""
        return {n: p for n, p in self.take.items() if n != "user"}


class Email(_Strict):
    """A code by email, typed into the browser that asked for it."""

    allowed: list[str]  # addresses, or @domain for everyone at it
    sender: str = Field(alias="from")
    smtp: str = Field(repr=False)  # smtp://user:password@host (STARTTLS) or smtps://
    link: bool = False  # the person links an app key to their address once (the form)

    @model_validator(mode="before")
    @classmethod
    def _allowed_as_text(cls, data):  # `${ALLOWED}` is a comma-separated text
        if isinstance(data, dict) and isinstance(allowed := data.get("allowed", []), str | None):
            return {**data, "allowed": [a for a in (allowed or "").split(",") if a.strip()]}
        return data

    @model_validator(mode="after")
    def _usable(self):
        if not self.allowed:
            raise ValueError("allowed is empty: nobody could sign in")
        for entry in self.allowed:
            if not allowed_entry(entry):
                raise ValueError(f"allowed: {entry!r} is no address and no @domain")
        check_from(self.sender)
        parse_smtp(self.smtp)
        return self


FORM_KINDS = ("users", "upstream", "exchange", "verify")


class Login(_Strict):
    """The ways in: one check of the form (users, upstream, exchange or verify, or verify and exchange together), and at most one of oidc, app or email."""

    users: str | None = None
    upstream: dict[str, Any] | None = None
    exchange: Exchange | None = None
    verify: Verify | None = None
    oidc: Oidc | None = None
    app: App | None = None
    email: Email | None = None

    @model_validator(mode="before")
    @classmethod
    def _empty_users_is_a_list(cls, data):
        # `users: ${USERS}` with an empty variable is YAML null; it's an empty list, not a missing key.
        if isinstance(data, dict) and "users" in data and data["users"] is None:
            return {**data, "users": ""}
        return data

    @model_validator(mode="after")
    def _ways_in(self):
        forms = {k for k in FORM_KINDS if getattr(self, k) is not None}
        if len(forms) > 1 and forms != {"verify", "exchange"}:
            raise ValueError("login takes at most one of users, upstream, exchange or verify (plus oidc); only verify and exchange go together")
        if len(forms) == 2 and not (self.verify.fields and self.exchange.fields):
            raise ValueError("verify and exchange share the form: each needs its fields")
        if not forms and self.oidc is None and self.app is None and self.email is None:
            raise ValueError("login needs one of users, upstream, exchange, verify, oidc, app or email")
        if sum(x is not None for x in (self.oidc, self.app, self.email)) > 1:
            raise ValueError("login takes one of oidc, app or email, not two")
        return self

    @property
    def form_kind(self) -> Literal["users", "upstream", "exchange", "verify"] | None:
        """How the login form is checked; None when the identity provider is the only way in."""
        return next((k for k in FORM_KINDS if getattr(self, k) is not None), None)

    @property
    def kind(self) -> Literal["users", "upstream", "exchange", "verify", "oidc", "app", "email"]:
        """The form's check, or "oidc", "app" or "email" when there is no form."""
        return self.form_kind or ("oidc" if self.oidc else "app" if self.app else "email")


class SpecSource(_Strict):
    """Where the OpenAPI spec comes from: a URL (the app's own, e.g. /api/schema/), a file in the
    container, or the app's version (`version_url`, its `version_field`) filled into `template`.
    `bundled` is a file used when the download fails; a `file` needs no fallback."""

    url: str | None = None
    file: Path | None = None
    version_url: str | None = None
    version_field: str = "version"
    version_header: str | None = None  # or the version is this header of the answer, even of a 401 or 403
    template: str | None = None
    bundled: Path | None = None
    wait: float = 60  # seconds to wait for the app at start-up

    @model_validator(mode="after")
    def _a_source(self):
        if not (self.url or self.file or (self.version_url and self.template) or self.bundled):
            raise ValueError("spec needs url, file, version_url with template, or bundled")
        if (self.version_url is None) != (self.template is None):
            raise ValueError("spec.version_url and spec.template go together")
        return self


class SpecHeader(_Strict):
    """A header with part of a spec value: the group `match` captures replaces each `{spec.…}`."""

    value: str
    match: str

    @model_validator(mode="after")
    def _one_group(self):
        try:
            groups = re.compile(self.match).groups
        except re.error as e:
            raise ValueError(f"match is not a regular expression: {e}") from None
        if groups != 1:
            raise ValueError("match needs exactly one group: the part of the value to use")
        return self


class Mask(_Strict):
    """How much of a masked text stays readable: its first and last characters."""

    first: int = Field(0, ge=0)
    last: int = Field(0, ge=0)


class Redact(_Strict):
    """Field names taken out of the app's JSON answers, at any depth: removed, or masked but for a few characters."""

    remove: list[str] = []
    mask: dict[str, Mask] = {}

    @model_validator(mode="after")
    def _once(self):
        if both := sorted(set(self.remove) & set(self.mask)):
            raise ValueError(f"{', '.join(both)} is both to remove and to mask")
        return self


class OpenApi(_Strict):
    """An API to turn into tools: its spec, where calls go, and which operations become tools."""

    spec: SpecSource
    api_url: str  # the base URL the spec's paths are relative to
    name: str | None = None  # the MCP server's name; default "<service_name> MCP"
    toolsets: list[str] | None = None  # first path segments on by default (MCP_TOOLSETS overrides); None: all
    toolset_prefix: str = ""  # stripped before taking the first segment, e.g. /api/
    never_exposed: list[str] = []  # path prefixes that never become tools
    guides: dict[str, str] = {}  # operationId -> description replacing the spec's
    overlays: list[Path] = []  # OpenAPI Overlay 1.x files patching the spec, relative to this config file
    headers: dict[str, str | SpecHeader] = {}  # on every call; `{spec.info.version}` is a value of the spec
    max_file_bytes: int = Field(10 * 1024 * 1024, gt=0)  # a larger file is an error, not an answer
    max_upload_bytes: int = Field(50 * 1024 * 1024, gt=0)
    fetch_hosts: list[str] = []  # hosts an upload's `url` may name; empty: no `url`
    fetch_private: bool = False  # such a host may have a private address (never a loopback or link-local one)
    read_only: list[str] = []  # operations that only read although their method says otherwise (a POST search)
    destructive: list[str] = []  # operations that destroy although their method doesn't say so (a POST action)
    not_destructive: list[str] = []  # a DELETE that only detaches, a PUT that only adds
    open_world: list[str] = []  # operations that reach beyond the app (it fetches a URL, sends mail)
    discovery: bool = False  # list a few tools that find and call the operations, instead of every operation (ADR 0008)
    direct: list[str] = []  # with discovery: operations also listed as tools of their own
    redact: Redact = Redact()  # field names removed or masked in every JSON answer

    @field_validator("fetch_hosts", mode="before")
    @classmethod
    def _hosts_from_a_variable(cls, value):
        if value is None or isinstance(value, str):  # `${HOSTS:-}`, comma-separated
            value = (value or "").split(",")
        return [h.strip().lower() for h in value if h.strip()] if isinstance(value, list) else value

    @model_validator(mode="after")
    def _direct(self):
        if self.direct and not self.discovery:
            raise ValueError("openapi.direct needs openapi.discovery: without it every operation is a tool of its own")
        if clash := sorted(set(self.direct) & {"search_tools", "call_read", "call_write", "call_destructive"}):
            raise ValueError(f"openapi.direct names {', '.join(clash)}, which is the name of a discovery tool")
        return self

    @property
    def annotation_sets(self) -> dict[str, list[str]]:
        """Which operations get which MCP annotation, by the name of the annotation set."""
        return {"read_only": self.read_only, "destructive": self.destructive, "not_destructive": self.not_destructive, "open_world": self.open_world}


class IconRef(_Strict):
    """An icon clients show for the connector."""

    src: AnyHttpUrl
    mime_type: str | None = None
    sizes: list[str] | None = None


class ServiceConfig(_Strict):
    """The YAML file: what sesamcp stands in front of, how a person signs in, and what each request to the app carries."""

    service_name: str
    upstream: str | None = None  # an MCP server to stand in front of
    openapi: OpenApi | None = None  # or an API to generate tools from
    instructions: str | None = None
    fields: list[FormField] = []  # the login form; none with login.oidc
    theme: Theme | None = None
    favicon: AnyHttpUrl | None = None  # /favicon.ico redirects here, e.g. the upstream app's own icon
    icons: list[IconRef] = []  # openapi only: what clients show for the connector
    permission_hint: str | None = None  # openapi only: where in the app a permission is widened
    login: Login
    messages: dict[str, str] = {}
    revoke: HttpRequest | None = None
    static_tokens: str | None = None  # the variable a raw token in the Authorization header becomes
    vars: dict[str, dict[str, str]] = {}
    upstream_headers: dict[str, str] = {}
    health: str | None = None

    @model_validator(mode="after")
    def _one_target(self):
        if (self.upstream is None) == (self.openapi is None):
            raise ValueError("the config needs exactly one of upstream or openapi")
        if self.upstream is not None and (self.icons or self.permission_hint):
            raise ValueError("icons and permission_hint need openapi: a proxied server answers for itself")
        return self


@dataclass(frozen=True)
class Config:
    """Everything the service needs to start: the YAML file and the environment variables."""

    service: ServiceConfig
    base_url: str  # MCP_BASE_URL: the public URL, and the OAuth issuer
    oauth_secret: str  # MCP_OAUTH_SECRET: encrypts the OAuth store
    port: int = 8081
    proxy_hops: int = 1


def parse_users(raw: str) -> dict[str, str]:
    """`name:hash` entries separated by whitespace (argon2 hashes contain commas, never spaces)."""
    users = {}
    for entry in raw.split():
        name, sep, hashed = entry.partition(":")
        if not sep or not name or not hashed:
            raise ConfigError(f"login.users: {entry[:12]!r}… is not name:hash")
        users[name] = hashed
    return users


def _required(env: Mapping[str, str], name: str, why: str) -> str:
    value = env.get(name, "").strip()
    if not value:
        raise ConfigError(f"{name} is not set: {why}")
    return value


_ENV_REF = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(\}|:-)")


def _substitute(text: str, env: Mapping[str, str]) -> str:
    """`${NAME}` and, as in a shell, `${NAME:-default}` (for unset or empty; the default may hold another
    reference). A value from the environment is inserted as it is, never expanded again."""
    out, at = [], 0
    while m := _ENV_REF.search(text, at):
        out.append(text[at : m.start()])
        name, at = m.group(1), m.end()
        if m.group(2) == "}":
            if name not in env:
                raise ConfigError(f"the config file references ${{{name}}}, which is not set")
            out.append(env[name])
            continue
        end, depth = at, 1
        while depth and end < len(text):
            depth += {"{": 1, "}": -1}.get(text[end], 0)
            end += 1
        if depth:
            raise ConfigError(f"the config file's ${{{name}:-… has no closing brace")
        out.append(env.get(name) or _substitute(text[at : end - 1], env))
        at = end
    return "".join(out) + text[at:]


def form_grant_names(proxy: ServiceConfig) -> set[str]:
    """What a login through the form produces (also a key linked once)."""
    if proxy.login.form_kind == "users":
        return {"user"}  # never the password: the upstream doesn't need it
    return set.intersection(*form_ways(proxy))


def form_ways(proxy: ServiceConfig) -> list[set[str]]:
    """The variables each way through the form gives."""
    every, login = {f.name for f in proxy.fields}, proxy.login
    ways = []
    if login.verify:
        ways.append(set(login.verify.fields) or every)
    if login.exchange:
        ways.append((set(login.exchange.fields) or every) | login.exchange.taken)
    return ways or [every]


def oidc_grant_names(proxy: ServiceConfig) -> set[str]:
    """What a sign-in at the provider produces: never its tokens, only the credential they bought; with
    link, the linked form grant plus the user name."""
    oidc = proxy.login.oidc
    if oidc.link:
        return form_grant_names(proxy) | {"user"}
    return {"user", oidc.credential.variable} if oidc.credential else {"user"}


def grant_names(proxy: ServiceConfig) -> set[str]:
    """The variables every grant holds, before `vars` are derived: with two ways in, only what both give."""
    ways = []
    if proxy.login.form_kind:
        ways.append(form_grant_names(proxy))
    if proxy.static_tokens:
        ways.append({proxy.static_tokens})  # a raw token is all such a request brings
    if proxy.login.oidc:
        ways.append(oidc_grant_names(proxy))
    if proxy.login.app:
        ways.append(set(proxy.login.app.take))
    if proxy.login.email:
        ways.append(form_grant_names(proxy) if proxy.login.email.link else {"email"})
    return set.intersection(*ways)


def _check(proxy: ServiceConfig) -> None:
    login = proxy.login
    if login.oidc:
        oidc = login.oidc
        if not oidc.allowed_groups and not oidc.allowed_users:
            raise ConfigError("login.oidc needs allowed_groups or allowed_users: otherwise everyone with an account at the provider would get in")
        if oidc.link and not login.form_kind:
            raise ConfigError("login.oidc.link needs a form check (verify, exchange or users): the form is how a key is linked once")
        if oidc.link and oidc.credential:
            raise ConfigError("login.oidc: link and credential exclude each other (the credential comes from the provider, or is linked once)")
    if login.app and not login.app.allowed_groups and not login.app.allowed_users:
        raise ConfigError("login.app needs allowed_groups or allowed_users: otherwise everyone with an account at the app would get in")
    if login.app and login.app.allowed_groups and not login.app.groups:
        raise ConfigError("login.app.allowed_groups needs groups: where the answer names the person's groups")
    if login.email:
        if login.email.link and not login.form_kind:
            raise ConfigError("login.email.link needs a form check (verify, exchange or users): the form is how a key is linked once")
        if not login.email.link and any(f.name == "email" for f in proxy.fields):
            raise ConfigError("with login.email no field may be called email: what somebody typed there would reach the app as the address they proved")
    if not login.form_kind:
        way = "oidc" if login.oidc else "app" if login.app else "email"
        if proxy.fields:
            raise ConfigError(
                {
                    "oidc": "fields can't be used with login.oidc alone: the provider asks who you are",
                    "app": "fields can't be used with login.app alone: the app asks who you are",
                    "email": "fields can't be used with login.email alone: the code says who you are",
                }[way]
            )
        if proxy.static_tokens:
            who = {"oidc": "someone the provider signed in", "app": "someone the app signed in", "email": "someone with a code"}[way]
            raise ConfigError(f"static_tokens can't be used with login.{way} alone: only {who} may get through")
    elif not proxy.fields:
        raise ConfigError("fields is empty: the login form needs at least one field")
    if proxy.openapi and login.form_kind == "upstream":
        raise ConfigError("login.upstream checks a login with the upstream MCP server; with openapi use login.verify")
    if proxy.login.kind == "users":
        if proxy.static_tokens:
            raise ConfigError("static_tokens can't be used with login.users: the upstream has no login of its own, so a raw token would let anyone in")
        users = parse_users(proxy.login.users or "")
        if not users:
            raise ConfigError("login.users holds no users")
        for name, hashed in users.items():
            if not hashed.startswith("$argon2id$"):
                raise ConfigError(f"login.users: the hash for {name!r} is not argon2id (make one with `sesamcp hash`)")
    every = {f.name for f in proxy.fields}
    parts = {k: getattr(login, k).fields for k in ("verify", "exchange") if getattr(login, k)}
    for way, names in parts.items():
        if unknown := sorted(set(names) - every):
            raise ConfigError(f"login.{way}.fields names {', '.join(unknown)}, which is no field of the form")
    if len(parts) == 2 and (shared := sorted(set(parts["verify"]) & set(parts["exchange"]))):
        raise ConfigError(f"login.verify and login.exchange both use {', '.join(shared)}: which one the person meant must show in the fields they filled")
    if proxy.openapi:
        clash = {h.lower() for h in proxy.openapi.headers} & ({h.lower() for h in proxy.upstream_headers} | {"authorization"})
        if clash:
            raise ConfigError(f"openapi.headers sets {', '.join(sorted(clash))}, which carries the person's credential")
    known = grant_names(proxy)
    for name, definition in proxy.vars.items():
        if len(definition) != 1 or next(iter(definition)) not in VAR_FUNCTIONS:
            raise ConfigError(f'vars.{name}: one of {sorted(VAR_FUNCTIONS)} expected, e.g. {{base64: "{{user}}:{{token}}"}}')
        _known(f"vars.{name}", definition, known)
        known = known | {name}
    _known("upstream_headers", proxy.upstream_headers, known)
    if proxy.revoke:
        # what only an exchange gave may be used too: a login without it is not revoked (login.build_hooks)
        _known("revoke", proxy.revoke.model_dump(), known.union(*form_ways(proxy)))
        if login.verify:
            minted = login.exchange.taken - form_ways(proxy)[0] if login.exchange else set()
            if not placeholders(proxy.revoke.model_dump()) & minted:
                raise ConfigError("revoke would also revoke a key the person pasted: use a variable only login.exchange takes, e.g. the new key's id")
    if proxy.login.oidc and (credential := proxy.login.oidc.credential):
        _known("login.oidc.credential.request", credential.request.model_dump(), CREDENTIAL_INPUTS)
        if credential.renew and "access_token" in placeholders(credential.request.model_dump()):
            raise ConfigError(
                "login.oidc.credential.renew: the request uses {access_token}, and the provider's access "
                "token is never kept, so the credential can only be made at the sign-in; renew needs a "
                "request with only {user}, the environment and literals"
            )
    if login.exchange:
        have = (set(login.exchange.fields) or every) | LOGIN_INPUTS
        for n, step in enumerate(login.exchange.steps):
            _known(f"login.exchange.steps.{n}.request", step.request.model_dump(), have)
            have |= set(step.take)
    if login.verify:
        _known("login.verify.request", login.verify.request.model_dump(), set(login.verify.fields) or every)


# What every exchange may use besides the form: the connecting app's name, today, four random hex digits.
LOGIN_INPUTS = {"client_name", "date", "random"}


def _known(where: str, value: Any, known: set[str]) -> None:
    try:
        names = placeholders(value)
    except ValueError as e:
        raise ConfigError(f"{where}: {e}") from None
    if unknown := names - known:
        raise ConfigError(
            f"{where} uses {', '.join('{' + n + '}' for n in sorted(unknown))}, which is not defined here (known: {', '.join(sorted(known)) or 'none'})"
        )


def _resolve_paths(data: Any, base: Path) -> None:
    """Files the config names are relative to it, wherever the process was started."""

    def at(*keys: str) -> Any:
        node = data
        for key in keys:
            node = node.get(key) if isinstance(node, dict) else None
        return node

    for node, key in ((at("theme"), "logo"), (at("openapi", "spec"), "file"), (at("openapi", "spec"), "bundled")):
        if isinstance(node, dict) and isinstance(node.get(key), str):
            node[key] = str(base / node[key])
    if isinstance(overlays := at("openapi", "overlays"), list):
        at("openapi")["overlays"] = [str(base / str(p)) for p in overlays]


def load_service_config(path: Path, env: Mapping[str, str]) -> ServiceConfig:
    """Read and check the YAML file, with `${NAME}` filled from `env`; anything wrong is a ConfigError that says where."""
    try:
        text = path.read_text()
    except OSError as e:
        raise ConfigError(f"can't read the config file {path} (SESAMCP_CONFIG): {e.strerror}") from None
    try:
        data = yaml.safe_load(_substitute(text, env))
    except yaml.YAMLError as e:
        raise ConfigError(f"{path} is not valid YAML{yaml_where(e)}") from None
    try:
        _resolve_paths(data, path.parent)
        proxy = ServiceConfig.model_validate(data or {})
    except ValidationError as e:
        problems = "; ".join(f"{'.'.join(map(str, err['loc'])) or 'file'}: {err['msg']}" for err in e.errors())
        raise ConfigError(f"{path}: {problems}") from None
    _check(proxy)
    return proxy


def load_proxy_hops(env: Mapping[str, str]) -> int:
    """How many proxies stand before the service (MCP_PROXY_HOPS): whose entry in X-Forwarded-For is the client."""
    raw = env.get("MCP_PROXY_HOPS", "").strip() or "1"
    if not re.fullmatch(r"[1-9]", raw):
        raise ConfigError(f"MCP_PROXY_HOPS must be a number from 1 to 9, got {raw!r}")
    return int(raw)


def load_config(env: Mapping[str, str] = os.environ) -> Config:
    """The whole configuration from the environment: the URLs and secret, and the YAML file SESAMCP_CONFIG names."""
    base_url = _required(env, "MCP_BASE_URL", "the proxy's public URL, which is also the OAuth issuer, e.g. https://mcp.example.com").rstrip("/")
    try:
        validate_issuer_url(AnyHttpUrl(base_url))
    except ValueError as e:
        raise ConfigError(f"MCP_BASE_URL={base_url!r} is not a valid OAuth issuer (https, no query or fragment; plain http only for localhost): {e}") from None
    secret = _required(env, "MCP_OAUTH_SECRET", "it encrypts the stored logins; generate one with `openssl rand -hex 32`")
    raw_port = env.get("MCP_PORT", "").strip() or "8081"
    try:
        port = int(raw_port)
    except ValueError:
        raise ConfigError(f"MCP_PORT must be an integer, got {raw_port!r}") from None
    path = Path(env.get("SESAMCP_CONFIG", "").strip() or "/config/sesamcp.yaml")
    return Config(service=load_service_config(path, env), base_url=base_url, oauth_secret=secret, port=port, proxy_hops=load_proxy_hops(env))

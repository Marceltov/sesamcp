"""The pages a person sees during login: the form, and the dead ends that explain a broken flow."""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from html import escape
from typing import Literal
from urllib.parse import urlsplit

from starlette.responses import HTMLResponse

from sesamcp.signin.icons import FIELD_ICONS, FieldIcon, icon

# Cobalt on ink, the docs site's colours; light and dark follow the browser. No JavaScript, no web fonts and
# nothing loaded from elsewhere: the page sits in an OAuth flow and stands on its own.
_STYLE = (
    ":root{--accent:#2348a8;--accent-hover:#1b2f73;--ink:#121a2b;--muted:#4a5570;--line:#c9d1e0;--hair:rgba(18,26,43,.1);"
    "--bg:#edf1f8;--card:#fff;--field:#fff;--danger:#a3261b;--danger-bg:#fdf0ee;--focus:#1b2f73;--on-accent:#fff;"
    '--font:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;--font-heading:"Iowan Old Style",Charter,Georgia,serif;'
    "--font-eyebrow:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;--radius:14px;--radius-sm:8px;--logo-height:2.25rem;"
    "color-scheme:light dark}"
    "@media (prefers-color-scheme:dark){:root{--accent:#9db6ff;--accent-hover:#c7d5ff;--ink:#e3e7ef;--muted:#a7b0c4;"
    "--line:#3a4560;--hair:rgba(227,231,239,.1);--bg:hsl(224 26% 9%);--card:hsl(224 24% 13%);--field:hsl(224 26% 10%);"
    "--danger:#ffb4a8;--danger-bg:rgba(255,120,100,.1);--focus:#9db6ff;--on-accent:hsl(224 26% 9%)}}"
    "*{box-sizing:border-box}"
    "body{margin:0;min-height:100vh;display:grid;place-items:center;padding:1.5rem 1rem;background:var(--bg);"
    "color:var(--ink);font:16px/1.55 var(--font)}"
    ".card{width:100%;max-width:26rem;background:var(--card);border:1px solid var(--hair);border-radius:var(--radius);"
    "padding:2rem 1.75rem;box-shadow:0 1px 2px rgba(18,26,43,.04),0 12px 32px -12px rgba(18,26,43,.18)}"
    ".eyebrow{margin:0 0 .35rem;font:600 .72rem/1.2 var(--font-eyebrow);"
    "letter-spacing:.08em;text-transform:uppercase;color:var(--muted)}"
    "h1{margin:0 0 1rem;font:600 1.85rem/1.15 var(--font-heading);letter-spacing:-.01em;"
    "overflow-wrap:anywhere}"
    "h2{margin:0 0 .5rem;font-size:1.1rem;line-height:1.35}p{margin:0 0 1rem}"
    ".consent{color:var(--muted)}.consent b{color:var(--ink);font-weight:600}"
    ".host{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.92em;overflow-wrap:anywhere}"
    ".warn{color:var(--ink);font-weight:600}"
    ".error{margin:0 0 1.25rem;padding:.7rem .9rem;border-radius:var(--radius-sm);border-left:3px solid var(--danger);"
    "background:var(--danger-bg);color:var(--danger);font-weight:500}"
    "form{margin:1.5rem 0 0}.field{margin:0 0 1.5rem}details .field{margin-bottom:1rem}"
    ".icon{flex:none;width:1em;height:1em;vertical-align:-.125em}"
    ".head{display:flex;gap:1rem;justify-content:space-between;align-items:center;flex-wrap:wrap;margin:0 0 .5rem}"
    "label{display:inline-flex;gap:.45rem;align-items:center;font-weight:600;font-size:.94rem}"
    "label .icon{color:var(--accent)}"
    ".head a{display:inline-flex;gap:.25rem;align-items:center;font-size:.88rem;font-weight:600;color:var(--accent);"
    "text-underline-offset:.15em}"
    ".hint,.path,.bullets{margin:0 0 .6rem;font-size:.88rem;color:var(--muted)}"
    ".path{display:flex;flex-wrap:wrap;gap:.3rem;align-items:center}.path .icon{color:var(--muted)}"
    ".path span{color:var(--ink);font-weight:500}"
    ".bullets p{display:flex;gap:.45rem;align-items:center;margin:0 0 .2rem}"
    ".bullets ul{margin:0;padding-left:2.4rem;color:var(--ink)}.bullets li{margin:.1rem 0}"
    ".bullets li::marker{color:var(--accent)}"
    "input{display:block;width:100%;margin-top:.85rem;padding:.65rem .8rem;font:inherit;font-weight:400;"
    "color:var(--ink);background:var(--field);border:1px solid var(--line);border-radius:var(--radius-sm)}"
    "input:focus-visible,button:focus-visible,summary:focus-visible{outline:2px solid var(--focus);outline-offset:2px;"
    "border-color:var(--accent)}"
    "details{margin:0 0 1rem;border:1px solid var(--hair);border-radius:var(--radius-sm);padding:.6rem .85rem}"
    "details[open]{padding-bottom:.1rem}"
    "summary{display:flex;gap:.6em;align-items:baseline;cursor:pointer;font-size:.92rem;font-weight:600;"
    "color:var(--muted);list-style:none}summary::-webkit-details-marker{display:none}"
    'summary::before{content:"";flex:none;display:inline-block;width:.45em;height:.45em;margin-bottom:.12em;'
    "border:solid currentColor;border-width:0 2px 2px 0;transform:rotate(-45deg);transition:transform .15s}"
    "details[open] summary{margin-bottom:.85rem}details[open] summary::before{transform:rotate(45deg)}"
    "button{display:flex;gap:.5rem;align-items:center;justify-content:center;width:100%;margin-top:.25rem;"
    "padding:.75rem 1rem;font:inherit;font-weight:600;line-height:1.2;"
    "color:var(--on-accent);background:var(--accent);border:0;border-radius:var(--radius-sm);cursor:pointer}"
    "button:hover{background:var(--accent-hover)}"
    "button.quiet{background:none;color:var(--accent);padding:.25rem 1rem}button.quiet:hover{background:none;color:var(--accent-hover)}"
    ".steps p{padding-left:.9rem;border-left:2px solid var(--hair)}"
    ".steps b{display:block;font-size:.8rem;letter-spacing:.06em;text-transform:uppercase;color:var(--muted)}"
    ".logo{display:block;height:var(--logo-height);max-width:100%;background:var(--ink)}"
    "img.logo{background:none}.brand{display:flex;gap:.75rem;align-items:center}"
    ".sr{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}"
    "@media (prefers-reduced-motion:reduce){summary::before{transition:none}}"
)

# What a theme may set: the page's own CSS variables, nothing else.
THEME_VARIABLES = frozenset(
    {
        "accent",
        "accent-hover",
        "ink",
        "muted",
        "line",
        "hair",
        "bg",
        "card",
        "field",
        "danger",
        "danger-bg",
        "focus",
        "on-accent",
        "font",
        "font-heading",
        "font-eyebrow",
        "radius",
        "radius-sm",
        "logo-height",
    }
)
# Colours, lengths and font lists; no ";", braces or angle brackets that could end the rule, and no url().
_SAFE_VALUE = re.compile(r"""[A-Za-z0-9#\s.,%()"'+\-/]+""")
_DATA_URI = re.compile(r"data:image/[a-z0-9.+-]+;base64,[A-Za-z0-9+/]+=*")


@dataclass(frozen=True)
class PageTheme:
    """How the login and dead-end pages look, in the service's own design.

    `light` and `dark` override the page's CSS variables (`THEME_VARIABLES`, without the leading `--`); `dark` applies
    when the browser prefers dark, on top of `light`. Fonts, radii and the logo's height are set in `light` and hold
    for both. `logo` is a monochrome logo as a `data:image/...;base64,` URI, drawn in the ink colour so it follows light
    and dark, in place of the service name (which stays the heading for screen readers); `logo_ratio` is its width
    divided by its height. A logo in colour (an app icon) sets `logo_tint=False` and is drawn as it is; `logo_name=True`
    shows the service name beside the logo instead of only to screen readers. The page still loads nothing from
    elsewhere."""

    light: Mapping[str, str] = field(default_factory=dict)
    dark: Mapping[str, str] = field(default_factory=dict)
    logo: str | None = None
    logo_ratio: float | None = None
    logo_tint: bool = True
    logo_name: bool = False

    def __post_init__(self):
        """Refuse a variable the pages don't know, and any value that could break out of the stylesheet."""
        for scheme in (self.light, self.dark):
            for name, value in scheme.items():
                if name not in THEME_VARIABLES:
                    raise ValueError(f"PageTheme: unknown variable {name!r}; known: {', '.join(sorted(THEME_VARIABLES))}")
                if not _SAFE_VALUE.fullmatch(value) or "url(" in value.lower():
                    raise ValueError(f"PageTheme: value of {name!r} is not a plain CSS value: {value!r}")
        if self.logo is not None:
            if not _DATA_URI.fullmatch(self.logo):
                raise ValueError("PageTheme: logo must be a data:image/...;base64, URI")
            if not self.logo_ratio or self.logo_ratio <= 0:
                raise ValueError("PageTheme: a logo needs logo_ratio (its width divided by its height)")

    def css(self) -> str:
        """The theme's variables as CSS for the page's style element: light, and dark under prefers-color-scheme."""
        css = ""
        if self.light:
            css += ":root{" + ";".join(f"--{k}:{v}" for k, v in self.light.items()) + "}"
        if self.dark:
            css += "@media (prefers-color-scheme:dark){:root{" + ";".join(f"--{k}:{v}" for k, v in self.dark.items()) + "}}"
        if self.logo and not self.logo_tint:
            css += f".logo{{aspect-ratio:{self.logo_ratio:.4f}}}"
        elif self.logo:
            mask = f'url("{self.logo}") left center/contain no-repeat'
            css += f".logo{{aspect-ratio:{self.logo_ratio:.4f};-webkit-mask:{mask};mask:{mask}}}"
        return css


@dataclass(frozen=True)
class LoginField:
    """One input of the login form. Every value reaches `check_login` as a string ("" when left empty).

    `hint` is a sentence shown above the input. Fields with the same `group` go into one collapsed
    section, titled by the group, after the ungrouped fields: an alternative way to log in that most
    people don't need, such as an API token for single-sign-on accounts.

    Where the value comes from: `icon` (key, lock, user or mail) stands before the label; `link` is a
    `(text, url)` pair on the label's line, opening in a new tab; `path` is the way there in the service's
    UI, e.g. `("Settings", "Security", "API tokens")`; `bullets` is a `(label, items)` list of what the value
    needs, e.g. `("Scopes", ("read", "draft"))`."""

    name: str
    label: str
    type: Literal["text", "password", "email"] = "text"
    required: bool = False
    autocomplete: str | None = None
    inputmode: str | None = None
    hint: str | None = None
    group: str | None = None
    icon: FieldIcon | None = None
    link: tuple[str, str] | None = None
    path: tuple[str, ...] = ()
    bullets: tuple[str, tuple[str, ...]] | None = None

    def __post_init__(self):
        """Refuse an unknown icon, and a link that isn't http(s)."""
        if self.icon is not None and self.icon not in FIELD_ICONS:
            raise ValueError(f"LoginField.icon must be one of {', '.join(sorted(FIELD_ICONS))}, not {self.icon!r}")
        if self.link and urlsplit(self.link[1]).scheme not in ("https", "http"):
            raise ValueError(f"LoginField.link must be an http(s) URL, not {self.link[1]!r}")


def _page(service_name: str, eyebrow: str, inner: str, status: int, theme: PageTheme | None = None) -> HTMLResponse:
    e = escape(service_name)
    style = _STYLE + (theme.css() if theme else "")
    heading = e
    if theme and theme.logo:
        logo = f'<img class="logo" src="{escape(theme.logo)}" alt="">' if not theme.logo_tint else '<span class="logo" aria-hidden="true"></span>'
        heading = f'<span class="brand">{logo}<span>{e}</span></span>' if theme.logo_name else f'{logo}<span class="sr">{e}</span>'
    body = (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{e} login</title><style>{style}</style></head><body>"
        f'<main class="card"><p class="eyebrow">{escape(eyebrow)}</p><h1>{heading}</h1>{inner}</main></body></html>'
    )
    # DENY framing so the form can't be clickjacked. Under no-referrer a browser would send `Origin: null` with
    # the page's own form.
    return HTMLResponse(
        body,
        status_code=status,
        headers={
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "same-origin",
            "Cache-Control": "no-store",
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'; base-uri 'none'",
        },
    )


def _input(field: LoginField, first: bool) -> str:
    fid = escape(f"f-{field.name}")
    attrs = [f'id="{fid}"', f'name="{escape(field.name)}"', f'type="{field.type}"']
    if field.required:
        attrs.append("required")
    if field.autocomplete:
        attrs.append(f'autocomplete="{escape(field.autocomplete)}"')
    if field.inputmode:
        attrs.append(f'inputmode="{escape(field.inputmode)}"')
    parts = [p for p, on in (("hint", field.hint), ("path", field.path), ("bullets", field.bullets)) if on]
    if parts:
        attrs.append(f'aria-describedby="{" ".join(f"{fid}-{p}" for p in parts)}"')
    if first:
        attrs.append("autofocus")
    label = (icon(field.icon) if field.icon else "") + escape(field.label)
    link = ""
    if field.link:
        text, url = field.link
        link = f'<a href="{escape(url)}" target="_blank" rel="noopener noreferrer">{escape(text)}{icon("arrow-up-right")}</a>'
    about = f'<p class="hint" id="{fid}-hint">{escape(field.hint)}</p>' if field.hint else ""
    if field.path:
        steps = icon("chevron-right").join(f"<span>{escape(step)}</span>" for step in field.path)
        about += f'<p class="path" id="{fid}-path">{icon("mouse-pointer-click")}{steps}</p>'
    if field.bullets:
        title, items = field.bullets
        about += (
            f'<div class="bullets" id="{fid}-bullets"><p>{icon("shield-check")}{escape(title)}</p>'
            f"<ul>{''.join(f'<li>{escape(i)}</li>' for i in items)}</ul></div>"
        )
    return f'<div class="field"><div class="head"><label for="{fid}">{label}</label>{link}</div>{about}<input {" ".join(attrs)}></div>'


EMAIL_FIELD = LoginField("email", "Email address", type="email", required=True, autocomplete="email", icon="mail")
CODE_FIELD = LoginField("code", "Code from the mail", required=True, autocomplete="one-time-code", inputmode="numeric", icon="key")


def _inputs(fields: Sequence[LoginField]) -> str:
    """Ungrouped fields in order, then one collapsed section per group, in order of first appearance.
    The first ungrouped field gets the focus; a field inside a closed section can't take it."""
    plain = [f for f in fields if not f.group]
    groups: dict[str, list[LoginField]] = {}
    for f in fields:
        if f.group:
            groups.setdefault(f.group, []).append(f)
    html = "".join(_input(f, i == 0) for i, f in enumerate(plain))
    for title, members in groups.items():
        html += f"<details><summary>{escape(title)}</summary>{''.join(_input(f, False) for f in members)}</details>"
    return html


def login_page(
    *,
    service_name: str,
    fields: Sequence[LoginField],
    pending_id: str,
    client_name: str,
    redirect_host: str,
    error: str = "",
    status: int = 200,
    oidc_name: str | None = None,
    theme: PageTheme | None = None,
    form_group: str = "Use an API key or password instead",
    oidc_extra: str = "",
    action: str = "",
    note: str = "",
    email: bool = False,
) -> HTMLResponse:
    """Who is asking, where the code goes, and the ways in. With `oidc_name` a button continues at that
    provider; with fields a form follows (collapsed under `form_group` when there is a button too). Each
    button names its way (`way=oidc` or `way=form`), so the server takes exactly the one pressed.
    With `email` the page leads with a field for the address a code is sent to.
    `oidc_extra` is markup placed before the provider's button (the "link a different key" box); `action` is
    where the form posts (default: this page); `note` is a sentence shown above the form."""
    err = f'<p class="error" role="alert">{escape(error)}</p>' if error else ""
    hidden = f'<input type="hidden" name="id" value="{escape(pending_id)}">'
    ways = ""
    if oidc_name:
        ways += f'<form method="post">{hidden}{oidc_extra}<button name="way" value="oidc">{icon("log-in")}Continue with {escape(oidc_name)}</button></form>'
    if email:
        ways += (
            f'<form method="post">{hidden}{_input(EMAIL_FIELD, True)}{oidc_extra}<button name="way" value="email">{icon("mail")}Send me a code</button></form>'
        )
    if fields:
        target = f' action="{escape(action)}"' if action else ""
        form = f'<form method="post"{target}>{hidden}{_inputs(fields)}<button name="way" value="form">{icon("log-in")}Authorize</button></form>'
        ways += f"<details{' open' if error else ''}><summary>{escape(form_group)}</summary>{form}</details>" if oidc_name or email else form
    return _page(
        service_name,
        "Sign in",
        f'{err}<p class="consent"><b>{escape(client_name)}</b> wants access to your {escape(service_name)}. '
        f'After login you will be sent to <b class="host">{escape(redirect_host)}</b>. '
        '<span class="warn">Only continue if you started this.</span></p>' + (f'<p class="consent">{escape(note)}</p>' if note else "") + ways,
        status,
        theme,
    )


def code_page(
    *, service_name: str, round_id: str, address: str, client_name: str, redirect_host: str, error: str = "", status: int = 200, theme: PageTheme | None = None
) -> HTMLResponse:
    """Where the code from the mail is typed in. It looks the same for an address that got none."""
    err = f'<p class="error" role="alert">{escape(error)}</p>' if error else ""
    start = f'<form method="post" action="/login/code"><input type="hidden" name="id" value="{escape(round_id)}">'
    return _page(
        service_name,
        "Sign in",
        f'{err}<p class="consent">If <b>{escape(address)}</b> may sign in, a code is on its way there. Type it in here, '
        "in this browser; you can read the mail on any device.</p>"
        f'<p class="consent">It lets <b>{escape(client_name)}</b> use your {escape(service_name)} and sends you to '
        f'<b class="host">{escape(redirect_host)}</b>. <span class="warn">Only continue if you started this.</span></p>'
        f'{start}{_input(CODE_FIELD, True)}<button name="way" value="code">{icon("log-in")}Authorize</button></form>'
        f'{start}<button class="quiet" name="way" value="again">Send a new code</button></form>',
        status,
        theme,
    )


def dead_end_page(service_name: str, heading: str, what: str, status: int, *, interrupted: bool = True, theme: PageTheme | None = None) -> HTMLResponse:
    """A login that can't continue from here. The usual cause is the MCP client interrupting its own
    flow (claude.ai asking you to log in to claude.ai partway through, then dropping the finished login),
    so say that it isn't the server's fault and give the fix. With `interrupted=False` (the sign-in at an
    identity provider failed) only `what` is shown, which names the cause and the next step."""
    steps = (
        (
            '<div class="steps">'
            "<p><b>Why</b>Your app most likely interrupted its own login, for example by asking you to "
            "log in to the app itself partway through, and then lost track of this one. Nothing is wrong "
            "with this server.</p><p><b>Fix</b>Go back to your app and use its Reconnect button, or "
            "remove the connector and add it again. Being logged in to the app first avoids the "
            "interruption.</p></div>"
        )
        if interrupted
        else ""
    )
    return _page(service_name, "Login can't continue", f'<h2>{escape(heading)}</h2><p class="consent">{escape(what)}</p>{steps}', status, theme)

import re

import pytest
from sesamcp.signin.pages import LoginField, PageTheme, dead_end_page, login_page

FIELDS = [
    LoginField("email", "Email", type="email", required=True),
    LoginField("one_time_password", "2FA code", autocomplete="one-time-code", inputmode="numeric"),
]


def page(**kw):
    """The sign-in page, with these arguments changed."""
    args = dict(service_name="InvoiceNinja", fields=FIELDS, pending_id="p1", client_name="claude.ai", redirect_host="claude.ai")
    return login_page(**{**args, **kw})


def inputs(html: str) -> list[str]:
    """The page's input elements."""
    return re.findall(r"<input [^>]*>", html)


def test_fields_render_in_order_with_attributes():
    found = [i for i in inputs(page().body.decode()) if 'type="hidden"' not in i]
    assert len(found) == 2
    assert 'name="email"' in found[0] and 'type="email"' in found[0] and "required" in found[0]
    assert "autofocus" in found[0] and "autofocus" not in found[1]
    assert 'name="one_time_password"' in found[1] and 'autocomplete="one-time-code"' in found[1]
    assert 'inputmode="numeric"' in found[1] and "required" not in found[1] and 'type="text"' in found[1]


def test_everything_user_supplied_is_escaped():
    html = page(client_name="<script>x</script>", error="<b>bad</b>", pending_id='a"b').body.decode()
    assert "<script>x" not in html and "&lt;script&gt;x" in html
    assert "<b>bad</b>" not in html and "&lt;b&gt;bad" in html
    assert 'value="a&quot;b"' in html


def test_pages_cannot_be_framed():
    assert page().headers["x-frame-options"] == "DENY"
    assert dead_end_page("InvoiceNinja", "Gone", "Link expired.", 400).headers["x-frame-options"] == "DENY"


def test_page_names_the_service_and_redirect_host():
    html = page(redirect_host="example.org").body.decode()
    assert "claude.ai</b> wants access to your InvoiceNinja" in html and "example.org" in html
    assert "<title>InvoiceNinja login</title>" in html


def test_error_and_status():
    r = page(error="Wrong password.", status=401)
    assert r.status_code == 401 and "Wrong password." in r.body.decode()
    dead = dead_end_page("X", "Login link expired", "Links work once.", 400)
    assert dead.status_code == 400 and "Reconnect" in dead.body.decode()


def test_hint_and_group_render_as_a_collapsed_section():
    fields = [
        LoginField("username", "Username"),
        LoginField("token", "API token", type="password", group="Signed in through single sign-on?", hint="Paste the API token <from My Profile>."),
    ]
    html = page(fields=fields).body.decode()
    details = html[html.index("<details>") : html.index("</details>")]
    assert "<summary>Signed in through single sign-on?</summary>" in details
    assert 'name="token"' in details and 'name="username"' not in details
    assert "Paste the API token &lt;from My Profile&gt;." in details
    assert html.index('name="username"') < html.index("<details>") < html.index("<button")


def test_fields_of_one_group_share_one_section():
    fields = [LoginField("a", "A", group="More"), LoginField("b", "B"), LoginField("c", "C", group="More")]
    html = page(fields=fields).body.decode()
    assert html.count("<details>") == 1
    assert html.index('name="b"') < html.index("<details>") < html.index('name="a"') < html.index('name="c"')


def test_page_is_self_contained_and_themed():
    for html in (page(error="No.").body.decode(), dead_end_page("X", "Gone", "Expired.", 400).body.decode()):
        assert "<script" not in html and "http://" not in html and "https://" not in html
        assert "prefers-color-scheme:dark" in html and ":focus-visible" in html


def test_error_is_announced_and_the_warning_stands_out():
    html = page(error="Wrong password.").body.decode()
    assert '<p class="error" role="alert">Wrong password.</p>' in html
    assert '<span class="warn">Only continue if you started this.</span>' in html
    assert html.index('class="error"') < html.index("<form")


def test_dead_end_says_why_and_how_to_fix():
    html = dead_end_page("X", "Login link expired", "Links work once.", 400).body.decode()
    assert "<b>Why</b>" in html and "<b>Fix</b>" in html and "Login can&#x27;t continue" in html


# -- PageTheme ----------------------------------------------------------------------------------

SVG = "data:image/svg+xml;base64,PHN2Zy8+"


def test_without_a_theme_the_page_is_unchanged():
    assert page().body == page(theme=None).body == page(theme=PageTheme()).body


def test_theme_overrides_variables_for_light_and_dark():
    html = page(theme=PageTheme(light={"accent": "#0f172a", "font": "Inter, system-ui"}, dark={"accent": "#3b6cf0"})).body.decode()
    assert ":root{--accent:#0f172a;--font:Inter, system-ui}" in html
    assert "@media (prefers-color-scheme:dark){:root{--accent:#3b6cf0}}" in html
    # The overrides come after the defaults, so they win.
    assert html.index("--accent:#0f172a") > html.index("--accent:#2348a8")


def test_theme_rejects_unknown_variables_and_unsafe_values():
    with pytest.raises(ValueError, match="accnt"):
        PageTheme(light={"accnt": "#000"})
    for bad in ["#000;}body{display:none", "red</style><script>", "url(https://x)"]:
        with pytest.raises(ValueError):
            PageTheme(dark={"ink": bad})


def test_logo_replaces_the_heading_text_visibly_but_not_for_screen_readers():
    html = page(theme=PageTheme(logo=SVG, logo_ratio=598 / 166)).body.decode()
    assert '<h1><span class="logo" aria-hidden="true"></span><span class="sr">InvoiceNinja</span></h1>' in html
    assert f'mask:url("{SVG}")' in html and "aspect-ratio:3.6024" in html


def test_logo_must_be_a_data_uri_with_a_ratio():
    with pytest.raises(ValueError, match="data:"):
        PageTheme(logo="https://example.com/logo.svg", logo_ratio=2)
    with pytest.raises(ValueError, match="logo_ratio"):
        PageTheme(logo=SVG)
    with pytest.raises(ValueError):
        PageTheme(logo='data:image/svg+xml;base64,")}body{x', logo_ratio=2)


def test_dead_end_pages_carry_the_theme():
    html = dead_end_page("InvoiceNinja", "Gone", "Link expired.", 400, theme=PageTheme(light={"bg": "#fff"})).body.decode()
    assert ":root{--bg:#fff}" in html


def test_a_field_says_where_its_value_comes_from():
    field = LoginField(
        "token",
        "API token",
        icon="key",
        link=("Open MailFlow", "https://mail.example.org/?a=1&b=2"),
        path=("Settings", "<Security>"),
        bullets=("Scopes", ("read", "draft")),
    )
    html = page(fields=[field]).body.decode()
    assert ('<a href="https://mail.example.org/?a=1&amp;b=2" target="_blank" rel="noopener noreferrer">Open MailFlow') in html
    assert "<span>&lt;Security&gt;</span>" in html
    assert "<li>read</li><li>draft</li>" in html
    assert html.index('<label for="f-token">') < html.index("Open MailFlow") < html.index("Settings") < html.index("Scopes") < html.index('name="token"')
    assert 'aria-describedby="f-token-path f-token-bullets"' in html
    assert "→" not in html and "↗" not in html  # arrows are icons, never characters
    assert html.count('aria-hidden="true" viewBox') >= 5  # key, link, path, scopes, button


def test_field_icon_and_link_are_checked():
    with pytest.raises(ValueError):
        LoginField("token", "API token", icon="rocket")
    with pytest.raises(ValueError):
        LoginField("token", "API token", link=("x", "javascript:alert(1)"))


def test_a_colour_logo_is_drawn_as_is_beside_the_name():
    logo = "data:image/svg+xml;base64,PHN2Zy8+"
    html = page(theme=PageTheme(logo=logo, logo_ratio=1, logo_tint=False, logo_name=True)).body.decode()
    assert f'<img class="logo" src="{logo}" alt="">' in html and "mask:" not in html
    assert '<span class="brand">' in html and '<span class="sr">' not in html

import textwrap

import pytest
from argon2 import PasswordHasher
from sesamcp.config import Config, ConfigError, load_config, parse_users

HASH = PasswordHasher().hash("pw")

USERS = """
service_name: OpenBB
upstream: http://mcp:8001/mcp
fields:
  - {name: user, label: User, required: true}
  - {name: password, label: Password, type: password, required: true}
login:
  users: ${USERS}
"""


@pytest.fixture
def env(tmp_path):
    """Makes the environment for a config file of this YAML, with these variables added."""

    def make(yaml: str, **extra) -> dict:
        path = tmp_path / "proxy.yaml"
        path.write_text(textwrap.dedent(yaml))
        return {"SESAMCP_CONFIG": str(path), "MCP_BASE_URL": "https://proxy.example/", "MCP_OAUTH_SECRET": "s", "USERS": f"marcel:{HASH}", **extra}

    return make


def test_minimal_users_config_loads(env):
    config = load_config(env(USERS))
    assert isinstance(config, Config)
    assert config.service.login.kind == "users"
    assert config.base_url == "https://proxy.example"
    assert config.port == 8081


def test_mcp_proxy_config_is_ignored(env, monkeypatch):
    e = env(USERS)
    e["MCP_PROXY_CONFIG"] = e.pop("SESAMCP_CONFIG")
    with pytest.raises(ConfigError, match=r"/config/sesamcp\.yaml"):
        load_config(e)


@pytest.mark.parametrize("key", ["token_prefix", "store_salt"])
def test_prefix_and_salt_are_not_settings(env, key):
    with pytest.raises(ConfigError, match=key):
        load_config(env(USERS + f"{key}: x\n"))


def test_env_reference_is_substituted(env):
    assert load_config(env(USERS)).service.login.users == f"marcel:{HASH}"


def test_unset_env_reference_is_an_error(env):
    e = env(USERS)
    del e["USERS"]
    with pytest.raises(ConfigError, match="USERS"):
        load_config(e)


def test_unknown_key_is_an_error(env):
    with pytest.raises(ConfigError, match="colour"):
        load_config(env(USERS + "colour: red\n"))


def test_two_login_kinds_is_an_error(env):
    with pytest.raises(ConfigError, match="at most one"):
        load_config(env(USERS + "  upstream: {}\n"))


def test_no_login_kind_is_an_error(env):
    with pytest.raises(ConfigError, match="needs one of"):
        load_config(env(USERS.replace("  users: ${USERS}", "  {}")))  # noqa: RUF027 - ${USERS} is the config's environment placeholder, not an f-string


def test_static_tokens_with_users_is_an_error(env):
    with pytest.raises(ConfigError, match="static_tokens"):
        load_config(env(USERS + "static_tokens: token\n"))


def test_unknown_placeholder_is_an_error(env):
    with pytest.raises(ConfigError, match="nope"):
        load_config(env(USERS + 'upstream_headers: {Authorization: "{nope}"}\n'))


def test_users_mode_can_reference_only_the_user(env):
    with pytest.raises(ConfigError, match="password"):
        load_config(env(USERS + 'upstream_headers: {X-Pass: "{password}"}\n'))
    assert load_config(env(USERS + 'upstream_headers: {X-User: "{user}"}\n')).service.upstream_headers


def test_known_placeholders_are_accepted(env):
    upstream = USERS.replace("users: ${USERS}", "upstream: {}")  # noqa: RUF027 - ${USERS} is the config's environment placeholder, not an f-string
    yaml = upstream + textwrap.dedent("""\
        vars: {basic: {base64: "{user}:{password}"}}
        upstream_headers: {Authorization: "Basic {basic}"}
        """)
    assert load_config(env(yaml)).service.upstream_headers == {"Authorization": "Basic {basic}"}


def test_users_must_be_argon2id(env):
    with pytest.raises(ConfigError, match="argon2id"):
        load_config(env(USERS, USERS="marcel:plaintext"))
    with pytest.raises(ConfigError, match="no users"):
        load_config(env(USERS, USERS=" "))


def test_parse_users_splits_on_whitespace():
    assert "," in HASH  # the hashes carry commas, so commas can't separate entries
    assert parse_users(f" marcel:{HASH}\nfabi:{HASH} ") == {"marcel": HASH, "fabi": HASH}
    assert parse_users(f"marcel:{HASH} fabi:{HASH}") == {"marcel": HASH, "fabi": HASH}


@pytest.mark.parametrize("name", ["MCP_BASE_URL", "MCP_OAUTH_SECRET"])
def test_missing_required_names_it(env, name):
    e = env(USERS)
    del e[name]
    with pytest.raises(ConfigError, match=name):
        load_config(e)


def test_missing_config_file_names_it(env, tmp_path):
    with pytest.raises(ConfigError, match=r"nothere\.yaml"):
        load_config({**env(USERS), "SESAMCP_CONFIG": str(tmp_path / "nothere.yaml")})


def test_base_url_must_be_valid_issuer(env):
    with pytest.raises(ConfigError, match="MCP_BASE_URL"):
        load_config({**env(USERS), "MCP_BASE_URL": "http://x.example"})
    assert load_config({**env(USERS), "MCP_BASE_URL": "http://localhost:8081"}).base_url == "http://localhost:8081"


def test_port_must_be_int(env):
    with pytest.raises(ConfigError, match="MCP_PORT"):
        load_config({**env(USERS), "MCP_PORT": "eighty"})
    assert load_config({**env(USERS), "MCP_PORT": "9000"}).port == 9000


TOKEN_FORM = """
service_name: MailFlow
upstream: http://mcp:8082/mcp
fields:
  - name: token
    label: API token
    type: password
    icon: key
    link: {text: Open MailFlow, url: "LINK"}
    path: [Settings, Security, API tokens]
    bullets: {label: Scopes, items: [read, draft]}
login:
  upstream: {}
upstream_headers: {Authorization: "Bearer {token}"}
"""


def test_theme_and_field_extras_load(env, tmp_path):
    logo = tmp_path / "logo.svg"
    logo.write_text('<svg xmlns="http://www.w3.org/2000/svg"/>')
    yaml = TOKEN_FORM.replace("LINK", "https://mail.example.org/") + (
        f"theme: {{light: {{accent: '#5340d6'}}, dark: {{accent: '#9b82ff'}}, logo: {logo}, logo_ratio: 1, logo_tint: false, logo_name: true}}\n"
    )
    proxy = load_config(env(yaml)).service
    theme = proxy.theme.page_theme
    assert theme.light == {"accent": "#5340d6"} and theme.logo.startswith("data:image/svg+xml;base64,")
    assert not theme.logo_tint and theme.logo_name
    field = proxy.fields[0].to_login_field()
    assert field.icon == "key" and field.link == ("Open MailFlow", "https://mail.example.org/")
    assert field.path == ("Settings", "Security", "API tokens") and field.bullets == ("Scopes", ("read", "draft"))


@pytest.mark.parametrize(
    "extra, match",
    [
        ("theme: {light: {accent: 'red;}'}}\n", "accent"),
        ("theme: {light: {colour: red}}\n", "colour"),
        ("theme: {logo: /nonexistent/logo.svg, logo_ratio: 1}\n", "logo"),
        ("theme: {logo: /etc/hostname, logo_ratio: 1}\n", "image"),
    ],
)
def test_bad_theme_is_an_error_at_startup(env, extra, match):
    with pytest.raises(ConfigError, match=match):
        load_config(env(TOKEN_FORM.replace("LINK", "https://mail.example.org/") + extra))


@pytest.mark.parametrize("link, icon", [("javascript:alert(1)", "key"), ("https://mail.example.org/", "rocket")])
def test_bad_field_extras_are_errors(env, link, icon):
    yaml = TOKEN_FORM.replace("LINK", link).replace("icon: key", f"icon: {icon}")
    with pytest.raises(ConfigError):
        load_config(env(yaml))

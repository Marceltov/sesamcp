"""The service config beyond mcp-login-proxy's: openapi mode, a form and OIDC together, link once, verify."""

from pathlib import Path

import pytest
from sesamcp.config import ConfigError, load_service_config

CONFIGS = Path(__file__).parent / "configs"
ENV = {"OIDC_CLIENT_SECRET": "s", "MCP_GRAFANA_PUBLIC_SERVER_TOKEN": "t", "CONFIGS": str(CONFIGS)}

KEY_FIELD = "fields:\n  - {name: api_key, label: API key, type: password, required: true}\n"
VERIFY = "  verify:\n    request: {method: GET, url: 'http://app/api/me', headers: {Authorization: 'Bearer {api_key}'}}\n"
OIDC = "  oidc:\n    issuer: https://idp.example/\n    client_id: c\n    allowed_groups: [g]\n"


def load(tmp_path, text, env=ENV):
    """The service config of this YAML text."""
    path = tmp_path / "c.yaml"
    path.write_text(text)
    return load_service_config(path, env)


@pytest.mark.parametrize("name", sorted(p.name for p in CONFIGS.glob("*.yaml")))
def test_existing_proxy_configs_load(name):
    service = load_service_config(CONFIGS / name, ENV)
    assert service.upstream and service.openapi is None


def test_openapi_or_upstream_exactly_one(tmp_path):
    base = "service_name: App\n" + KEY_FIELD + "login:\n" + VERIFY
    with pytest.raises(ConfigError, match="exactly one of upstream or openapi"):
        load(tmp_path, base)
    with pytest.raises(ConfigError, match="exactly one of upstream or openapi"):
        load(tmp_path, base + "upstream: http://x/mcp\nopenapi: {api_url: http://app/api, spec: {url: http://app/openapi.json}}\n")
    service = load(
        tmp_path, base + "openapi:\n  api_url: http://app/api\n  spec: {url: http://app/openapi.json}\nupstream_headers: {Authorization: 'Bearer {api_key}'}\n"
    )
    assert service.openapi.api_url == "http://app/api" and service.openapi.spec.wait == 60


def test_openapi_spec_needs_a_source(tmp_path):
    with pytest.raises(ConfigError, match="spec"):
        load(tmp_path, "service_name: App\n" + KEY_FIELD + "login:\n" + VERIFY + "openapi: {api_url: http://app/api, spec: {wait: 5}}\n")


def test_openapi_mode_refuses_upstream_login(tmp_path):
    with pytest.raises(ConfigError, match=r"login\.upstream"):
        load(tmp_path, "service_name: App\n" + KEY_FIELD + "login: {upstream: {}}\nopenapi: {api_url: http://app/api, spec: {url: http://app/s.json}}\n")


def test_oidc_and_form_together(tmp_path):
    service = load(
        tmp_path,
        "service_name: App\nupstream: http://x/mcp\n"
        + KEY_FIELD
        + "login:\n"
        + VERIFY
        + OIDC
        + "    link: true\nupstream_headers: {Authorization: 'Bearer {api_key}'}\n",
    )
    assert service.login.form_kind == "verify" and service.login.oidc.link


def test_headers_use_only_what_every_way_gives(tmp_path):
    # OIDC without link gives {user}; the form gives {api_key}: a header can't rely on api_key then.
    with pytest.raises(ConfigError, match="api_key"):
        load(
            tmp_path,
            "service_name: App\nupstream: http://x/mcp\n" + KEY_FIELD + "login:\n" + VERIFY + OIDC + "upstream_headers: {Authorization: 'Bearer {api_key}'}\n",
        )


def test_link_needs_form_check(tmp_path):
    with pytest.raises(ConfigError, match="link"):
        load(tmp_path, "service_name: App\nupstream: http://x/mcp\nlogin:\n" + OIDC + "    link: true\n")


def test_link_and_credential_exclude_each_other(tmp_path):
    cred = "    credential: {request: {url: 'http://app/t', headers: {A: '{access_token}'}}, token: t}\n"
    with pytest.raises(ConfigError, match="link"):
        load(tmp_path, "service_name: App\nupstream: http://x/mcp\n" + KEY_FIELD + "login:\n" + VERIFY + OIDC + "    link: true\n" + cred)


def test_verify_login(tmp_path):
    service = load(
        tmp_path, "service_name: App\nupstream: http://x/mcp\n" + KEY_FIELD + "login:\n" + VERIFY + "upstream_headers: {Authorization: 'Bearer {api_key}'}\n"
    )
    assert service.login.kind == "verify" and service.login.verify.request.method == "GET"


def test_verify_uses_only_form_fields(tmp_path):
    with pytest.raises(ConfigError, match="nope"):
        load(tmp_path, "service_name: App\nupstream: http://x/mcp\n" + KEY_FIELD + "login:\n  verify: {request: {url: 'http://app/{nope}'}}\n")


def test_verify_defaults_to_get(tmp_path):
    service = load(tmp_path, "service_name: App\nupstream: http://x/mcp\n" + KEY_FIELD + "login:\n  verify: {request: {url: 'http://app/api/me'}}\n")
    assert service.login.verify.request.method == "GET"


OPENAPI = (
    "service_name: App\n" + KEY_FIELD + "login:\n" + VERIFY + "upstream_headers: {Authorization: 'Bearer {api_key}'}\n"
    "openapi:\n  api_url: http://app/api\n  spec: {file: " + str(CONFIGS.parent / "specs" / "petstore.json") + "}\n"
)


def test_annotation_sets_in_the_config(tmp_path):
    openapi = load(
        tmp_path, OPENAPI + "  not_destructive: [deletePet]\n  read_only: [createPet]\n  destructive: [createPet]\n  open_world: [listPets]\n"
    ).openapi
    assert openapi.not_destructive == ["deletePet"] and openapi.open_world == ["listPets"]


async def test_annotation_sets_reach_the_tools(tmp_path):
    from sesamcp import testing

    text = OPENAPI + "  not_destructive: [deletePet]\n  open_world: [listPets]\nstatic_tokens: api_key\n"
    from sesamcp.app import build_openapi_app
    from sesamcp.config import Config

    app = build_openapi_app(Config(service=load(tmp_path, text), base_url="https://mcp.example", oauth_secret="s"), store_dir=tmp_path / "oauth")
    async with testing.client(app, "Bearer raw") as client:
        tools = {t.name: t for t in await client.list_tools()}
    assert tools["deletePet"].annotations.destructive_hint is False
    assert "cannot be undone" not in tools["deletePet"].description
    assert tools["listPets"].annotations.open_world_hint is True


async def test_an_unknown_operation_in_a_set_is_named(tmp_path):
    from sesamcp import testing
    from sesamcp.app import build_openapi_app
    from sesamcp.config import Config

    service = load(tmp_path, OPENAPI + "  not_destructive: [delletePet]\nstatic_tokens: api_key\n")
    app = build_openapi_app(Config(service=service, base_url="https://mcp.example", oauth_secret="s"), store_dir=tmp_path / "oauth")
    async with testing.client(app, "Bearer raw") as client:
        assert "delletePet" in str(await client.call_tool("startup_error", {}))


def openapi_app(tmp_path, extra, transport=None, text=OPENAPI):
    """The OpenAPI app of a config made from `text` and `extra`, with static tokens."""
    from sesamcp.app import build_openapi_app
    from sesamcp.config import Config

    service = load(tmp_path, text + extra + "static_tokens: api_key\n")
    return build_openapi_app(Config(service=service, base_url="https://mcp.example", oauth_secret="s"), store_dir=tmp_path / "oauth", api_transport=transport)


async def test_overlays_change_the_tools(tmp_path):
    from sesamcp import testing

    (tmp_path / "o.yaml").write_text(
        "overlay: 1.0.0\ninfo: {title: o, version: '1'}\nactions:\n  - {target: \"$.paths['/pets'].get\", update: {operationId: allPets}}\n"
    )
    async with testing.client(openapi_app(tmp_path, "  overlays: [o.yaml]\n"), "Bearer raw") as client:
        names = {t.name for t in await client.list_tools()}
    assert "allPets" in names and "listPets" not in names


async def test_a_broken_overlay_is_named(tmp_path):
    from sesamcp import testing

    (tmp_path / "o.yaml").write_text("overlay: 1.0.0\nactions: [{target: '$['}]\n")
    async with testing.client(openapi_app(tmp_path, "  overlays: [o.yaml]\n"), "Bearer raw") as client:
        assert "o.yaml" in str(await client.call_tool("startup_error", {}))


async def test_headers_on_every_call_with_a_value_from_the_spec(tmp_path):
    import httpx2
    from sesamcp import testing

    seen = []

    def api(request):
        seen.append(request)
        return httpx2.Response(200, json=[])

    app = openapi_app(
        tmp_path, "  headers: {X-Requested-With: XMLHttpRequest, Accept: 'application/json; version={spec.info.version}'}\n", httpx2.MockTransport(api)
    )
    async with testing.client(app, "Bearer raw") as client:
        await client.call_tool("listPets", {})
    import json as j

    version = j.loads((CONFIGS.parent / "specs" / "petstore.json").read_text())["info"]["version"]
    assert seen[0].headers["x-requested-with"] == "XMLHttpRequest"
    assert seen[0].headers["accept"] == f"application/json; version={version}"
    assert seen[0].headers["authorization"] == "Bearer raw"


@pytest.mark.parametrize("name", ["Authorization", "authorization"])
def test_a_static_header_may_not_hide_the_credential(tmp_path, name):
    with pytest.raises(ConfigError, match="authorization"):
        load(tmp_path, OPENAPI + f"  headers: {{{name}: x}}\n")


async def test_an_unknown_spec_value_is_named(tmp_path):
    from sesamcp import testing

    app = openapi_app(tmp_path, "  headers: {X-V: '{spec.info.nope}'}\n")
    async with testing.client(app, "Bearer raw") as client:
        assert "spec.info.nope" in str(await client.call_tool("startup_error", {}))


def test_max_file_bytes(tmp_path):
    assert load(tmp_path, OPENAPI).openapi.max_file_bytes == 10 * 1024 * 1024
    assert load(tmp_path, OPENAPI + "  max_file_bytes: 5\n").openapi.max_file_bytes == 5
    with pytest.raises(ConfigError, match="max_file_bytes"):
        load(tmp_path, OPENAPI + "  max_file_bytes: 0\n")


async def test_max_file_bytes_reaches_the_tools(tmp_path):
    import httpx2
    from sesamcp import testing

    app = openapi_app(
        tmp_path,
        "  max_file_bytes: 5\n",
        httpx2.MockTransport(lambda r: httpx2.Response(200, content=b"%PDF-1.7", headers={"content-type": "application/pdf"})),
    )
    async with testing.client(app, "Bearer raw") as client:
        assert (await client.call_tool("listPets", {}, raise_on_error=False)).is_error


def test_icons_and_permission_hint(tmp_path):
    text = OPENAPI + "icons: [{src: 'https://app.example/logo.svg', mime_type: image/svg+xml, sizes: [any]}]\n"
    service = load(tmp_path, text + "permission_hint: Settings, API keys\n")
    assert str(service.icons[0].src) == "https://app.example/logo.svg"
    with pytest.raises(ConfigError, match="icons"):
        load(tmp_path, text.replace("image/svg+xml", "image/svg+xml, nope: 1"))
    with pytest.raises(ConfigError, match="src"):
        load(tmp_path, OPENAPI + "icons: [{src: 'javascript:alert(1)'}]\n")


@pytest.mark.parametrize("key", ["icons: [{src: 'https://a.example/l.svg'}]", "permission_hint: x"])
def test_icons_and_hint_are_for_openapi_mode(tmp_path, key):
    proxy = "service_name: A\nupstream: http://a/mcp\nlogin: {upstream: {}}\nfields: [{name: k, label: K}]\n"
    load(tmp_path, proxy)
    with pytest.raises(ConfigError, match="openapi"):
        load(tmp_path, proxy + key + "\n")


async def test_the_client_sees_the_icons_and_a_403_names_the_place(tmp_path):
    import httpx2
    from sesamcp import testing

    extra = "icons: [{src: 'https://app.example/logo.svg', mime_type: image/svg+xml}]\npermission_hint: Settings here\n"
    app = openapi_app(tmp_path, extra, httpx2.MockTransport(lambda r: httpx2.Response(403, json={})))
    from starlette.testclient import TestClient

    with TestClient(app, base_url="https://mcp.example") as http:
        r = http.post(
            "/mcp",
            headers={"Accept": "application/json, text/event-stream", "Authorization": "Bearer raw"},
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}},
            },
        )
    assert "https://app.example/logo.svg" in r.text
    app = openapi_app(tmp_path, extra, httpx2.MockTransport(lambda r: httpx2.Response(403, json={})))
    async with testing.client(app, "Bearer raw") as client:
        assert "Settings here" in str(await client.call_tool("listPets", {}, raise_on_error=False))


FORM = (
    "service_name: A\nupstream: http://a/mcp\nupstream_headers: {Authorization: 'Bearer {k}'}\n"
    "login: {verify: {request: {url: 'http://a/me', headers: {Authorization: 'Bearer {k}'}}}}\n"
)


@pytest.mark.parametrize(
    "env,expected",
    [({}, "http://b"), ({"A_URL": "http://x"}, "http://x"), ({"A_PUBLIC": "http://p", "A_URL": "http://x"}, "http://p"), ({"A_PUBLIC": ""}, "http://b")],
)
def test_an_environment_reference_can_have_a_default(tmp_path, env, expected):
    path = tmp_path / "c.yaml"
    path.write_text(FORM + "fields: [{name: k, label: '${A_PUBLIC:-${A_URL:-http://b}}'}]\n")
    assert load_service_config(path, env).fields[0].label == expected


def test_a_value_from_the_environment_is_not_expanded_again(tmp_path):
    path = tmp_path / "c.yaml"
    path.write_text(FORM + "fields: [{name: k, label: '${A:-x}'}]\n")
    assert load_service_config(path, {"A": "${SECRET}", "SECRET": "s"}).fields[0].label == "${SECRET}"


def test_a_field_group_and_trim(tmp_path):
    field = load(tmp_path, FORM + "fields: [{name: k, label: K, type: password, group: Or a password}]\n").fields[0]
    assert field.to_login_field().group == "Or a password"


@pytest.mark.parametrize("extra,expected", [("", " k1 "), (", trim: true", "k1")])
async def test_a_pasted_key_can_be_trimmed_a_password_never_is(tmp_path, extra, expected):
    import httpx
    from sesamcp.login import build_hooks

    seen = []
    service = load(
        tmp_path,
        FORM.replace("http://a/me', headers: {Authorization: 'Bearer {k}'}", "http://a/me', json: {k: '{k}'}")
        + f"fields: [{{name: k, label: K, type: password{extra}}}]\n",
    )
    hooks = build_hooks(service, httpx.AsyncClient(transport=httpx.MockTransport(lambda r: (seen.append(r), httpx.Response(200, json={}))[1])))
    assert (await hooks.check_login({"k": " k1 "}))["k"] == expected


def test_paths_are_relative_to_the_config_file(tmp_path):
    (tmp_path / "logo.svg").write_text("<svg/>")
    service = load(tmp_path, FORM + "fields: [{name: k, label: K}]\ntheme: {logo: logo.svg, logo_ratio: 1}\n")
    assert service.theme.page_theme.logo.startswith("data:image/svg+xml")
    (tmp_path / "s.json").write_text("{}")
    text = OPENAPI.replace("login:", "login:")
    import re as _re

    text = _re.sub(r"(?m)^  spec:.*$", "  spec: {version_url: 'http://a/v', template: 'http://s/{version}', bundled: s.json}", text)
    assert load(tmp_path, text).openapi.spec.bundled == tmp_path / "s.json"


def test_allowed_hosts_count_in_config_mode(tmp_path):
    from sesamcp.app import build_service_app
    from sesamcp.config import Config
    from starlette.testclient import TestClient

    config = Config(service=load(tmp_path, OPENAPI + "static_tokens: api_key\n"), base_url="https://mcp.example", oauth_secret="s")
    app = build_service_app(config, store_dir=tmp_path / "oauth", env={"MCP_ALLOWED_HOSTS": "mcp.example"})
    body = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
    head = {"Accept": "application/json, text/event-stream", "Authorization": "Bearer raw"}
    with TestClient(app, base_url="https://mcp.example") as http:
        assert http.post("/mcp", json=body, headers={**head, "Host": "evil.example"}).status_code == 421
        assert http.post("/mcp", json=body, headers=head).status_code < 421


async def test_a_name_the_running_release_lacks_is_only_logged(tmp_path, caplog):
    import re as _re

    import httpx2
    from sesamcp import testing
    from sesamcp.app import build_openapi_app
    from sesamcp.config import Config

    text = _re.sub(r"(?m)^  spec:.*$", "  spec: {version_url: 'http://a/v', template: 'http://s/{version}'}", OPENAPI)
    service = load(tmp_path, text + "  open_world: [renamed, listPets]\nstatic_tokens: api_key\n")
    spec = (CONFIGS.parent / "specs" / "petstore.json").read_text()
    web = httpx2.MockTransport(lambda r: httpx2.Response(200, json={"version": "1"}) if r.url.path == "/v" else httpx2.Response(200, text=spec))
    app = build_openapi_app(Config(service=service, base_url="https://mcp.example", oauth_secret="s"), store_dir=tmp_path / "oauth", spec_transport=web)
    async with testing.client(app, "Bearer raw") as client:
        assert "listPets" in {t.name for t in await client.list_tools()}
    assert "renamed" in caplog.text


@pytest.mark.parametrize("info,expected", [("6.0.0 (10)", "application/json; version=10"), ("6.0.0", None)])
async def test_a_header_can_take_part_of_a_spec_value(tmp_path, info, expected):
    import json as j

    import httpx2
    from sesamcp import testing

    spec = j.loads((CONFIGS.parent / "specs" / "petstore.json").read_text())
    spec["info"]["version"] = info
    (tmp_path / "s.json").write_text(j.dumps(spec))
    import re as _re

    text = _re.sub(r"(?m)^  spec:.*$", "  spec: {file: s.json}", OPENAPI)
    seen = []
    app = openapi_app(
        tmp_path,
        "  headers:\n    Accept: {value: 'application/json; version={spec.info.version}', match: '\\((\\d+)\\)$'}\n",
        httpx2.MockTransport(lambda r: (seen.append(r), httpx2.Response(200, json=[]))[1]),
        text,
    )
    async with testing.client(app, "Bearer raw") as client:
        if expected:
            await client.call_tool("listPets", {})
            assert seen[0].headers["accept"] == expected
        else:
            assert "info.version" in str(await client.call_tool("startup_error", {}))


@pytest.mark.parametrize("match", ["(", "x"])
def test_a_header_match_must_be_a_pattern_with_one_group(tmp_path, match):
    with pytest.raises(ConfigError, match="match"):
        load(tmp_path, OPENAPI + f"  headers: {{Accept: {{value: '{{spec.info.version}}', match: '{match}'}}}}\n")


def test_a_field_inputmode(tmp_path):
    field = load(tmp_path, FORM + "fields: [{name: k, label: K, inputmode: numeric}]\n").fields[0]
    assert field.to_login_field().inputmode == "numeric"


@pytest.mark.parametrize(
    "body,status,said",
    [
        ({"detail": "Request was throttled."}, 429, "^A: Request was throttled.$"),
        ({"non_field_errors": ["Bad credentials.", "Try again."]}, 400, "^A: Bad credentials. Try again.$"),
        ({"code": "K", "detail": "x"}, 400, "^Known.$"),
        ({"detail": {"a": 1}}, 400, "HTTP 400"),
        ({"detail": ""}, 400, "HTTP 400"),
        ({"detail": "y" * 900}, 400, "^A: y{300}$"),
    ],
)
async def test_the_apps_own_reason_can_be_shown(tmp_path, body, status, said):
    import httpx
    from sesamcp.login import build_hooks
    from sesamcp.signin import LoginRejected

    text = FORM.replace("login: {verify: {", "login: {verify: {error: code, reason: [non_field_errors, detail], ")
    service = load(tmp_path, text + "fields: [{name: k, label: K}]\nmessages: {K: Known.}\n")
    hooks = build_hooks(service, httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(status, json=body))))
    with pytest.raises(LoginRejected, match=said):
        await hooks.check_login({"k": "x"})


@pytest.mark.parametrize("value,hosts", [("", []), ("a.example", ["a.example"]), (" a.example, B.example ,", ["a.example", "b.example"])])
def test_fetch_hosts_can_come_from_one_variable(tmp_path, value, hosts):
    assert load(tmp_path, OPENAPI + f"  fetch_hosts: '{value}'\n").openapi.fetch_hosts == hosts


async def test_a_long_client_name_is_cut_for_the_request(tmp_path):
    import json as j

    import httpx
    from sesamcp.login import build_hooks
    from sesamcp.signin import LoginClient

    text = (
        FORM[: FORM.index("login:")]
        + """login:
  exchange: {steps: [{request: {url: "http://a/t", json: {name: "{client_name}"}}, take: {t: t}}]}
fields: [{name: k, label: K}]
"""
    )
    seen = []
    service = load(tmp_path, text)
    hooks = build_hooks(
        service, httpx.AsyncClient(transport=httpx.MockTransport(lambda r: (seen.append(j.loads(r.content)), httpx.Response(200, json={"t": "x"}))[1]))
    )
    await hooks.check_login({"k": "x"}, LoginClient(client_id="c", client_name="n" * 500, redirect_uri="https://a/cb"))
    assert seen[0]["name"] == "n" * 64


async def test_headers_sesamcp_sends_are_no_parameters_of_a_tool(tmp_path):
    import json as j

    import httpx2
    from sesamcp import testing

    spec = j.loads((CONFIGS.parent / "specs" / "petstore.json").read_text())
    spec.setdefault("components", {})["parameters"] = {"Who": {"name": "x-api-TOKEN", "in": "header", "required": True, "schema": {"type": "string"}}}
    spec["paths"]["/pets"]["get"]["parameters"] = [
        *spec["paths"]["/pets"]["get"].get("parameters", []),
        {"$ref": "#/components/parameters/Who"},
        {"name": "X-Static", "in": "header", "schema": {"type": "string"}},
        {"name": "Authorization", "in": "header", "schema": {"type": "string"}},
        {"name": "X-Other", "in": "header", "schema": {"type": "string"}},
        {"name": "x-static", "in": "query", "schema": {"type": "string"}},
    ]
    spec["paths"]["/pets"]["parameters"] = [{"$ref": "#/components/parameters/Who"}]
    (tmp_path / "s.json").write_text(j.dumps(spec))
    import re as _re

    text = _re.sub(r"(?m)^  spec:.*$", "  spec: {file: s.json}", OPENAPI).replace(
        "{Authorization: 'Bearer {api_key}'}\nopenapi", "{X-Api-Token: '{api_key}'}\nopenapi"
    )
    app = openapi_app(tmp_path, "  headers: {X-Static: a}\n", httpx2.MockTransport(lambda r: httpx2.Response(200, json=[])), text)
    async with testing.client(app, "Bearer raw") as client:
        tool = {t.name: t for t in await client.list_tools()}["listPets"]
    names = set(tool.input_schema["properties"])
    assert "X-Other" in names and "x-static" in names and not names & {"x-api-TOKEN", "X-Static", "Authorization"}

"""What a review of the whole service found: each of these once failed in at least one language."""

import json
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest

import backend as fake
from service import check, running
from test_service import config, guesses, key, proxy, startup_error
from wire import body_of

PATH_ID = {"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}
SPEC = {"openapi": "3.1.0", "info": {"title": "T", "version": "1"}, "paths": {
    "/pets/{id}": {"delete": {"operationId": "deletePet", "parameters": [PATH_ID], "responses": {"200": {"description": "ok"}}}},
    "/tags/{ids}": {"get": {"operationId": "listTags", "responses": {"200": {"description": "ok"}}, "parameters": [
        {"name": "ids", "in": "path", "required": True, "schema": {"type": "array", "items": {"type": "string"}}}]}},
    "/Search": {"post": {"operationId": "search-pets", "responses": {"200": {"description": "ok"}}}}}}


@pytest.fixture(scope="module")
def backend():
    b = fake.Backend()
    yield b
    b.close()


@pytest.fixture(autouse=True)
def fresh(backend):
    backend.requests.clear()


@pytest.fixture(scope="module")
def target(request):
    return request.config.getoption("--target")


def bundled(backend, tmp_path, **openapi):
    (tmp_path / "spec.json").write_text(json.dumps(SPEC))
    c = config(backend.url)
    c["openapi"] = {"spec": {"file": "spec.json"}, "api_url": f"{backend.url}/api", **openapi}
    return c


@pytest.fixture
def small(target, backend, tmp_path):
    with running(target, bundled(backend, tmp_path, read_only=["search-pets"], guides={"search-pets": "Search well."}), backend, tmp_path) as s:
        yield s


@pytest.mark.parametrize("tool, args", [("deletePet", {"id": ""}), ("listTags", {"ids": []}), ("listTags", {"ids": [""]})])
def test_an_empty_path_argument_never_reaches_the_app(small, backend, tool, args):
    token = small.connect(api_key="key-ada").access
    backend.requests.clear()
    r = body_of(small.rpc("tools/call", {"name": tool, "arguments": args}, token=token))["result"]
    assert r["isError"] and "empty" in r["content"][0]["text"]
    assert not [q for q in backend.requests if "/pets" in str(q) or "/tags" in str(q)]


def test_names_in_the_config_are_the_operations_own(small):
    token = small.connect(api_key="key-ada").access
    tool = {t["name"]: t for t in body_of(small.rpc("tools/list", token=token))["result"]["tools"]}["search_pets"]
    assert tool["annotations"]["readOnlyHint"] is True and "Search well." in tool["description"]


def test_toolsets_ignore_case(target, backend, tmp_path):
    with running(target, bundled(backend, tmp_path), backend, tmp_path, MCP_TOOLSETS="Search") as s:
        tools = body_of(s.rpc("tools/list", token=s.connect(api_key="key-ada").access))["result"]["tools"]
        assert [t["name"] for t in tools] == ["search_pets"]


def test_toolsets_of_commas_are_the_default(target, backend, tmp_path):
    with running(target, bundled(backend, tmp_path), backend, tmp_path, MCP_TOOLSETS=" , ") as s:
        assert len(body_of(s.rpc("tools/list", token=s.connect(api_key="key-ada").access))["result"]["tools"]) == 3


def test_a_start_that_failed_keeps_its_secrets(target, backend, tmp_path):
    c = config(backend.url)
    c["openapi"]["spec"] = {"url": "http://user:hunter2@localhost:1/openapi.json?token=hunter3", "wait": 0}
    with running(target, c, backend, tmp_path) as s:
        said = startup_error(s)
        said += (tmp_path / "server.log").read_text()
        assert "localhost:1" in said and "hunter2" not in said and "hunter3" not in said


def test_invalid_yaml_is_not_quoted(target, tmp_path):
    r = check(target, "service_name: P\nsecret: ${SECRET}: oops: [\n", tmp_path, SECRET="hunter2")
    assert r.returncode and "not valid YAML" in r.stdout + r.stderr and "line 2" in r.stdout + r.stderr
    assert "hunter2" not in r.stdout + r.stderr


def test_a_refresh_token_works_once_under_load(small):
    t = small.connect(api_key="key-ada")
    form = {"grant_type": "refresh_token", "refresh_token": t.refresh, "client_id": t.client_id}
    url = small.metadata()["token_endpoint"]
    with ThreadPoolExecutor(12) as pool:
        told = list(pool.map(lambda _: httpx.post(url, data=form, timeout=30).status_code, range(12)))
    assert told.count(200) == 1, told


def test_a_code_works_once_under_load(small):
    browser, page, client, verifier = small.open()
    code = httpx.URL(small.submit(browser, page, api_key="key-ada")).params["code"]
    with ThreadPoolExecutor(12) as pool:
        told = list(pool.map(lambda _: small.trade(client, verifier, code).status_code, range(12)))
    assert told.count(200) == 1, told


def test_the_page_may_load_nothing_and_is_not_kept(small):
    browser, page, _, _ = small.open()
    headers = browser.get(page.url).headers
    assert "default-src 'none'" in headers["content-security-policy"] and headers["cache-control"] == "no-store"


@pytest.mark.parametrize("name", ["a‮b", "x" * 101, "a\nb"])
def test_a_client_name_is_short_and_printable(small, name):
    r = httpx.post(small.metadata()["registration_endpoint"], json={"client_name": name, "redirect_uris": ["https://client.example/cb"],
                                                                     "token_endpoint_auth_method": "none"})
    assert r.status_code == 400


def test_a_malformed_upload_name_is_not_found(target, backend, tmp_path):
    with running(target, config(backend.url), backend, tmp_path) as s:
        assert httpx.post(f"{s.base}/upload/%ff", headers={"authorization": "Bearer x"}).status_code == 404


@pytest.mark.parametrize("make", [proxy, config])
def test_a_request_has_a_limit(target, backend, tmp_path, make):
    with running(target, make(backend.url), backend, tmp_path) as s:
        def chunks():
            for _ in range(65):
                yield b"a" * (1 << 20)
        try:
            status = httpx.post(f"{s.base}/mcp", content=chunks(), timeout=60,
                                headers={"authorization": "Bearer x", "content-type": "application/json",
                                         "accept": "application/json, text/event-stream"}).status_code
        except httpx.TransportError:  # refused before the whole body was sent
            status = 413
        assert status == 413 and not backend.to("/mcp")


# -- MCP_PROXY_HOPS ------------------------------------------------------------------------------------

HINT = "MCP_PROXY_HOPS"


def test_too_few_hops_are_warned_about_once(target, backend, tmp_path):
    with running(target, config(backend.url), backend, tmp_path) as s:
        guesses(s, backend, [("203.0.113.9, 10.0.0.2", key(n)) for n in range(3)])
        assert (tmp_path / "server.log").read_text().count(HINT) == 1
        assert "203.0.113.9" not in (tmp_path / "server.log").read_text()


@pytest.mark.parametrize("header", ["203.0.113.9", "198.51.100.1, 203.0.113.9", "10.0.0.2"])
def test_hops_that_fit_are_not_warned_about(target, backend, tmp_path, header):
    with running(target, config(backend.url), backend, tmp_path) as s:
        guesses(s, backend, [(header, key(1))])
        assert HINT not in (tmp_path / "server.log").read_text()

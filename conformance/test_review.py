"""What a review of the whole service found: each of these once failed in at least one language."""

import contextlib
import json
from concurrent.futures import ThreadPoolExecutor

import backend as fake
import httpx
import pytest
from service import check, running
from test_service import config, guesses, key, proxy, signing, startup_error
from wire import body_of

PATH_ID = {"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}
SPEC = {
    "openapi": "3.1.0",
    "info": {"title": "T", "version": "1"},
    "paths": {
        "/pets/{id}": {"delete": {"operationId": "deletePet", "parameters": [PATH_ID], "responses": {"200": {"description": "ok"}}}},
        "/tags/{ids}": {
            "get": {
                "operationId": "listTags",
                "responses": {"200": {"description": "ok"}},
                "parameters": [{"name": "ids", "in": "path", "required": True, "schema": {"type": "array", "items": {"type": "string"}}}],
            }
        },
        "/Search": {"post": {"operationId": "search-pets", "responses": {"200": {"description": "ok"}}}},
    },
}


@pytest.fixture(scope="module")
def backend():
    """The fake app, closed after the test."""
    b = fake.Backend()
    yield b
    b.close()


@pytest.fixture(autouse=True)
def fresh(backend):
    """No requests from an earlier test."""
    backend.requests.clear()


@pytest.fixture(scope="module")
def target(request):
    """The language under test."""
    return request.config.getoption("--target")


def bundled(backend, tmp_path, **openapi):
    """A config whose spec is the file SPEC, with these `openapi` settings added."""
    (tmp_path / "spec.json").write_text(json.dumps(SPEC))
    c = config(backend.url)
    c["openapi"] = {"spec": {"file": "spec.json"}, "api_url": f"{backend.url}/api", **openapi}
    return c


@pytest.fixture
def small(target, backend, tmp_path):
    """A service on the bundled spec with one operation marked read-only and given a guide; for Go, the same sign-in in
    front of the MCP server (its tests about tools are skipped there)."""
    if target == "go":
        with running(target, proxy(backend.url), backend, tmp_path) as s:
            yield s
        return
    with running(target, bundled(backend, tmp_path, read_only=["search-pets"], guides={"search-pets": "Search well."}), backend, tmp_path) as s:
        yield s


@pytest.mark.parametrize("tool, args", [("deletePet", {"id": ""}), ("listTags", {"ids": []}), ("listTags", {"ids": [""]})])
@pytest.mark.openapi
def test_an_empty_path_argument_never_reaches_the_app(small, backend, tool, args):
    token = small.connect(api_key="key-ada").access
    backend.requests.clear()
    r = body_of(small.rpc("tools/call", {"name": tool, "arguments": args}, token=token))["result"]
    assert r["isError"] and "empty" in r["content"][0]["text"]
    assert not [q for q in backend.requests if "/pets" in str(q) or "/tags" in str(q)]


@pytest.mark.openapi
def test_names_in_the_config_are_the_operations_own(small):
    token = small.connect(api_key="key-ada").access
    tool = {t["name"]: t for t in body_of(small.rpc("tools/list", token=token))["result"]["tools"]}["search_pets"]
    assert tool["annotations"]["readOnlyHint"] is True and "Search well." in tool["description"]


@pytest.mark.openapi
def test_toolsets_ignore_case(target, backend, tmp_path):
    with running(target, bundled(backend, tmp_path), backend, tmp_path, MCP_TOOLSETS="Search") as s:
        tools = body_of(s.rpc("tools/list", token=s.connect(api_key="key-ada").access))["result"]["tools"]
        assert [t["name"] for t in tools] == ["search_pets"]


@pytest.mark.openapi
def test_toolsets_of_commas_are_the_default(target, backend, tmp_path):
    with running(target, bundled(backend, tmp_path), backend, tmp_path, MCP_TOOLSETS=" , ") as s:
        assert len(body_of(s.rpc("tools/list", token=s.connect(api_key="key-ada").access))["result"]["tools"]) == 3


@pytest.mark.openapi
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
    r = httpx.post(
        small.metadata()["registration_endpoint"],
        json={"client_name": name, "redirect_uris": ["https://client.example/cb"], "token_endpoint_auth_method": "none"},
    )
    assert r.status_code == 400


@pytest.mark.openapi
def test_a_malformed_upload_name_is_not_found(target, backend, tmp_path):
    with running(target, config(backend.url), backend, tmp_path) as s:
        assert httpx.post(f"{s.base}/upload/%ff", headers={"authorization": "Bearer x"}).status_code == 404


@pytest.mark.parametrize("make", [proxy, pytest.param(config, marks=pytest.mark.openapi)])
def test_a_request_has_a_limit(target, backend, tmp_path, make):
    with running(target, make(backend.url), backend, tmp_path) as s:

        def chunks():
            for _ in range(65):
                yield b"a" * (1 << 20)

        try:
            status = httpx.post(
                f"{s.base}/mcp",
                content=chunks(),
                timeout=60,
                headers={"authorization": "Bearer x", "content-type": "application/json", "accept": "application/json, text/event-stream"},
            ).status_code
        except httpx.TransportError:  # refused before the whole body was sent
            status = 413
        assert status == 413 and not backend.to("/mcp")


# -- MCP_PROXY_HOPS ------------------------------------------------------------------------------------

HINT = "MCP_PROXY_HOPS"


def test_too_few_hops_are_warned_about_once(target, backend, tmp_path):
    with running(target, signing(target, backend.url), backend, tmp_path) as s:
        guesses(s, backend, [("203.0.113.9, 10.0.0.2", key(n)) for n in range(3)])
        assert (tmp_path / "server.log").read_text().count(HINT) == 1
        assert "203.0.113.9" not in (tmp_path / "server.log").read_text()


@pytest.mark.parametrize("header", ["203.0.113.9", "198.51.100.1, 203.0.113.9", "10.0.0.2"])
def test_hops_that_fit_are_not_warned_about(target, backend, tmp_path, header):
    with running(target, signing(target, backend.url), backend, tmp_path) as s:
        guesses(s, backend, [(header, key(1))])
        assert HINT not in (tmp_path / "server.log").read_text()


# -- the review's smaller findings ---------------------------------------------------------------------


class App:
    """An app that answers every path with what a test put there."""

    def __init__(self):
        """Start serving on a free port, in a thread of its own; `answers` maps a path to (status, type, body)."""
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        answers = self.answers = {}

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                self.rfile.read(int(self.headers.get("content-length") or 0))
                status, mime, body = answers.get(self.path, (200, "application/json", b"{}"))
                self.send_response(status)
                self.send_header("content-type", mime)
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                with contextlib.suppress(OSError):  # the service had enough
                    self.wfile.write(body)

            do_POST = do_GET

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"


FILE_BODY = {
    "content": {"multipart/form-data": {"schema": {"type": "object", "required": ["file"], "properties": {"file": {"type": "string", "format": "binary"}}}}}
}
ANSWERS = {
    "openapi": "3.1.0",
    "info": {"title": "T", "version": "1"},
    "paths": {
        "/answer": {"get": {"operationId": "answer", "responses": {"200": {"description": "ok"}}}},
        "/send": {"post": {"operationId": "send", "requestBody": FILE_BODY, "responses": {"200": {"description": "ok"}}}},
    },
}


@pytest.fixture
def limited(target, backend, tmp_path):
    """A service whose files and uploads are limited to 2000 and 1000 bytes, in front of an app that answers what a test puts there."""
    app = App()
    app.answers["/openapi.json"] = (200, "application/json", json.dumps(ANSWERS).encode())
    c = config(backend.url)
    c["openapi"] = {"spec": {"url": f"{app.url}/openapi.json", "wait": 1}, "api_url": app.url, "max_file_bytes": 2000, "max_upload_bytes": 1000}
    with running(target, c, backend, tmp_path) as s:
        yield s, app, s.connect(api_key="key-ada").access
    app.server.shutdown()


@pytest.mark.parametrize("mime", ["text/plain", "application/json"])
@pytest.mark.parametrize("status", [200, 403, 500])
@pytest.mark.openapi
def test_text_and_errors_keep_the_limit_too(limited, mime, status):
    s, app, token = limited
    for size, over in ((1500, False), (5000, True)):
        app.answers["/answer"] = (status, mime, json.dumps({"detail": "z" * size}).encode())
        text = json.dumps(body_of(s.rpc("tools/call", {"name": "answer", "arguments": {}}, token=token))["result"])
        assert ("zzz" not in text) is over, text[:200]
        if status == 200 and over:
            assert "limit of 2000 bytes" in text
        if status == 500:
            assert "500" in text


@pytest.mark.parametrize("status", [200, 403, 500])
@pytest.mark.openapi
def test_the_upload_routes_answer_keeps_the_limit(limited, status):
    s, app, token = limited
    app.answers["/send"] = (status, "text/plain", b"z" * 5000)
    r = httpx.post(f"{s.base}/upload/send", headers={"authorization": f"Bearer {token}"}, files={"file": ("a", b"a")})
    assert r.status_code == (403 if status == 403 else 502) and "zzz" not in r.text


@pytest.mark.openapi
def test_one_person_takes_half_of_the_upload_room(limited):
    s, _, first = limited  # room for 4 files of 1000
    logins = [first, *(s.connect(api_key="key-ada").access for _ in range(2))]
    made = [body_of(s.rpc("tools/call", {"name": "create_upload", "arguments": {"filename": "a"}}, token=t))["result"]["structuredContent"] for t in logins]
    told = [httpx.put(m["upload_url"], content=b"x" * 1000).status_code for m in made]
    assert told == [201, 201, 503]  # the same key over three clients is one person


@pytest.mark.parametrize("name, fits", [("search-pets", True), ("search_pets", True), ("serch-pets", False)])
@pytest.mark.openapi
def test_a_guide_for_no_operation_is_refused(target, backend, tmp_path, name, fits):
    with running(target, bundled(backend, tmp_path, guides={name: "Search well."}), backend, tmp_path) as s:
        if fits:
            tools = body_of(s.rpc("tools/list", token=s.connect(api_key="key-ada").access))["result"]["tools"]
            assert any("Search well." in t["description"] for t in tools)
        else:
            assert "openapi.guides names serch-pets" in startup_error(s)


URLS = [
    "http://localhost:1/hunter2/openapi.json",
    "http://localhost:1/a?k=hunter2",
    "http://u:hunter2@localhost:1/a",
    "http://localhost:1/a#hunter2",
    "http://u:p@localhost:1/hunter2@x",
    "http://u:x hunter2@localhost:1/a",
    "http://u:'hunter2@localhost:1/a",
    'http://u:"hunter2@localhost:1/a',
    "http://localhost:1/a?k='hunter2'",
    "http://localhost:1/x y/hunter2",
    "http:/u:hunter2@localhost:1/a",
    "//u:hunter2@localhost:1/a",
    "u:hunter2@localhost:1/a",
    "http://localhost:1/a\nhunter2",
]


@pytest.mark.parametrize("url", URLS)
@pytest.mark.parametrize("fallback", [False, True])
@pytest.mark.openapi
def test_no_part_of_a_url_but_its_host_is_told(target, backend, tmp_path, url, fallback):
    c = bundled(backend, tmp_path)
    c["openapi"]["spec"] = {"url": url, "wait": 0, **({"bundled": "spec.json"} if fallback else {})}
    with running(target, c, backend, tmp_path) as s:
        said = (tmp_path / "server.log").read_text() + ("" if fallback else startup_error(s))
    assert "hunter2" not in said and ("http://localhost:1" in said or "the configured URL" in said or fallback)


@pytest.mark.parametrize("answer", [(404, "text/plain", b""), (200, "application/json", b"[]"), (200, "text/plain", b"a: [")])
@pytest.mark.openapi
def test_nor_of_one_that_answers(target, backend, tmp_path, answer):
    app = App()
    app.answers["/hunter2/spec?k=hunter2"] = answer
    c = bundled(backend, tmp_path)
    for spec in (
        {"url": f"{app.url}/hunter2/spec?k=hunter2", "wait": 0},
        {"version_url": f"{app.url}/hunter2/spec?k=hunter2", "template": "http://localhost:1/{version}", "wait": 0},
    ):
        c["openapi"]["spec"] = spec
        with running(target, c, backend, tmp_path) as s:
            assert "hunter2" not in startup_error(s) + (tmp_path / "server.log").read_text()
    app.server.shutdown()


@pytest.mark.parametrize("make", [pytest.param(config, marks=pytest.mark.openapi), proxy])
@pytest.mark.parametrize("value", ["kéy", "k€y", "k\U0001f600", "k\ny", "k\x00y"])
def test_a_key_no_header_can_hold_is_a_wrong_key(target, backend, tmp_path, make, value):
    with running(target, make(backend.url), backend, tmp_path) as s:
        browser, page, _, _ = s.open()
        for _ in range(5):
            r = s.post(browser, page, api_key=value)
            assert r.status_code == 401 and "unreachable" not in r.text
        assert s.post(browser, page, api_key="key-ada").status_code == 400  # each of them was a try
        assert "Traceback" not in (tmp_path / "server.log").read_text()


def upload(s, token):
    """Make an upload and send it 1000 bytes: the status the PUT gets."""
    r = body_of(s.rpc("tools/call", {"name": "create_upload", "arguments": {"filename": "a"}}, token=token))["result"]
    made = r["structuredContent"]
    return httpx.put(made["upload_url"], content=b"x" * 1000).status_code


@pytest.mark.openapi
def test_signing_in_again_makes_no_new_person(target, backend, tmp_path):
    app = App()
    app.answers["/openapi.json"] = (200, "application/json", json.dumps(ANSWERS).encode())
    c = config(backend.url)
    c["openapi"] = {"spec": {"url": f"{app.url}/openapi.json", "wait": 1}, "api_url": app.url, "max_upload_bytes": 1000}
    c["login"]["exchange"]["steps"][-1]["request"] = {"method": "GET", "url": f"{app.url}/key"}
    c["login"]["exchange"]["steps"][-1]["take"] = {"api_key": "key", "key_id": "key"}
    with running(target, c, backend, tmp_path) as s:

        def login(n, email):  # a new key each time
            app.answers["/key"] = (200, "application/json", json.dumps({"key": f"key-{n}"}).encode())
            return s.connect(email=email, password="pw").access

        assert [upload(s, login(n, e)) for n, e in enumerate(("ada@example.com", " ADA@example.com", "ada@example.com"))] == [201, 201, 503]
    app.server.shutdown()


@pytest.mark.openapi
def test_a_failed_disk_tells_no_upload_url(target, backend, tmp_path):
    with running(target, config(backend.url), backend, tmp_path) as s:
        token = s.connect(api_key="key-ada").access
        made = body_of(s.rpc("tools/call", {"name": "create_upload", "arguments": {"filename": "a"}}, token=token))["result"]["structuredContent"]
        (tmp_path / "data" / "uploads").rmdir()
        assert httpx.put(made["upload_url"], content=b"x").status_code == 500
        log = (tmp_path / "server.log").read_text()
        assert made["upload_url"].rsplit("/", 1)[1] not in log and log.strip()


@pytest.mark.parametrize("broken", ["spec", "overlay"])
@pytest.mark.openapi
def test_a_broken_file_is_not_quoted(target, backend, tmp_path, broken):
    (tmp_path / "broken.yaml").write_text("a: 1\nb: hunter2: oops: [\n")
    c = bundled(backend, tmp_path)
    if broken == "spec":
        c["openapi"]["spec"] = {"file": "broken.yaml"}
    else:
        c["openapi"]["overlays"] = ["broken.yaml"]
    with running(target, c, backend, tmp_path) as s:
        said = startup_error(s) + (tmp_path / "server.log").read_text()
        assert "hunter2" not in said and "broken.yaml" in said and "line 2" in said

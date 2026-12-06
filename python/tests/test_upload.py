"""Files into the app: base64 or a URL through the tool, or multipart over plain HTTP."""

import base64
import re

import httpx2
import pytest
from sesamcp import testing
from sesamcp.server import app_from_env, build_http_app
from sesamcp.signin import LoginField, LoginOAuthProvider, build_store
from starlette.testclient import TestClient

from tests.signin.conftest import BASE
from tests.test_server import make


def op(name, schema, **kw):
    """A multipart operation with this form schema."""
    return {
        "post": {
            "operationId": name,
            "requestBody": {"content": {"multipart/form-data": {"schema": schema}}},
            "responses": {"200": {"description": "ok"}},
            **kw,
        }
    }


BINARY = {"type": "string", "format": "binary"}
ID = [{"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}]
SPEC = {
    "openapi": "3.0.0",
    "info": {"title": "t", "version": "1"},
    "paths": {
        "/assets": op(
            "addAsset",
            {
                "type": "object",
                "required": ["file"],
                "properties": {
                    "file": BINARY,
                    "title": {"type": "string"},
                    "flag": {"type": "boolean"},
                    "tags": {"type": "array", "items": {"type": "integer"}},
                },
            },
        ),
        "/pets/{id}/upload": op("uploadPet", {"$ref": "#/components/schemas/Upload"}, parameters=ID),
        "/admin/upload": op("adminUpload", {"type": "object", "properties": {"file": BINARY}}),
        "/two": op("twoFiles", {"type": "object", "properties": {"a": BINARY, "b": BINARY}}),
        "/plain": {"post": {"operationId": "plain", "responses": {"200": {"description": "ok"}}}},
    },
    "components": {
        "schemas": {
            "Upload": {"type": "object", "properties": {"_method": {"type": "string", "enum": ["PUT"]}, "documents[]": {"type": "array", "items": BINARY}}}
        }
    },
}
B64 = base64.b64encode(b"%PDF \xff").decode()


class Api:
    """The app: answers with `status` and keeps the requests."""

    status = 200

    def __init__(self):
        """No requests yet."""
        self.seen = []

    def __call__(self, request):
        """Keep the request and answer it."""
        self.seen.append(request)
        return httpx2.Response(self.status, json={"ok": True})

    def parts(self):
        """The parts of the last request's form: each one's name, file name and bytes."""
        request = self.seen[-1]
        boundary = re.search(r"boundary=([^;]+)", request.headers["content-type"]).group(1).encode()
        found = []
        for part in request.content.split(b"--" + boundary)[1:-1]:
            head, _, body = part.strip(b"\r\n").partition(b"\r\n\r\n")
            names = dict(re.findall(r'(\w+)="([^"]*)"', head.split(b"\r\n")[0].decode()))
            found.append((names["name"], names.get("filename"), body))
        return found


class Web:
    """The download host."""

    def __init__(self, status=200, body=b"%PDF", headers=None):
        """It answers every download with this status, body and headers."""
        self.status, self.body, self.headers, self.seen = status, body, headers or {}, []

    def __call__(self, request):
        """Keep the request and answer it."""
        self.seen.append(request)
        return httpx2.Response(self.status, content=self.body, headers=self.headers)


@pytest.fixture
def api():
    """The app."""
    return Api()


@pytest.fixture(autouse=True)
def addresses(monkeypatch):
    """Host names resolved from a table, public, private and mixed, instead of DNS."""
    table = {
        "files.example": ["93.184.216.34"],
        "lan.example": ["192.168.1.5"],
        "loop.example": ["127.0.0.1"],
        "meta.example": ["169.254.169.254"],
        "mixed.example": ["93.184.216.34", "10.0.0.1"],
        "mapped.example": ["::ffff:10.0.0.1"],
        "mapped-loop.example": ["::ffff:127.0.0.1"],
        "other.example": ["93.184.216.34"],
        "files.example.evil": ["93.184.216.34"],
    }

    async def resolve(host):
        return table[host]

    monkeypatch.setattr("sesamcp.tools.upload.resolve", resolve)
    return table


def server(api, web=None, hosts=("files.example",), **kw):
    """The server in front of this app, downloading from `web` and only from `hosts`."""
    client = httpx2.AsyncClient(base_url="http://app/api", transport=httpx2.MockTransport(api))
    return make(None, spec=SPEC, client=client, fetch_hosts=hosts, fetch_transport=httpx2.MockTransport(web or Web()), **kw)


async def call(app, tool, /, **arguments):
    """Call a tool in-process: its result, errors included."""
    async with testing.client(app_from_env(app, "token", {}), "Bearer k1") as c:
        return await c.call_tool(tool, arguments, raise_on_error=False)


async def schema(app, tool):
    """A tool's input schema, as a client sees it."""
    async with testing.client(app_from_env(app, "token", {}), "Bearer k1") as c:
        return next(t for t in await c.list_tools() if t.name == tool).input_schema


async def test_the_tool_takes_a_file_instead_of_the_binary_field(api):
    s = await schema(server(api), "addAsset")
    assert set(s["properties"]) == {"title", "flag", "tags", "filename", "content_base64", "url"}
    assert not set(s.get("required", [])) & {"file", "content_base64", "url"}
    assert set((await schema(server(api), "uploadPet"))["properties"]) == {"id", "filename", "content_base64", "url"}


async def test_without_fetch_hosts_there_is_no_url(api):
    assert "url" not in (await schema(server(api, hosts=()), "addAsset"))["properties"]
    web = Web()
    result = await call(server(api, web, hosts=()), "addAsset", url="https://files.example/x.pdf")
    assert result.is_error and "Give content_base64" in result.content[0].text and not web.seen and not api.seen


async def test_base64_with_form_fields(api):
    result = await call(server(api), "addAsset", filename="a b.pdf", content_base64=B64, title="T", flag=True, tags=[1, 2])
    assert not result.is_error
    assert ("file", "a b.pdf", b"%PDF \xff") in api.parts()
    assert [p for p in api.parts() if p[1] is None] == [("title", None, b"T"), ("flag", None, b"true"), ("tags", None, b"1"), ("tags", None, b"2")]
    assert api.seen[-1].headers["x-api-key"] == "k1"


async def test_a_constant_field_is_sent_by_itself(api):
    await call(server(api), "uploadPet", id="7", filename="a.pdf", content_base64=B64)
    assert api.seen[-1].url.path == "/api/pets/7/upload"
    assert sorted(api.parts(), key=str) == sorted([("_method", None, b"PUT"), ("documents[]", "a.pdf", b"%PDF \xff")], key=str)


@pytest.mark.parametrize(
    "arguments,match",
    [
        ({"filename": "a", "content_base64": "QUJD!!!!"}, "not valid base64"),
        ({"filename": "a", "content_base64": "QUJ"}, "not valid base64"),
        ({"content_base64": B64}, "filename"),
        ({"filename": "a"}, "content_base64"),
        ({"filename": "a", "content_base64": B64, "url": "https://files.example/"}, "either"),
        ({"filename": "a", "content_base64": B64, "nope": 1}, "takes no nope"),
    ],
)
async def test_wrong_input_sends_nothing(api, arguments, match):
    result = await call(server(api), "addAsset", **arguments)
    assert result.is_error and match in result.content[0].text and not api.seen


async def test_a_path_value_cannot_leave_its_place(api):
    await call(server(api), "uploadPet", id="../../admin", filename="a", content_base64=B64)
    assert all(r.url.raw_path.startswith(b"/api/pets/") and b"/admin" not in r.url.raw_path for r in api.seen)


async def test_base64_over_the_limit(api):
    result = await call(server(api, max_upload_bytes=4), "addAsset", filename="a", content_base64=B64)
    assert result.is_error and "4 bytes" in result.content[0].text and not api.seen


@pytest.mark.parametrize(
    "headers,arguments,name",
    [
        ({}, {}, "r 1.pdf"),
        ({"content-disposition": 'attachment; filename="x.pdf"'}, {}, "x.pdf"),
        ({"content-disposition": 'attachment; filename="x.pdf"'}, {"filename": "mine.pdf"}, "mine.pdf"),
    ],
)
async def test_a_url_on_an_allowed_host(api, headers, arguments, name):
    web = Web(headers=headers)
    result = await call(server(api, web), "addAsset", url="https://files.example/d/r%201.pdf?s=1", **arguments)
    assert not result.is_error and api.parts() == [("file", name, b"%PDF")]
    (request,) = web.seen
    # connected to the address that was checked, under the host's own name
    assert request.url.host == "93.184.216.34" and request.headers["host"] == "files.example"
    assert request.extensions["sni_hostname"] == "files.example" and request.url.raw_path == b"/d/r%201.pdf?s=1"
    assert "x-api-key" not in request.headers and "authorization" not in request.headers
    assert "k1" not in str(request.headers.raw)


@pytest.mark.parametrize(
    "url",
    [
        "http://files.example/x",
        "https://other.example/x",
        "https://files.example.evil/x",
        "https://files.example:8443/x",
        "https://u:p@files.example/x",
        "file:///etc/passwd",
        "https://files.example@other.example/x",
        "https:///x",
        "x",
        "https://lan.example/x",
        "https://loop.example/x",
        "https://meta.example/x",
        "https://mixed.example/x",
        "https://mapped.example/x",
        "https://[::1/x",
    ],
)
async def test_every_other_url_is_refused_and_nothing_fetched(api, url):
    web = Web()
    hosts = ("files.example", "lan.example", "loop.example", "meta.example", "mixed.example", "mapped.example")
    result = await call(server(api, web, hosts=hosts), "addAsset", url=url)
    assert result.is_error and not web.seen and not api.seen
    assert "must be https" in result.content[0].text or "does not download from" in result.content[0].text


@pytest.mark.parametrize(
    "url,ok",
    [
        ("https://lan.example/x", True),
        ("https://loop.example/x", False),
        ("https://mapped-loop.example/x", False),
        ("https://mapped.example/x", True),
        ("https://meta.example/x", False),
    ],
)
async def test_private_hosts_can_be_allowed_but_never_loopback_or_link_local(api, url, ok):
    web = Web()
    app = server(api, web, hosts=("lan.example", "loop.example", "meta.example", "mapped.example", "mapped-loop.example"), fetch_private=True)
    assert (await call(app, "addAsset", url=url)).is_error is not ok and bool(web.seen) is ok


@pytest.mark.parametrize("web", [Web(302, headers={"location": "https://other.example/"}), Web(404), Web(body=b"x" * 50)])
async def test_a_redirect_an_error_or_too_much_is_refused(api, web):
    result = await call(server(api, web, max_upload_bytes=40), "addAsset", url="https://files.example/x")
    assert result.is_error and len(web.seen) == 1 and not api.seen


async def test_two_binary_fields_are_left_alone(api):
    assert "content_base64" not in (await schema(server(api), "twoFiles"))["properties"]


# --- POST /upload/{operationId} ------------------------------------------------------------------


def http(api, mode="token", tmp_path=None, **kw):
    """A test client of the HTTP app in this mode; the sign-in modes take a form key, and static tokens in "both"."""
    provider = None
    if mode != "token":

        async def check(form):
            return {"api_key": "from-form"}

        async def static(token):
            return {"api_key": token} if token == "k1" else None

        provider = LoginOAuthProvider(
            base_url=BASE,
            store=build_store(tmp_path, secret="k", salt="t"),
            service_name="Pets",
            fields=[LoginField("password", "Key")],
            check_login=check,
            verify_static=static if mode == "both" else None,
            token_prefix="pets_",
        )
    return TestClient(build_http_app(server(api, auth=provider, **kw), mode, stateless_http=True), base_url=BASE)


FILE = {"documents": ("r.pdf", b"%PDF")}
AUTH = {"Authorization": "Bearer k1"}


@pytest.mark.parametrize("mode", ["token", "both"])
def test_a_file_over_plain_http(api, tmp_path, mode):
    with http(api, mode, tmp_path) as c:
        r = c.post("/upload/uploadPet?id=7", files=FILE, headers=AUTH)
    assert r.status_code == 200 and r.json() == {"ok": True}
    assert api.seen[-1].url.path == "/api/pets/7/upload" and api.seen[-1].headers["x-api-key"] == "k1"
    assert ("documents[]", "r.pdf", b"%PDF") in api.parts() and ("_method", None, b"PUT") in api.parts()


@pytest.mark.parametrize("mode", ["token", "oauth", "both"])
@pytest.mark.parametrize("headers", [{}, {"Authorization": ""}])
def test_no_token_no_upload(api, tmp_path, mode, headers):
    with http(api, mode, tmp_path) as c:
        assert c.post("/upload/uploadPet?id=7", files=FILE, headers=headers).status_code == 401
    assert not api.seen


@pytest.mark.parametrize("mode", ["oauth", "both"])
def test_a_wrong_token_is_no_token(api, tmp_path, mode):
    with http(api, mode, tmp_path) as c:
        assert c.post("/upload/uploadPet?id=7", files=FILE, headers={"Authorization": "Bearer evil"}).status_code == 401
    assert not api.seen


@pytest.mark.parametrize("path", ["/upload/nope", "/upload/adminUpload", "/upload/plain", "/upload/twoFiles"])
def test_only_exposed_upload_operations(api, path):
    with http(api) as c:
        assert c.post(path, files=FILE, headers=AUTH).status_code == 404
    assert not api.seen


@pytest.mark.parametrize(
    "path,body",
    [
        ("/upload/uploadPet", {"files": FILE}),
        ("/upload/uploadPet?id=7&x=1", {"files": FILE}),
        ("/upload/uploadPet?id=7", {"data": {"a": "b"}}),
        ("/upload/uploadPet?id=7", {"content": b"raw"}),
        ("/upload/addAsset", {"files": [("a", ("1", b"1")), ("b", ("2", b"2"))]}),
        ("/upload/addAsset", {"files": FILE, "data": {"nope": "1"}}),
    ],
)
def test_a_bad_upload_sends_nothing(api, path, body):
    with http(api) as c:
        assert c.post(path, headers=AUTH, **body).status_code == 400
    assert not api.seen


def test_form_fields_and_several_files(api):
    with http(api) as c:
        c.post("/upload/addAsset", files=FILE, data={"title": "T"}, headers=AUTH)
        assert set(api.parts()) == {("file", "r.pdf", b"%PDF"), ("title", None, b"T")}
        c.post("/upload/uploadPet?id=7", files=[("d", ("1", b"1")), ("d", ("2", b"2"))], headers=AUTH)
        assert {p[1] for p in api.parts()} == {"1", "2", None}


@pytest.mark.parametrize("chunked", [False, True])
def test_too_large_is_413(api, chunked):
    body = httpx2.Request("POST", "http://x", files=FILE)
    content = body.read()
    with http(api, max_upload_bytes=10) as c:
        r = c.post("/upload/uploadPet?id=7", content=iter([content]) if chunked else content, headers={**AUTH, "content-type": body.headers["content-type"]})
    assert r.status_code == 413 and not api.seen


@pytest.mark.parametrize("status,expected", [(422, 422), (500, 500), (401, 403), (403, 403)])
def test_the_apps_refusal_reaches_the_client(api, status, expected):
    api.status = status
    with http(api) as c:
        assert c.post("/upload/uploadPet?id=7", files=FILE, headers=AUTH).status_code == expected


def test_the_host_allowlist_guards_the_upload_too(api):
    app = build_http_app(server(api), "token", allowed_hosts=["mcp.example"], stateless_http=True)
    with TestClient(app, base_url=BASE) as c:
        assert c.post("/upload/uploadPet?id=7", files=FILE, headers={**AUTH, "Host": "evil.example"}).status_code >= 400
        assert not api.seen
        assert c.post("/upload/uploadPet?id=7", files=FILE, headers={**AUTH, "Host": "mcp.example"}).status_code == 200


@pytest.mark.parametrize(
    "schema, file",
    [
        ({"type": "string", "format": "binary"}, True),
        ({"type": "string", "contentMediaType": "application/octet-stream"}, True),
        ({"type": "string", "contentMediaType": "image/png"}, True),
        ({"type": "string", "contentMediaType": "image/png", "contentEncoding": "base64"}, False),
        ({"type": "string"}, False),
        ({"type": "integer", "contentMediaType": "application/octet-stream"}, False),
        ({"type": "string", "format": "byte"}, False),
    ],
)
def test_a_file_field_in_either_openapi(schema, file):
    """3.0 says `format: binary`; 3.1 (FastAPI) says `contentMediaType`, and with a `contentEncoding` it is text."""
    from sesamcp.tools.upload import _is_binary

    assert _is_binary(schema) is file

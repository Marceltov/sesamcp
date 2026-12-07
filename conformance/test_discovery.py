"""Discovery mode and answer redaction (ADR 0008): what the client lists, how it finds and calls an operation, and which fields never
leave the server, whatever language runs it."""

import base64
import json

import backend as fake
import pytest
from service import running
from test_service import config, parts, startup_error
from wire import body_of

pytestmark = pytest.mark.openapi


@pytest.fixture(scope="module")
def target(request):
    """The language under test."""
    return request.config.getoption("--target")


@pytest.fixture(scope="module")
def backend():
    """The fake app, closed after the test."""
    b = fake.Backend()
    yield b
    b.close()


@pytest.fixture(scope="module")
def found(target, backend, tmp_path_factory):
    """A service with discovery on: search_tools and the call tools in place of the operations."""
    c = config(backend.url)
    c["openapi"] = {**c["openapi"], "discovery": True}
    with running(target, c, backend, tmp_path_factory.mktemp("found")) as s:
        yield s


@pytest.fixture(scope="module")
def ada(found):
    """An access token of Ada's at the discovery service."""
    return found.connect(api_key="key-ada").access


def listed(server, token) -> dict:
    """The tools the token sees, by name."""
    return {t["name"]: t for t in body_of(server.rpc("tools/list", token=token))["result"]["tools"]}


def test_the_client_lists_search_and_three_call_tools(found, ada):
    tools = listed(found, ada)
    assert set(tools) == {"search_tools", "call_read", "call_write", "call_destructive", "create_upload"}
    hints = {n: tools[n]["annotations"] for n in ("search_tools", "call_read", "call_write", "call_destructive")}
    assert hints["call_read"] == {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}
    # createPet is open_world
    assert hints["call_write"] == {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": True}
    assert hints["call_destructive"] == {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False}
    assert hints["search_tools"]["readOnlyHint"]
    assert tools["call_read"]["inputSchema"]["required"] == ["name"]
    assert set(tools["search_tools"]["inputSchema"]["properties"]) == {"query", "toolset", "limit"}


def test_search_without_a_query_names_the_toolsets(found, ada):
    r = found.call(ada, "search_tools")["structuredContent"]
    sets = {t["name"]: t["tools"] for t in r["toolsets"]}
    assert sets["files"] == ["getFile"]
    assert {"getPet", "addPhoto", "deletePet", "detachOwner"} <= set(sets["pets"]) and sets["pets"] == sorted(sets["pets"])


def test_search_finds_with_schema_hints_and_how_to_call(found, ada):
    r = found.call(ada, "search_tools", query="photo")["structuredContent"]
    names = [t["name"] for t in r["tools"]]
    assert names[:2] == ["addPhoto", "addPhotos"], names
    photo = r["tools"][0]
    assert photo["call"] == "call_write" and photo["toolset"] == "pets" and photo["description"].startswith("POST /pets/{petId}/photo")
    assert photo["direct"] is False
    assert {"petId", "filename", "content_base64", "upload_id"} <= set(photo["inputSchema"]["properties"])
    gone = found.call(ada, "search_tools", query="delete", toolset="pets", limit=1)["structuredContent"]
    assert [(t["name"], t["call"], t["annotations"]["destructiveHint"]) for t in gone["tools"]] == [("deletePet", "call_destructive", True)]
    every = found.call(ada, "search_tools", toolset="files")["structuredContent"]
    assert [(t["name"], t["call"]) for t in every["tools"]] == [("getFile", "call_read")] and every["more"] == 0
    for wrong in ({"toolset": "nope"}, {"limit": 0}, {"limit": 51}, {"other": 1}):
        assert found.call(ada, "search_tools", **wrong)["isError"], wrong


def test_a_call_is_the_direct_call(found, backend, ada):
    backend.requests.clear()
    r = found.call(ada, "call_read", name="getPet", arguments={"petId": "p1"})
    assert not r.get("isError") and r["structuredContent"] == {"ok": True}, r
    sent = backend.requests[-1]
    assert (sent["method"], sent["path"]) == ("GET", "/api/pets/p1")
    assert sent["headers"]["x-api-key"] == "key-ada" and sent["headers"]["x-static"] == "yes" and sent["headers"]["x-version"] == "v2.5.1"
    backend.requests.clear()
    r = found.call(ada, "call_write", name="addPhoto", arguments={"petId": "p1", "filename": "a.png", "content_base64": base64.b64encode(fake.PNG).decode()})
    assert not r.get("isError"), r
    assert ("photo", "a.png", fake.PNG) in parts(backend.to("/api/pets/p1/photo")[0])
    backend.requests.clear()
    assert not found.call(ada, "call_destructive", name="deletePet", arguments={"petId": "p1"}).get("isError")
    assert (backend.requests[-1]["method"], backend.requests[-1]["path"]) == ("DELETE", "/api/pets/p1")
    image = found.call(ada, "call_read", name="getFile", arguments={"id": "image"})
    assert image["content"][0]["type"] == "image"
    refused = found.call(ada, "call_read", name="getFile", arguments={"id": "forbidden"})
    assert refused["isError"] and "not yours" in refused["content"][0]["text"] and "HTTP 403" in refused["content"][0]["text"]
    assert found.call(ada, "call_read", name="getFile", arguments={"id": "big"})["isError"]  # max_file_bytes


@pytest.mark.parametrize(
    "tool, name, says",
    [
        ("call_write", "getPet", "call_read"),
        ("call_read", "detachOwner", "call_write"),
        ("call_read", "deletePet", "call_destructive"),
        ("call_write", "movePet", "call_destructive"),
        ("call_destructive", "getPet", "call_read"),
        ("call_destructive", "detachOwner", "call_write"),
        ("call_read", "nope", "search_tools"),
    ],
)
def test_each_call_tool_takes_only_its_kind(found, backend, ada, tool, name, says):
    backend.requests.clear()
    r = found.call(ada, tool, name=name, arguments={"petId": "p1", "ownerId": "o1", "id": "x"})
    assert r["isError"] and says in r["content"][0]["text"], r
    assert not [q for q in backend.requests if q["path"].startswith("/api/")]


def test_what_is_found_is_not_listed_nor_called_directly(found, ada):
    for name in ("getPet", "deletePet"):
        r = found.call(ada, name, petId="p1")
        assert r["isError"] and "Unknown tool" in r["content"][0]["text"]


def test_direct_lists_an_operation_besides(target, backend, tmp_path):
    c = config(backend.url)
    c["openapi"] = {**c["openapi"], "discovery": True, "direct": ["deletePet"]}
    with running(target, c, backend, tmp_path) as s:
        token = s.connect(api_key="key-ada").access
        tools = listed(s, token)
        assert set(tools) == {"search_tools", "call_read", "call_write", "call_destructive", "create_upload", "deletePet"}
        assert tools["deletePet"]["annotations"]["destructiveHint"] is True
        backend.requests.clear()
        assert not s.call(token, "deletePet", petId="p1").get("isError")
        assert not s.call(token, "call_destructive", name="deletePet", arguments={"petId": "p2"}).get("isError")
        assert [r["path"] for r in backend.requests] == ["/api/pets/p1", "/api/pets/p2"]
        found = s.call(token, "search_tools", query="deletePet")["structuredContent"]["tools"][0]
        assert (found["name"], found["direct"]) == ("deletePet", True)
        assert s.call(token, "movePet", id="x")["isError"]


@pytest.mark.parametrize(
    "direct, says",
    [
        (["search_tools__x"], "search_tools has the name of a discovery tool"),  # the tool's name is the operationId's first part
        (["nope"], "openapi.direct names nope, which the spec does not have"),
    ],
)
def test_a_wrong_direct_stops_the_start(target, backend, tmp_path, direct, says):
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "t", "version": "1"},
        "paths": {"/a": {"get": {"operationId": "look", "responses": {}}}, "/b": {"get": {"operationId": "search_tools__x", "responses": {}}}},
    }
    (tmp_path / "spec.json").write_text(json.dumps(spec))
    c = config(backend.url)
    c["openapi"] = {"spec": {"file": "spec.json"}, "api_url": f"{backend.url}/api", "discovery": True, "direct": direct}
    with running(target, c, backend, tmp_path) as s:
        assert says in startup_error(s)


# -- redaction ---------------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def hidden(target, backend, tmp_path_factory):
    """A service that removes ip_address from the app's answers and masks serial_number."""
    c = config(backend.url)
    c["openapi"] = {
        **c["openapi"],
        "toolsets": ["pets", "files", "owners"],
        "redact": {"remove": ["ip_address"], "mask": {"serial_number": {"first": 2, "last": 3}}},
    }
    with running(target, c, backend, tmp_path_factory.mktemp("hidden")) as s:
        yield s


def test_fields_are_removed_and_masked_at_any_depth(hidden):
    token = hidden.connect(api_key="key-ada").access
    r = hidden.call(token, "listOwners")
    assert r["structuredContent"] == {
        "owners": [
            {"name": "Ada", "serial_number": "01*******456", "home": {"door": "red"}},
            {"name": "Bob"},
            {"name": "Cy", "serial_number": None},
            {"name": "Di", "serial_number": "***"},
        ]
    }, r
    assert "192.168" not in json.dumps(r) and "123" not in json.dumps(r)


def test_an_error_answer_is_redacted_too(hidden):
    token = hidden.connect(api_key="key-ada").access
    r = hidden.call(token, "getFile", id="secret")
    text = r["content"][0]["text"]
    assert r["isError"] and "busy" in text and "01*******456" in text, r
    assert "192.168" not in text and "A123" not in text


def test_an_answer_without_them_is_as_it_came(hidden):
    token = hidden.connect(api_key="key-ada").access
    assert hidden.call(token, "listPets")["structuredContent"] == {"result": [{"id": "p1", "name": "Rex"}]}
    assert hidden.call(token, "getFile", id="text")["content"][0]["text"] == "hello"

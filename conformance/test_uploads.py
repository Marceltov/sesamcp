"""Uploads by URL: create_upload, the PUT, and a tool that takes the upload_id."""

import httpx
import pytest

pytestmark = pytest.mark.library


@pytest.fixture
def ada(server):
    """An access token of Ada's at the example server."""
    return server.tokens().access


def create(server, token, **kw):
    """Make an upload through create_upload, which must not refuse."""
    r = server.call(token, "create_upload", **{"filename": "a.txt", **kw})
    assert not r.get("isError"), r
    return r["structuredContent"]


def refused(server, token, tool, **kw):
    """Call a tool that must refuse: its message."""
    r = server.call(token, tool, **kw)
    assert r["isError"], r
    return r["content"][0]["text"]


def put(made, data=b"hello", **kw):
    """Send the bytes to the upload's URL."""
    return httpx.put(made["upload_url"], content=data, **kw)


def read(server, token, *ids, **kw):
    """Read uploaded files through the example's read_files tool."""
    return server.call(token, "read_files", upload_ids=list(ids), **kw)


def test_a_file_by_url(server, ada):
    made = create(server, ada, filename="../x/Größe 1.txt", size=5)
    assert made["upload_url"].startswith(f"{server.base}/uploads/") and len(made["upload_id"]) == 32 and made["max_bytes"] == 1000
    assert made["upload_id"] not in made["upload_url"] and made["expires_at"].endswith("Z")
    assert made["upload_url"] in made["guidance"][0] and "curl" in made["guidance"][0] and made["upload_id"] in made["guidance"][1]
    r = put(made)
    assert r.status_code == 201 and r.json() == {"upload_id": made["upload_id"], "size": 5} and r.headers["cache-control"] == "no-store"
    files = [{"filename": "Größe 1.txt", "size": 5, "text": "hello"}]
    assert read(server, ada, made["upload_id"], keep=True)["structuredContent"]["files"] == files
    assert read(server, ada, made["upload_id"])["structuredContent"]["files"] == files
    assert "no upload" in refused(server, ada, "read_files", upload_ids=[made["upload_id"]])
    assert put(made).status_code == 404


def test_it_takes_one_file(server, ada):
    made = create(server, ada)
    assert put(made).status_code == 201 and put(made, b"other").status_code == 409
    assert read(server, ada, made["upload_id"])["structuredContent"]["files"][0]["text"] == "hello"


def test_a_refused_file_may_be_sent_again(server, ada):
    made = create(server, ada, size=5)
    assert "no file yet" in refused(server, ada, "read_files", upload_ids=[made["upload_id"]])

    def chunks(n):
        yield b"x" * n

    for data, status in ((b"", 400), (b"four", 400), (b"sixsix", 400), (b"x" * 1001, 413), (chunks(1001), 413)):
        try:
            assert put(made, data).status_code == status
        except httpx.TransportError:  # the server may hang up on a body it won't read
            assert status == 413
    assert put(made).status_code == 201
    assert not read(server, ada, made["upload_id"]).get("isError")


def test_the_url_only_sends_this_one_file(server, ada):
    made = create(server, ada)
    assert httpx.get(made["upload_url"]).status_code in (404, 405)
    assert httpx.post(made["upload_url"], content=b"x").status_code in (404, 405)
    assert httpx.put(f"{server.base}/uploads/{made['upload_id']}", content=b"x").status_code == 404
    assert put(made).status_code == 201 and httpx.get(made["upload_url"]).status_code in (404, 405)
    read(server, ada, made["upload_id"])


def test_it_belongs_to_the_person_and_the_client(server, ada):
    made = create(server, ada)
    assert put(made).status_code == 201
    for other in (server.tokens("anna@example.com").access, server.tokens().access):
        assert "no upload" in refused(server, other, "read_files", upload_ids=[made["upload_id"]])
    assert not read(server, ada, made["upload_id"]).get("isError")


def test_uploads_are_taken_together_or_not_at_all(server, ada):
    one, two = create(server, ada), create(server, ada, filename="b.txt")
    assert put(one).status_code == 201
    ids = [one["upload_id"], two["upload_id"]]
    assert "no file yet" in refused(server, ada, "read_files", upload_ids=ids)
    assert "twice" in refused(server, ada, "read_files", upload_ids=[ids[0], ids[0]])
    assert put(two, b"2").status_code == 201
    assert [f["filename"] for f in read(server, ada, *ids)["structuredContent"]["files"]] == ["a.txt", "b.txt"]


@pytest.mark.parametrize(
    "arguments, says",
    [
        ({"filename": ""}, "filename"),
        ({"filename": "a/.."}, "filename"),
        ({"filename": "x" * 201}, "filename"),
        ({"filename": "a", "size": 0}, "size"),
        ({"filename": "a", "size": 1001}, "limit of 1000 bytes"),
    ],
)
def test_uploads_that_are_not_made(server, ada, arguments, says):
    assert says in refused(server, ada, "create_upload", **arguments)


def test_a_person_has_so_many_at_a_time(server, ada):
    made = [create(server, ada) for _ in range(4)]
    assert "4 uploads are open" in refused(server, ada, "create_upload", filename="a")
    assert put(made[0]).status_code == 201
    read(server, ada, made[0]["upload_id"])
    create(server, ada)


def test_a_person_has_their_own_room(server):
    """Half of the server's 2500 bytes, over all their clients; what one takes leaves room for the next."""
    first, second = (server.tokens("anna@example.com").access for _ in range(2))
    made = [create(server, t) for t in (first, second)]
    assert put(made[0], b"x" * 1000).status_code == 201
    full = put(made[1], b"x" * 1000)
    assert full.status_code == 503 and "your files" in full.json()["error"]
    read(server, first, made[0]["upload_id"])
    assert put(made[1], b"x" * 1000).status_code == 201
    read(server, second, made[1]["upload_id"])


def test_without_a_sign_in_there_is_none(server):
    assert server.rpc("tools/call", {"name": "create_upload", "arguments": {"filename": "a"}}).status_code == 401

"""What conformance/test_uploads.py can't reach over HTTP: time running out, a body that breaks off, and what is left on disk."""

import asyncio

import pytest
from sesamcp.uploads import UploadError, Uploads, owner_of, plain_name
from starlette.requests import Request


@pytest.fixture
def clock():
    """The time, which a test moves on."""
    return [1_800_000_000.0]


@pytest.fixture
def uploads(tmp_path, clock):
    """Uploads of at most 100 bytes for 60 seconds, on the test's clock."""
    return Uploads(tmp_path / "waiting", base_url="https://x.test/", max_bytes=100, ttl=60, now=lambda: clock[0])


def put(uploads, made, *messages):
    """Send an upload's PUT with these ASGI messages; a body of "hello" without any."""
    sent = list(messages or ({"type": "http.request", "body": b"hello"},))

    async def receive():
        if not sent:
            await asyncio.sleep(60)
        return sent.pop(0)

    scope = {"type": "http", "method": "PUT", "path": "/", "query_string": b"", "headers": [], "path_params": {"token": made["upload_url"].rsplit("/", 1)[-1]}}
    return asyncio.run(uploads.receive(Request(scope, receive))).status_code


def left(uploads):
    """The files on disk."""
    return [p.name for p in uploads.directory.iterdir()]


def test_it_expires_with_its_file(uploads, clock):
    sent, waiting = uploads.create("ada", "a"), uploads.create("ada", "b")
    assert sent["upload_url"].startswith("https://x.test/uploads/")
    assert put(uploads, sent) == 201 and left(uploads) == [sent["upload_id"]]
    assert (uploads.directory / sent["upload_id"]).stat().st_mode & 0o777 == 0o600
    clock[0] += 60
    assert put(uploads, waiting) == 404 and left(uploads) == []
    with pytest.raises(UploadError):
        uploads.take("ada", [sent["upload_id"]])


def test_one_in_use_outlives_its_time(uploads, clock):
    made = uploads.create("ada", "a")
    put(uploads, made)
    with uploads.take("ada", [made["upload_id"]]) as taken:
        with pytest.raises(UploadError, match="in use"):
            uploads.take("ada", [made["upload_id"]])
        clock[0] += 60
        uploads.create("ada", "b")
        assert taken.files[0].path.read_bytes() == b"hello"
    uploads.create("ada", "c")
    assert left(uploads) == []


def test_a_failure_leaves_the_upload(uploads):
    made = uploads.create("ada", "a")
    put(uploads, made)
    with pytest.raises(RuntimeError), uploads.take("ada", [made["upload_id"]]):
        raise RuntimeError
    with uploads.take("ada", [made["upload_id"]]) as taken:
        taken.used()
    assert left(uploads) == []


def test_a_body_that_breaks_off_or_never_ends(uploads, clock):
    made = uploads.create("ada", "a")
    half = {"type": "http.request", "body": b"x" * 50, "more_body": True}
    assert put(uploads, made, half, {"type": "http.disconnect"}) == 400 and left(uploads) == []
    uploads.ttl = 0.05
    late = uploads.create("ada", "b")
    assert put(uploads, late, half) == 400 and left(uploads) == []
    assert put(uploads, made, {"type": "http.request", "body": b"x" * 100}) == 201
    assert uploads._bytes == 100  # noqa: SLF001 - the bytes held count is what this test is about


def test_a_restart_clears_what_waited(uploads, tmp_path):
    put(uploads, uploads.create("ada", "a"))
    Uploads(tmp_path / "waiting", base_url="https://x.test", max_bytes=1)
    assert left(uploads) == []


def test_a_name_only():
    assert [plain_name(n) for n in ("a/b.3mf", "..\\c", "d\n", "..", "x/", " e ")] == ["b.3mf", "c", "d", "", "", "e"]


def big(uploads, owner):
    """Make an upload of the owner's and send it 100 bytes."""
    return put(uploads, uploads.create(owner, "f"), {"type": "http.request", "body": b"x" * 100})


def test_one_person_takes_half_of_the_room_over_all_their_clients(tmp_path):
    u = Uploads(tmp_path / "w", base_url="https://x.test", max_bytes=100, max_total_bytes=400)
    assert [big(u, owner_of(*who)) for who in (("a", "1"), ("a", "2"), ("a", "3"), ("b", "1"))] == [201, 201, 503, 201]


def test_all_of_them_take_no_more_than_the_room(tmp_path):
    u = Uploads(tmp_path / "w", base_url="https://x.test", max_bytes=100, max_total_bytes=250)
    assert [big(u, owner_of(who, "1")) for who in "abc"] == [201, 201, 503]


def test_another_client_of_the_same_person(tmp_path):
    u = Uploads(tmp_path / "w", base_url="https://x.test", max_bytes=100, per_owner=1)
    made = u.create(owner_of("a", "1"), "f")
    put(u, made)
    with pytest.raises(UploadError, match="no upload"):
        u.take(owner_of("a", "2"), [made["upload_id"]])
    with pytest.raises(UploadError, match="uploads are open"):
        u.create(owner_of("a", "2"), "f")
    u.create(owner_of("b", "1"), "f")


def test_who_holds_more_makes_room_for_who_holds_less(tmp_path):
    u = Uploads(tmp_path / "w", base_url="https://x.test", max_bytes=100, max_total_bytes=400)
    for who in "aabb":
        assert big(u, owner_of(who, "1")) == 201
    first = next(iter(u._by_id))  # noqa: SLF001 - which upload went first is what this test is about
    assert [big(u, owner_of(who, "1")) for who in "cd"] == [201, 201]
    assert first not in u._by_id and len(left(u)) == 4 and u._bytes == 400  # noqa: SLF001 - which upload went, and the bytes held, are what this test is about
    assert big(u, owner_of("e", "1")) == 503  # everyone holds one
    assert len(left(u)) == 4 and u._bytes == 400  # noqa: SLF001 - the bytes held count is what this test is about


def test_a_body_that_dawdles_makes_room_too(tmp_path):
    u = Uploads(tmp_path / "w", base_url="https://x.test", max_bytes=100, max_total_bytes=200)
    slow = u.create(owner_of("a", "1"), "f")

    def scope(made):
        return {
            "type": "http",
            "method": "PUT",
            "path": "/",
            "query_string": b"",
            "headers": [],
            "path_params": {"token": made["upload_url"].rsplit("/", 1)[-1]},
        }

    async def main():
        first = [{"type": "http.request", "body": b"x" * 99, "more_body": True}]

        async def dawdle():
            return first.pop() if first else await asyncio.sleep(3600)

        async def send(made, size):
            async def receive():
                return {"type": "http.request", "body": b"x" * size}

            return (await u.receive(Request(scope(made), receive))).status_code

        waiting = asyncio.create_task(u.receive(Request(scope(slow), dawdle)))
        await asyncio.sleep(0.05)
        assert await send(u.create(owner_of("b", "1"), "f"), 60) == 201
        assert await send(u.create(owner_of("c", "1"), "f"), 60) == 201
        assert (await asyncio.wait_for(waiting, 2)).status_code == 503

    asyncio.run(main())
    assert u._bytes == 120 and len(left(u)) == 2  # noqa: SLF001 - the bytes held count is what this test is about

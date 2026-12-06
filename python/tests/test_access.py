"""What conformance can't reach over HTTP: time passing, people taken off the list, and wrong wiring."""

from datetime import UTC, datetime, timedelta

import pytest
from fastmcp import Client, FastMCP
from key_value.aio.stores.memory import MemoryStore
from sesamcp import access as module
from sesamcp.access import Access
from sesamcp.toolkit import Who, add_tool

ADA = {"person": "ada", "label": "Ada"}


@pytest.fixture
def out():
    """The people no longer allowed in; a test adds to it."""
    return set()


@pytest.fixture
def access(out):
    """Access over a memory store, for the people not in `out`."""

    async def allowed(person):
        return person not in out

    return Access(MemoryStore(), token_prefix="t_", allowed=allowed)


async def call(access, token):
    """Who a REST call with this token acts as."""
    return await access.rest_caller({"authorization": f"Bearer {token}"})


async def test_an_expired_token_is_refused(access, monkeypatch):
    made = await access.create_api_token("ada", "Ada", name="n", scope="read", expires_in_days=1)
    assert (await call(access, made["token"])).actor == "Ada"

    class Later(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime.now(UTC) + timedelta(days=1, seconds=1)

    monkeypatch.setattr(module, "datetime", Later)
    assert await call(access, made["token"]) is None


async def test_a_person_taken_off_the_list_is_out(access, out):
    grant = await access.connect(ADA, "c", "Claude")
    made = await access.create_api_token("ada", "Ada", name="n", scope="read")
    assert await access.stands(grant)
    out.add("ada")
    assert not await access.stands(grant) and await call(access, made["token"]) is None


async def test_old_tokens_stay_dead_after_connecting_again(access):
    old = await access.connect(ADA, "c", "Claude")
    await access.revoke_connection("ada", old["connection"])
    new = await access.connect(ADA, "c", "Claude")
    assert await access.stands(new) and not await access.stands(old)


async def test_the_token_itself_is_not_stored(access):
    made = await access.create_api_token("ada", "Ada", name="n", scope="read")
    assert made["token"] not in str(await access._record("ada"))  # noqa: SLF001 - what the store holds is what this test is about


async def test_a_grant_without_a_person_is_a_wiring_error(access):
    with pytest.raises(ValueError, match="needs the person"):
        await access.connect({"api_key": "k"}, "c", "Claude")


async def test_a_result_without_guidance_is_an_error(caplog):
    mcp = FastMCP("t")

    @add_tool(mcp, output={})
    async def bad(who: Who):
        return {}

    with pytest.MonkeyPatch.context() as m:
        m.setattr("sesamcp.toolkit.caller", lambda: Who("p", "P", "P via C", "c"))
        async with Client(mcp) as client:
            r = await client.call_tool("bad", {}, raise_on_error=False)
    assert r.is_error and r.content[0].text == "internal error" and "needs guidance" in caplog.text


def test_a_tool_wired_wrong_is_refused_at_start():
    mcp = FastMCP("t")
    with pytest.raises(ValueError, match="guidance"):
        add_tool(mcp, output={"guidance": list[str]})
    with pytest.raises(TypeError, match="first parameter"):

        @add_tool(mcp, output={})
        async def no_who(text: str):
            return {"guidance": []}

    with pytest.raises(TypeError, match="async"):

        @add_tool(mcp, output={})
        def sync(who: Who):
            return {"guidance": []}

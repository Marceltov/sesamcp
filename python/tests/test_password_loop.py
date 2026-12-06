"""A password check must not hold up everyone else's requests."""

import asyncio
import threading
from types import SimpleNamespace

import httpx
from sesamcp import login


def test_a_password_check_leaves_the_event_loop_free(monkeypatch):
    began, go = threading.Event(), threading.Event()

    def verify(_hash, _password):
        began.set()
        assert go.wait(5), "the event loop was blocked"
        return True

    monkeypatch.setattr(login, "_HASHER", SimpleNamespace(verify=verify))
    proxy = SimpleNamespace(login=SimpleNamespace(form_kind="users", users=f"ada:{login._DUMMY_HASH}"))  # noqa: SLF001 - the dummy hash, as a known user's

    async def main():
        check = asyncio.create_task(login._form_check(proxy, httpx.AsyncClient(), set())({"user": "ada", "password": "x"}))  # noqa: SLF001 - the form check alone, to see it leaves the event loop free
        for _ in range(200):
            await asyncio.sleep(0.01)
            if began.is_set():
                break
        go.set()
        return await check

    assert asyncio.run(main()) == {"user": "ada"}

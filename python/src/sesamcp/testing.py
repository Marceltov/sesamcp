"""Driving the app production serves in a test: its lifespan, and an MCP client talking to it in process.

    app = server.app_from_env(mcp, "token", {})
    async with testing.client(app, "Bearer key") as client:
        await client.call_tool("listPets", {})

Works on any ASGI app, whatever wraps it, so a test needs no access to what is inside.
"""

import asyncio
import contextlib

import httpx2
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport

BASE_URL = "http://localhost"


@contextlib.asynccontextmanager
async def lifespan(app):
    """Run the app's startup and shutdown around the block, as uvicorn does; a failed startup raises."""
    to_app: asyncio.Queue = asyncio.Queue()
    from_app: asyncio.Queue = asyncio.Queue()

    async def run():
        try:
            await app({"type": "lifespan", "asgi": {"version": "3.0"}, "state": {}}, to_app.get, from_app.put)
        except Exception as e:  # noqa: BLE001 — handed to the waiting side below
            await from_app.put({"type": "crashed", "message": f"{type(e).__name__}: {e}"})

    async def step(name: str):
        await to_app.put({"type": f"lifespan.{name}"})
        answer = await from_app.get()
        if answer["type"] != f"lifespan.{name}.complete":
            raise RuntimeError(f"the app's {name} failed: {answer.get('message', '')}")

    task = asyncio.create_task(run())
    try:
        await step("startup")
        yield
        await step("shutdown")
    finally:
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task


@contextlib.asynccontextmanager
async def client(app, authorization: str, *, path: str = "/mcp", base_url: str = BASE_URL):
    """A connected MCP client whose requests reach `app` in process, with this Authorization header."""
    def in_process(headers=None, timeout=None, auth=None, **_):
        return httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url=base_url, headers=headers,
                                  auth=auth, timeout=timeout)
    transport = StreamableHttpTransport(url=base_url + path, headers={"Authorization": authorization},
                                        httpx_client_factory=in_process)
    async with lifespan(app), Client(transport) as connected:
        yield connected

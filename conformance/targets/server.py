"""The example server of the Python library, as the conformance suite wants it (README.md)."""

import os
from pathlib import Path
from typing import Literal

from fastmcp import FastMCP
from sesamcp import server
from sesamcp.access import API_TOKEN_DAYS, Access
from sesamcp.signin import LoginField, LoginOAuthProvider, LoginRejected, build_store
from sesamcp.toolkit import Who, add_tool, refuse
from sesamcp.uploads import UploadError, Uploads, add_create_upload, owner_of
from starlette.requests import Request
from starlette.responses import JSONResponse

BASE = os.environ["PUBLIC_URL"]
PEOPLE = ("ada@example.com", "anna@example.com")


async def check(form: dict) -> dict:
    """The example's sign-in: the two people, with the password "pw"."""
    if form["email"] not in PEOPLE or form["password"] != "pw":
        raise LoginRejected("Wrong email or password.")
    return {"person": form["email"], "label": form["email"]}


TTL = float(os.environ.get("UPLOAD_TTL", "900"))
uploads = Uploads(Path(os.environ["DATA_DIR"]) / "uploads", base_url=BASE, max_bytes=1000, max_total_bytes=2500, per_owner=4, ttl=TTL)
store = build_store(Path(os.environ["DATA_DIR"]) / "oauth", secret="conformance", salt="conformance")
access = Access(store, token_prefix="cnf_")
provider = LoginOAuthProvider(
    base_url=BASE,
    store=store,
    service_name="Conformance",
    check_login=check,
    token_prefix="cnfo_",
    fields=[LoginField("email", "Email"), LoginField("password", "Password", type="password")],
    failed_login_delay=0,
    access=access,
)
mcp = FastMCP("conformance", instructions="An example.", auth=provider)

TOKEN = {"id": str, "name": str, "scope": str, "start": str, "created_at": str, "expires_at": str | None, "last_used_at": str | None}


@add_tool(mcp, output={"actor": str, "person": str}, read_only=True)
async def whoami(who: Who):
    """Who this call acts for."""
    return {"actor": who.actor, "person": who.person, "guidance": ["Tell the person who they are."]}


@add_tool(mcp, output={"text": str})
async def echo(who: Who, text: str):
    """Says the text back."""
    if text == "?":
        return refuse("a question mark is no text", guidance=["Ask the user what to say."])
    return {"text": text, "guidance": [f'Said "{text}".']} if text else refuse("nothing to say")


@add_tool(mcp, output={})
async def boom(who: Who):
    """Breaks."""
    raise RuntimeError("secret path /etc/boom")


@add_tool(mcp, output={**TOKEN, "token": str})
async def create_api_token(who: Who, name: str, scope: Literal["read", "read+write"], expires_in_days: int | None = API_TOKEN_DAYS.default):
    """Makes an API token."""
    made = await access.create_api_token(who.person, who.label, name=name, scope=scope, expires_in_days=expires_in_days)
    return refuse(made["error"]) if "error" in made else {**made, "guidance": ["Show it once."]}


@add_tool(mcp, output={"tokens": list}, read_only=True)
async def list_api_tokens(who: Who):
    """The person's API tokens."""
    return {"tokens": await access.api_tokens(who.person), "guidance": []}


@add_tool(mcp, output={})
async def revoke_api_token(who: Who, id: str):  # noqa: A002 - "id" is the MCP tool's public input name, shared with the TypeScript target
    """Revokes an API token."""
    return {"guidance": []} if await access.revoke_api_token(who.person, id) else refuse("no such token")


@add_tool(mcp, output={"connections": list}, read_only=True)
async def list_connections(who: Who):
    """The person's connections."""
    return {"connections": await access.connections(who.person), "guidance": []}


@add_tool(mcp, output={})
async def revoke_connection(who: Who, id: str):  # noqa: A002 - "id" is the MCP tool's public input name, shared with the TypeScript target
    """Revokes a connection."""
    return {"guidance": []} if await access.revoke_connection(who.person, id) else refuse("no such connection")


@mcp.custom_route("/api/v1/whoami", methods=["GET"])
async def rest(request: Request):
    """GET /api/v1/whoami: who an API token acts as, 401 for anything else."""
    caller = await access.rest_caller(request.headers)
    if caller is None:
        return JSONResponse({"error": "sign in"}, status_code=401)
    return JSONResponse({"actor": caller.actor, "scope": caller.scope, "kind": caller.kind})


add_create_upload(mcp, uploads)


@add_tool(mcp, output={"files": list})
async def read_files(who: Who, upload_ids: list[str], keep: bool = False):
    """Reads uploads; `keep` leaves them."""
    try:
        taken = uploads.take(owner_of(who.person, who.client_id), upload_ids)
    except UploadError as e:
        return refuse(str(e))
    with taken:
        files = [{"filename": f.filename, "size": f.size, "text": f.path.read_bytes().decode()} for f in taken.files]
        if not keep:
            taken.used()
    return {"files": files, "guidance": []}


server.register_routes(mcp)
server.run(server.app_from_env(mcp, "oauth"), {"MCP_HOST": "127.0.0.1", "MCP_PORT": os.environ["PORT"]})

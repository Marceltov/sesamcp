"""A file reaches a tool without passing through the model.

`create_upload` gives out a URL that takes one PUT of the file's bytes (`curl -T`) and needs no other credential; another tool then takes
the `upload_id`. What a tool call carries is written by the model byte by byte, and a shell doesn't hold the connection's access token, so
neither base64 nor the app's own API does for a large file.

An upload belongs to whoever made it: for anyone else its id does not exist, and its URL can only send that one file. The list is in memory
and the files in a directory of their own, so this is for one process: a restart forgets what was waiting, and clears the directory.
"""

import asyncio
import hashlib
import json
import os
import re
import secrets
import shutil
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

from fastmcp import FastMCP
from fastmcp.server.dependencies import get_access_token
from pydantic import Field
from starlette.requests import ClientDisconnect, Request
from starlette.responses import JSONResponse, Response

from sesamcp.access import STATIC_CLIENT_ID
from sesamcp.toolkit import Who, add_tool, refuse

PATH = "/uploads"
MAX_UPLOADS = 1000
CREATE_UPLOAD = (
    "Makes a short-lived URL to send one file to from a shell (curl -T), so its bytes never pass through the conversation; "
    "then pass the upload_id to the tool that takes the file."
)


class UploadError(Exception):
    """Why an upload can't be made or used; the message is for the caller."""


@dataclass(eq=False)
class _Upload:
    id: str
    token: str  # its hash
    owner: str
    filename: str
    expected: int | None
    expires: float
    size: int = 0
    state: str = "waiting"  # receiving, sent, used
    evicted: bool = False  # it made way for someone else's file
    deadline: asyncio.Timeout | None = None


@dataclass(frozen=True)
class SentFile:
    """A file that was sent: what its maker called it, and where it waits."""

    id: str
    filename: str
    path: Path
    size: int


class Taken:
    """Files in use, until the `with` block ends: `used()` inside it deletes them, else they are left for another try."""

    def __init__(self, found: list[_Upload], path_of: Callable[[_Upload], Path], drop: Callable[[_Upload], None]):
        """`path_of` says where an upload's bytes are, `drop` deletes one for good."""
        self._drop, self._found, self._used = drop, found, False
        self.files = [SentFile(u.id, u.filename, path_of(u), u.size) for u in found]

    def used(self) -> None:
        """Mark the files used: they are deleted when the block ends."""
        self._used = True

    def __enter__(self) -> "Taken":
        """The files, held until the block ends."""
        return self

    def __exit__(self, *_) -> None:
        """Delete the files when they were used, else give them back to be taken again."""
        for u in self._found:
            if self._used:
                self._drop(u)
            else:
                u.state = "sent"


def _hash(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def plain_name(name: str) -> str:
    """A file's name without any directory or control character; empty when nothing is left."""
    plain = re.sub(r"[\x00-\x1f\x7f]", "", re.split(r"[/\\]", name)[-1]).strip()
    return "" if plain in (".", "..") else plain


def owner_of(person: str, *client: str, of: str | None = None) -> str:
    """Whose an upload is: the person's, through this one client. All of one person's share that person's room; `of` names
    who that is where `person` is only one login."""
    return f"{_hash(of or person)}.{_hash(json.dumps([person, *client]))}"


KEY_ONLY = "Uploads by URL need a sign-in. With the app's own key, send the file to POST /upload/<tool> with that key."


def caller() -> str:
    """Whose uploads these are, for the call being served. Only a sign-in's: an app's own key is checked by the app alone, and anyone
    can send one that isn't."""
    access = get_access_token()
    if access is None or access.client_id == STATIC_CLIENT_ID:
        raise UploadError(KEY_ONLY)
    grant = access.claims.get("grant") or {}
    same = {k: v for k, v in grant.items() if k not in ("connection", "client_name", "linked")}  # over all clients
    of = same.get("@account") or json.dumps(same, sort_keys=True)  # login.ACCOUNT
    return owner_of(json.dumps(grant, sort_keys=True), access.client_id, of=of)


def _person(owner: str) -> str:
    """Who an owner is, whatever the client."""
    return m.group(1) if (m := re.match(r"([0-9a-f]{64})\.", owner)) else owner


CROWDED = "this upload made way for others' files: make a new one in a few minutes"


def _no(status: int, why: str) -> JSONResponse:
    return JSONResponse({"error": why}, status, headers={"Cache-Control": "no-store"})


class Uploads:
    """Files sent ahead of a tool call, by PUT to a URL that holds a secret: kept on disk for `ttl` seconds, within a room per person and a room for all."""

    def __init__(
        self,
        directory: Path,
        *,
        base_url: str,
        max_bytes: int,
        max_total_bytes: int | None = None,
        ttl: float = 15 * 60,
        per_owner: int = 20,
        now: Callable[[], float] = time.time,
    ):
        """`directory` is for this alone: it is cleared. `base_url` is the server's public address."""
        self.directory, self.base_url, self.max_bytes = directory, base_url.rstrip("/"), max_bytes
        self.total, self.ttl, self.per_owner, self.now = max_total_bytes or 4 * max_bytes, ttl, per_owner, now
        self.share = max(max_bytes, self.total // 2)  # one person never takes all of the room
        self._by_id: dict[str, _Upload] = {}
        self._by_token: dict[str, _Upload] = {}
        self._bytes = 0
        shutil.rmtree(directory, ignore_errors=True)
        directory.mkdir(parents=True, mode=0o700)

    def _path(self, u: _Upload) -> Path:
        return self.directory / u.id

    def _drop(self, u: _Upload) -> None:
        self._by_id.pop(u.id, None)
        self._by_token.pop(u.token, None)
        self._bytes -= u.size
        u.size = 0
        self._path(u).unlink(missing_ok=True)

    def _sweep(self) -> None:
        now = self.now()
        # One being received ends by itself when its time is up, and one in use when its user is done.
        for u in [u for u in self._by_id.values() if u.expires <= now and u.state in ("waiting", "sent")]:
            self._drop(u)

    def create(self, owner: str, filename: str, size: int | None = None) -> dict:
        """upload_id, upload_url, expires_at and max_bytes of a new upload."""
        self._sweep()
        filename = plain_name(filename)
        if not 0 < len(filename) <= 200:
            raise UploadError("filename: the file's own name, 1 to 200 characters")
        if size is not None and size < 1:
            raise UploadError("size: the file's size in bytes")
        if size is not None and size > self.max_bytes:
            raise UploadError(f"the file is over this server's limit of {self.max_bytes} bytes")
        if sum(_person(u.owner) == _person(owner) for u in self._by_id.values()) >= self.per_owner:
            raise UploadError(f"{self.per_owner} uploads are open already: use them, or wait until they expire")
        if len(self._by_id) >= MAX_UPLOADS:
            raise UploadError("too many uploads are open: try again in a few minutes")
        token = secrets.token_urlsafe(32)
        u = _Upload(secrets.token_hex(16), _hash(token), owner, filename, size, self.now() + self.ttl)
        self._by_id[u.id] = self._by_token[u.token] = u
        expires = datetime.fromtimestamp(u.expires, UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        return {"upload_id": u.id, "upload_url": f"{self.base_url}{PATH}/{token}", "expires_at": expires, "max_bytes": self.max_bytes}

    async def receive(self, request: Request) -> Response:
        """PUT of an upload's file, its raw bytes. A file that is refused may be sent again; a second one after one was taken may not."""
        self._sweep()
        u = self._by_token.get(_hash(request.path_params["token"]))
        if not u or u.expires <= self.now():
            return _no(404, "no such upload, or it has expired")
        if u.state != "waiting":
            return _no(409, "this upload has its file already")
        declared = request.headers.get("content-length", "")
        if declared.isdecimal() and int(declared) > self.max_bytes:
            return _no(413, f"over this server's limit of {self.max_bytes} bytes")
        u.state = "receiving"
        sent = False
        try:
            # A body that never ends must not hold its place longer than the upload stands.
            async with asyncio.timeout(max(0, u.expires - self.now())) as u.deadline:
                refused = await self._write(request, u)
            sent = refused is None
        except (ClientDisconnect, TimeoutError):
            refused = _no(503, CROWDED) if u.evicted else _no(400, "the file did not arrive whole")
        finally:
            u.deadline = None
            if u.evicted:
                self._path(u).unlink(missing_ok=True)
                sent = False
            elif sent:
                u.state = "sent"
            else:
                self._bytes -= u.size
                u.size, u.state = 0, "waiting"
                self._path(u).unlink(missing_ok=True)
                if u.expires <= self.now():
                    self._drop(u)
        if u.evicted:
            return _no(503, CROWDED)
        return refused or JSONResponse({"upload_id": u.id, "size": u.size}, 201, headers={"Cache-Control": "no-store"})

    def _room_for(self, u: _Upload) -> bool:
        """Whether `u` fits. Who holds more makes way for who holds less: their oldest goes, unless it is in use."""
        while self._bytes > self.total:
            held: dict[str, int] = {}
            for o in self._by_id.values():
                held[_person(o.owner)] = held.get(_person(o.owner), 0) + o.size
            mine = held[_person(u.owner)]
            most = max(
                (o for o in self._by_id.values() if o.size and o.state in ("sent", "receiving") and held[_person(o.owner)] > mine),
                key=lambda o: held[_person(o.owner)],
                default=None,
            )  # the first of the largest: the oldest
            if most is None:
                return False
            most.evicted = True
            if most.deadline:
                most.deadline.reschedule(asyncio.get_running_loop().time())
            self._drop(most)
        return True

    async def _write(self, request: Request, u: _Upload) -> Response | None:
        fd = os.open(self._path(u), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as file:
            async for chunk in request.stream():
                if u.evicted:
                    return _no(503, CROWDED)
                u.size += len(chunk)
                self._bytes += len(chunk)
                if u.size > self.max_bytes:
                    return _no(413, f"over this server's limit of {self.max_bytes} bytes")
                if sum(o.size for o in self._by_id.values() if _person(o.owner) == _person(u.owner)) > self.share:
                    return _no(503, "your files take up too much room: use them, or try again in a few minutes")
                if not self._room_for(u):
                    return _no(503, "too many files are waiting: try again in a few minutes")
                file.write(chunk)
        if not u.size:
            return _no(400, "the file is empty")
        if u.expected is not None and u.size != u.expected:
            return _no(400, f"{u.size} bytes arrived, but the upload was made for {u.expected}")
        return None

    def take(self, owner: str, ids: Sequence[str]) -> Taken:
        """The owner's uploads, for use now: nobody else takes them until the `with` block ends."""
        self._sweep()
        if len({str(i) for i in ids}) != len(ids):
            raise UploadError("the same upload_id is given twice")
        found = []
        for one in ids:
            u = self._by_id.get(one) if isinstance(one, str) else None
            if not u or u.owner != owner or u.expires <= self.now():
                raise UploadError(f"no upload {one}: it was used, has expired, or was never made")
            if u.state in ("waiting", "receiving"):
                raise UploadError(f"upload {one} has no file yet: send it to its upload_url first")
            if u.state == "used":
                raise UploadError(f"upload {one} is in use")
            found.append(u)
        for u in found:
            u.state = "used"
        return Taken(found, self._path, self._drop)

    def register_route(self, mcp: FastMCP) -> None:
        """Add the PUT route uploads are sent to."""
        mcp.custom_route(PATH + "/{token}", methods=["PUT"])(self.receive)


def guidance(made: dict) -> list[str]:
    """What to do with a new upload."""
    return [
        f"Send the file from a shell: curl -sS --fail-with-body -T <path of the file> '{made['upload_url']}'. Do it before "
        f"{made['expires_at']}; the file may have at most {made['max_bytes']} bytes.",
        f'It answers 201. Then pass upload_id "{made["upload_id"]}" to the tool that takes the file. The URL is a secret until then and takes one file.',
    ]


FILENAME = Annotated[str, Field(description="The file's name, with its extension.")]
SIZE = Annotated[int | None, Field(description="The file's size in bytes; the upload then takes exactly that many.")]


def add_create_upload(mcp: FastMCP, uploads: Uploads, *, description: str = CREATE_UPLOAD) -> None:
    """The tool `create_upload` and the route its URLs name. `owner_of(who.person, who.client_id)` is whose an upload is."""

    async def create_upload(who: Who, filename: FILENAME, size: SIZE = None):
        try:
            made = uploads.create(owner_of(who.person, who.client_id), filename, size)
        except UploadError as e:
            return refuse(str(e))
        return {**made, "guidance": guidance(made)}

    create_upload.__doc__ = description
    add_tool(mcp, output={"upload_id": str, "upload_url": str, "expires_at": str, "max_bytes": int}, read_only=False, destructive=False)(create_upload)
    uploads.register_route(mcp)

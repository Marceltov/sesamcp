"""What a person can hand out and take back: the clients they connected, and API tokens for scripts.

    access = Access(store, token_prefix="box_")
    provider = LoginOAuthProvider(..., access=access)    # check_login's grant names the person: {"person": ..., "label": ...}

A connection is one client a person signed in with. Every token stands on it, so revoking it stops that client at the next call; signing
in again makes a new one, and the old tokens stay dead. An API token acts as its person on the app's REST API (`rest_caller`) and never on
/mcp. Only its hash is stored.
"""

import asyncio
import hashlib
import secrets
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import NamedTuple

from key_value.aio.protocols import AsyncKeyValue

STATIC_CLIENT_ID = "static"  # the client of a token the app checked itself (verify_static), not a sign-in


class _Days(NamedTuple):
    default: int
    max: int


API_TOKEN_DAYS = _Days(default=90, max=365)
SCOPES = ("read", "read+write")
TOKEN_VIEW = ("id", "name", "scope", "start", "created_at", "expires_at", "last_used_at")


@dataclass(frozen=True)
class RestCaller:
    """Who a REST request acts as: the person, the name shown for them, the token's scope, and what kind of credential it was."""

    person: str
    actor: str
    scope: str
    kind: str = "token"


def _hash(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _iso(when: datetime) -> str:
    return when.isoformat(timespec="milliseconds").replace("+00:00", "Z")


class Access:
    """A person's connections and API tokens, in one record per person in the store, and the check of either at every call."""

    def __init__(self, store: AsyncKeyValue, *, token_prefix: str, allowed: Callable[[str], Awaitable[bool]] | None = None):
        """`allowed(person)` is asked at every call: a person it says no to is out, with every client and token they have."""
        if not token_prefix:
            raise ValueError("token_prefix must not be empty: it tells an API token from an access token")
        self.store, self.token_prefix, self._allowed = store, token_prefix, allowed
        # The store has no transactions: a person's record is read, changed and written by one task at a time.
        self._lock = asyncio.Lock()

    async def _record(self, person: str) -> dict:
        return await self.store.get(_hash(person), collection="people") or {"connections": {}, "tokens": {}}

    async def _save(self, person: str, record: dict) -> None:
        await self.store.put(_hash(person), record, collection="people")

    async def allows(self, person: str) -> bool:
        """Whether the person may still come in; without an `allowed` check, everyone may."""
        return self._allowed is None or await self._allowed(person)

    # -- connections ------------------------------------------------------------------------

    async def connect(self, grant: dict, client_id: str, client_name: str) -> dict:
        """The grant of a sign-in, standing on this person's connection to the client (made now, unless there is one)."""
        person = grant.get("person")
        if not isinstance(person, str) or not person:
            raise ValueError("with access=, the grant of a sign-in needs the person: {'person': <id>, 'label': <name>}")
        async with self._lock:
            record = await self._record(person)
            found = record["connections"].get(client_id)
            if found is None:
                found = {"id": secrets.token_urlsafe(12), "client_id": client_id, "client_name": client_name, "created_at": _iso(datetime.now(UTC))}
                record["connections"][client_id] = found
                await self._save(person, record)
        return {**grant, "connection": found["id"], "client_name": client_name}

    async def stands(self, grant: dict) -> bool:
        """Whether the person is still allowed in and the connection a grant stands on is still there."""
        person = grant.get("person")
        if not isinstance(person, str) or not await self.allows(person):
            return False
        return any(c["id"] == grant.get("connection") for c in (await self._record(person))["connections"].values())

    async def connections(self, person: str) -> list[dict]:
        """The person's connected clients, newest first."""
        return sorted((await self._record(person))["connections"].values(), key=lambda c: c["created_at"], reverse=True)

    async def revoke_connection(self, person: str, connection_id: str) -> bool:
        """Revoke one of the person's connections; False when they have none by that id. Every token of that client is dead from its next call."""
        async with self._lock:
            record = await self._record(person)
            kept = {client: c for client, c in record["connections"].items() if c["id"] != connection_id}
            if len(kept) == len(record["connections"]):
                return False
            await self._save(person, {**record, "connections": kept})
            return True

    # -- API tokens -------------------------------------------------------------------------

    async def create_api_token(self, person: str, label: str, *, name: str, scope: str, expires_in_days: int | None = API_TOKEN_DAYS.default) -> dict:
        """The new token (`token`, in this answer only) and what is known of it, or `{"error": why}`. None: it never expires."""
        name = name.strip()
        if not name or len(name) > 60:
            return {"error": "a token needs a name of up to 60 characters"}
        if scope not in SCOPES:
            return {"error": 'the scope is "read" or "read+write"'}
        if expires_in_days is not None and not 1 <= expires_in_days <= API_TOKEN_DAYS.max:
            return {"error": f"a token lives 1 to {API_TOKEN_DAYS.max} days, or has no expiry when chosen explicitly"}
        token = self.token_prefix + secrets.token_urlsafe(32)
        now = datetime.now(UTC)
        view = {
            "id": secrets.token_urlsafe(12),
            "name": name,
            "scope": scope,
            "start": token[: len(self.token_prefix) + 4],
            "created_at": _iso(now),
            "last_used_at": None,
            "expires_at": None if expires_in_days is None else _iso(now + timedelta(days=expires_in_days)),
        }
        async with self._lock:
            record = await self._record(person)
            record["tokens"][view["id"]] = {**view, "hash": _hash(token)}
            await self.store.put(_hash(token), {"person": person, "label": label, "id": view["id"]}, collection="api_tokens")
            await self._save(person, record)
        return {**view, "token": token}

    async def api_tokens(self, person: str) -> list[dict]:
        """The person's API tokens, newest first; never the tokens themselves."""
        tokens = sorted((await self._record(person))["tokens"].values(), key=lambda t: t["created_at"], reverse=True)
        return [{k: t[k] for k in TOKEN_VIEW} for t in tokens]

    async def revoke_api_token(self, person: str, token_id: str) -> bool:
        """Revoke one of the person's API tokens; False when they have none by that id."""
        async with self._lock:
            record = await self._record(person)
            found = record["tokens"].pop(token_id, None)
            if found is None:
                return False
            await self.store.delete(found["hash"], collection="api_tokens")
            await self._save(person, record)
            return True

    async def rest_caller(self, headers: Mapping[str, str]) -> RestCaller | None:
        """Who a REST request is, by its `Authorization: Bearer <API token>`; None for anything else, an /mcp token included."""
        scheme, _, token = headers.get("authorization", "").partition(" ")
        token = token.strip()
        if scheme.lower() != "bearer" or not token.startswith(self.token_prefix):
            return None
        pointer = await self.store.get(_hash(token), collection="api_tokens")
        if pointer is None or not await self.allows(pointer["person"]):
            return None
        async with self._lock:
            record = await self._record(pointer["person"])
            found = record["tokens"].get(pointer["id"])
            now = datetime.now(UTC)
            if found is None or (found["expires_at"] and datetime.fromisoformat(found["expires_at"]) <= now):
                return None
            found["last_used_at"] = _iso(now)
            await self._save(pointer["person"], record)
        return RestCaller(person=pointer["person"], actor=pointer["label"], scope=found["scope"])

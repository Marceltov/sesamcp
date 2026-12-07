"""What a SesaMCP service stands in front of, faked: an API with its OpenAPI spec, an MCP server, an OpenID Connect provider, and the
app's own sign-in (`/app/`, an authorization code with PKCE whose token answer holds an API key). It keeps
every request it got, so a test can say what reached the app."""

import base64
import hashlib
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

KEYS = {"key-ada", "key-anna", "key-minted"}
PNG = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==")


def op(operation, summary="", params=(), body=None, **more):
    """An operation of the fake API's spec, with its parameters and JSON body when it has them."""
    out = {"operationId": operation, "summary": summary, "responses": {"200": {"description": "ok"}}, **more}
    if params:
        out["parameters"] = list(params)
    if body:
        out["requestBody"] = {"required": True, "content": body}
    return out


def query(name, schema=None, **more):
    """A query parameter of the spec, a string unless `schema` says otherwise."""
    return {"name": name, "in": "query", "schema": schema or {"type": "string"}, **more}


def path(name):
    """A required string path parameter of the spec."""
    return {"name": name, "in": "path", "required": True, "schema": {"type": "string"}}


def obj(required=(), **properties):
    """An object schema with these properties, and the ones `required` names."""
    return {"type": "object", "properties": properties, **({"required": list(required)} if required else {})}


TEXT, FILE = {"type": "string"}, {"type": "string", "format": "binary"}
SPEC = {
    "openapi": "3.0.3",
    "info": {"title": "Pets", "version": "2.5.1 (build 9)"},
    "paths": {
        "/pets": {
            "get": op(
                "listPets",
                "List pets.",
                [
                    query("cursor"),
                    query("tag", {"type": "array", "items": TEXT}),
                    query("ids", {"type": "array", "items": TEXT}, style="form", explode=False),
                    {"name": "X-Version", "in": "header", "schema": TEXT},
                ],
            ),
            "post": op(
                "createPet",
                "Create a pet.",
                body={
                    "text/csv": {"schema": TEXT},
                    "application/json": {
                        "schema": {
                            "allOf": [
                                obj(["name"], name=TEXT, owner={"$ref": "#/components/schemas/Owner"}),
                                {
                                    "oneOf": [
                                        obj(["kind", "indoor"], kind={"type": "string", "enum": ["cat"]}, indoor={"type": "boolean"}),
                                        obj(["kind"], kind={"type": "string", "enum": ["dog"]}, breed=TEXT),
                                    ]
                                },
                            ]
                        }
                    },
                },
            ),
        },
        "/pets/{petId}": {
            "parameters": [path("petId")],
            "get": op("getPet", "One pet."),
            "put": op("replacePet", "Replace."),
            "patch": op("updatePet", "Update.", body={"application/json": {"schema": {"$ref": "#/components/schemas/Change"}}}),
            "delete": op("deletePet", "Delete."),
        },
        "/pets/search": {"post": op("searchPets", "Search.", body={"application/json": {"schema": obj(text=TEXT)}})},
        "/pets/{id}/move": {"put": op("movePet", "Move.", [path("id")], {"application/json": {"schema": obj(["id"], id=TEXT)}})},
        "/pets/{petId}/owners/{ownerId}": {"delete": op("detachOwner", "Detach.", [path("petId"), path("ownerId")])},
        "/pets/{petId}/photo": {
            "post": op(
                "addPhoto",
                "Add a photo.",
                [path("petId"), query("note")],
                {"multipart/form-data": {"schema": obj(["photo"], photo=FILE, title=TEXT, kind={"type": "string", "enum": ["photo"]})}},
            )
        },
        "/pets/{petId}/photos": {
            "post": op("addPhotos", "Add photos.", [path("petId")], {"multipart/form-data": {"schema": obj(photos={"type": "array", "items": FILE})}})
        },
        "/pets/note": {"post": op("addNote", "Plain text.", body={"text/plain": {"schema": TEXT}})},
        "/pets/form": {"post": op("sendForm", "A form.", body={"application/x-www-form-urlencoded": {"schema": obj(a=TEXT, b=TEXT)}})},
        "/pets/tags": {"put": op("setTags", "A list.", body={"application/json": {"schema": {"type": "array", "items": TEXT}}})},
        "/files/{id}": {"get": op("getFile", "A file.", [path("id")])},
        "/owners": {"get": op("listOwners", "List owners.")},
        "/admin/reset": {"post": op("resetAll", "Wipe.")},
        "/broken": {"get": op("getBroken", "To be removed.")},
    },
    "components": {
        "schemas": {
            "Owner": obj(name=TEXT, pet={"$ref": "#/components/schemas/Change"}),
            "Change": obj(name={"type": "string", "nullable": True, "description": "The new name."}, id={"type": "integer", "readOnly": True}),
            "Unused": obj(x=TEXT),
        }
    },
}


class Backend:
    """The faked app, provider and MCP server on one port; a test changes what they answer through its attributes."""

    def __init__(self):
        """Ada signed in at the provider, and every answer as it is by default."""
        self.requests: list[dict] = []
        self.codes: dict[str, dict] = {}
        self.person = {"sub": "sub-ada", "preferred_username": "ada", "groups": ["pets"]}
        self.tamper: dict = {}  # changes to the next ID tokens' claims
        self.app_answer: dict = {}  # changes to the app's next token answers; a value None drops the key
        self.app_refreshes: dict[str, str] = {}  # the app's live refresh tokens -> the key a refresh gives
        self.minted: set[str] = set()  # keys the reverse-proxy login made that the app still takes; clear it and they ended
        self.minting = True  # whether the reverse-proxy login makes keys
        self.taking = True  # whether the app takes the keys it made
        self.made = 0  # keys it made, ever
        self.lasting: int | None = None  # the `expires_in` of the keys it makes (Mealie's: 172800)
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        backend = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_):
                pass

            def handle_one(self):
                n = int(self.headers.get("content-length") or 0)
                raw = self.rfile.read(n)
                u = urlsplit(self.path)
                seen = {"method": self.command, "path": u.path, "query": u.query, "raw": raw, "headers": {k.lower(): v for k, v in self.headers.items()}}
                backend.requests.append(seen)
                backend.answer(self, seen, {k: v[0] for k, v in parse_qs(u.query).items()})

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = handle_one

            def send(self, status, body=b"", kind="application/json", **headers):
                data = body if isinstance(body, bytes) else json.dumps(body).encode()
                self.send_response(status)
                for k, v in {"content-type": kind, "content-length": str(len(data)), **headers}.items():
                    self.send_header(k.replace("_", "-"), v)
                self.end_headers()
                self.wfile.write(data)

        self.http = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://localhost:{self.http.server_port}"
        threading.Thread(target=self.http.serve_forever, daemon=True).start()

    def close(self):
        """Stop the server."""
        self.http.shutdown()
        self.http.server_close()

    def to(self, path: str) -> list[dict]:
        """The requests that reached this path, oldest first."""
        return [r for r in self.requests if r["path"] == path]

    def answer(self, h, r, q):
        """The answer of the fake API, by path; the MCP server, the provider and the app's sign-in each have their own."""
        p = r["path"]
        if p == "/openapi.json":
            return h.send(200, SPEC)
        if p == "/version":
            return h.send(401, {}, X_Version="v9")
        if p.startswith("/oidc/"):
            return self.oidc(h, r, q, p.removeprefix("/oidc"))
        if p.startswith("/app/"):
            return self.app(h, r, q, p.removeprefix("/app"))
        if p == "/mcp":
            return self.mcp(h, r)
        if p == "/api/session":
            sent = json.loads(r["raw"])
            if sent.get("password") == "locked":
                return h.send(429, {})
            if sent.get("password") != "pw":
                return h.send(422, {"error": {"code": "WRONG"}} if sent.get("password") == "no" else {"errors": [{"text": "Ask the keeper."}]})
            return h.send(200, {"data": {"session": "s-" + sent["email"]}})
        if p == "/api/keys" and r["headers"].get("authorization", "").startswith("Bearer s-"):
            return h.send(200, {"result": [{"id": 7, "key": "key-minted"}]})
        if p == "/api/companies" and r["headers"].get("authorization", "").startswith("Bearer s-"):  # a key per company, as Invoice Ninja's login
            entry = lambda company, n, key: {"company": {"id": company}, "token": {"id": n, "token": key}}  # noqa: E731
            return h.send(200, {"data": [entry("c-ada", 7, "key-ada"), entry("c-anna", 8, "key-anna"), entry("c-two", 9, "key-ada"), entry("c-two", 10, "key-anna")]})
        if p == "/api/auth/reverse-proxy":  # Mealie's: a key for whoever the shared secret vouches for
            if r["headers"].get("x-proxy-secret") != "rp-secret" or not self.minting:
                return h.send(401, {"detail": "no"})
            self.made += 1
            key = f"rp-{r['headers'].get('x-forwarded-user')}-{self.made}"
            self.minted.add(key)
            lasting = {} if self.lasting is None else {"expires_in": self.lasting}
            return h.send(200, {"access_token": key, "token_type": "bearer", **lasting})
        if p == "/api/app-token":
            return h.send(200, {"token": "key-ada"}) if r["headers"].get("authorization") == "Bearer at-ada" else h.send(403, {})
        if r["headers"].get("x-api-key") not in KEYS | (self.minted if self.taking else set()):
            return h.send(401, {"code": "BAD_KEY", "message": "bad key"})
        if p == "/api/files/image":
            return h.send(200, PNG, "image/png")
        if p == "/api/files/pdf":
            return h.send(200, b"%PDF-1", "application/pdf", content_disposition="attachment; filename*=UTF-8''a%20b.pdf")
        if p == "/api/files/nameless":
            return h.send(200, b"\x00\x01", "application/zip")
        if p == "/api/files/big":
            return h.send(200, b"x" * 5000, "application/octet-stream")
        if p == "/api/files/text":
            return h.send(200, b"hello", "text/plain")
        if p == "/api/files/empty":
            return h.send(204)
        if p == "/api/files/forbidden":
            return h.send(403, {"message": "not yours"})
        if p == "/api/files/gone":
            return h.send(404, {"message": "no such file"})
        if p == "/api/owners":  # what redaction takes out
            return h.send(
                200,
                {
                    "owners": [
                        {"name": "Ada", "serial_number": "01S00A123456", "ip_address": "192.168.1.5", "home": {"ip_address": "10.0.0.1", "door": "red"}},
                        {"name": "Bob", "serial_number": 42, "ip_address": None},
                        {"name": "Cy", "serial_number": None},
                        {"name": "Di", "serial_number": "abc"},
                    ]
                },
            )
        if p == "/api/files/secret":
            return h.send(409, {"detail": {"serial_number": "01S00A123456", "ip_address": "192.168.1.5", "why": "busy"}})
        if p == "/api/pets" and r["method"] == "GET":
            return h.send(200, [{"id": "p1", "name": "Rex"}])
        return h.send(200, {"ok": True})

    def mcp(self, h, r):
        """The fake MCP server, for a known key only: an initialize result with instructions of its own, a stream, and `{"ok": true}` for the rest."""
        sent = json.loads(r["raw"] or b"{}")
        if r["headers"].get("x-api-key", "key-ada") not in KEYS | (self.minted if self.taking else set()):
            return h.send(401, {"error": "bad key"})
        if sent.get("method") == "initialize":
            result = {"protocolVersion": "2025-06-18", "instructions": "The app's own.", "capabilities": {}, "serverInfo": {"name": "u", "version": "1"}}
            body = {"jsonrpc": "2.0", "id": sent["id"], "result": result}
            if sent["params"].get("sse"):
                return h.send(200, f"event: message\ndata: {json.dumps(body)}\n\n".encode(), "text/event-stream", mcp_session_id="s1")
            return h.send(200, body, mcp_session_id="s1")
        if sent.get("method") == "stream":
            h.send_response(200)
            h.send_header("content-type", "text/event-stream")
            h.send_header("connection", "close")
            h.end_headers()
            for n in (1, 2):
                h.wfile.write(f"data: {n}\n\n".encode())
                h.wfile.flush()
                time.sleep(1)
            h.close_connection = True
            return None
        return h.send(200, {"jsonrpc": "2.0", "id": sent.get("id"), "result": {"ok": True}})

    # -- the OpenID Connect provider: whoever is asked is `person`, already signed in -------------

    def oidc(self, h, r, q, p):
        """The fake OpenID Connect provider: discovery, keys, the redirect and the token endpoint, with ID tokens for `person`."""
        issuer = f"{self.url}/oidc/"
        if p == "/.well-known/openid-configuration":
            return h.send(
                200,
                {
                    "issuer": issuer,
                    "authorization_endpoint": f"{issuer}authorize",
                    "token_endpoint": f"{issuer}token",
                    "jwks_uri": f"{issuer}jwks",
                    "userinfo_endpoint": f"{issuer}userinfo",
                },
            )
        if p == "/jwks":
            return h.send(200, {"keys": [{**json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key())), "kid": "k1"}]})
        if p == "/authorize":
            code = f"c{len(self.codes)}"
            self.codes[code] = q
            return h.send(302, location=f"{q['redirect_uri']}?code={code}&state={q['state']}")
        if p == "/token":
            form = {k: v[0] for k, v in parse_qs(r["raw"].decode()).items()}
            asked = self.codes.pop(form.get("code", ""), None)
            made = base64.urlsafe_b64encode(hashlib.sha256(form.get("code_verifier", "").encode()).digest()).rstrip(b"=").decode()
            basic = base64.b64decode(r["headers"].get("authorization", "Basic ")[6:]).decode()
            if not asked or asked["code_challenge"] != made or basic != "sesam:oidc-secret" or form["redirect_uri"] != asked["redirect_uri"]:
                return h.send(400, {"error": "invalid_grant"})
            now = int(time.time())
            claims = {"iss": issuer, "aud": "sesam", "sub": self.person["sub"], "iat": now, "exp": now + 300, "nonce": asked["nonce"], **self.tamper}
            return h.send(200, {"access_token": "at-ada", "id_token": jwt.encode(claims, self.key, "RS256", {"kid": "k1"})})
        if p == "/userinfo":
            return h.send(200, self.person)
        return h.send(404)

    # -- the app's own sign-in: whoever is asked is ada, already signed in at the app ------------------

    def app(self, h, r, q, p):
        """The app's own sign-in: the redirect hands out a code, and the token endpoint trades it, or a refresh token, for an API key."""
        if p == "/authorize":
            code = f"a{len(self.codes)}"
            self.codes[code] = q
            return h.send(302, location=f"{q['redirect_uri']}?code={code}&state={q['state']}")
        if p != "/token":
            return h.send(404)
        if r["headers"].get("content-type", "").startswith("application/json"):
            sent = json.loads(r["raw"])
        else:
            sent = {k: v[0] for k, v in parse_qs(r["raw"].decode()).items()}
        if sent.get("client_id") != "sesam-app" or sent.get("client_secret") != "app-secret":
            return h.send(401, {"error": "invalid_client"})
        if sent.get("grant_type") == "refresh_token":
            key = self.app_refreshes.pop(sent.get("refresh_token", ""), None)
            if key is None:
                return h.send(400, {"error": "invalid_grant"})
            return h.send(200, self.app_tokens(key))
        asked = self.codes.pop(sent.get("code", ""), None)
        made = base64.urlsafe_b64encode(hashlib.sha256(sent.get("code_verifier", "").encode()).digest()).rstrip(b"=").decode()
        if not asked or asked["code_challenge"] != made or sent.get("redirect_uri") != asked["redirect_uri"]:
            return h.send(400, {"error": "invalid_grant"})
        return h.send(200, self.app_tokens("key-ada"))

    def app_tokens(self, key: str) -> dict:
        """The app's token answer for an API key, with a new refresh token, as `app_answer` changes it."""
        refresh = f"rt-{len(self.requests)}"
        self.app_refreshes[refresh] = "key-anna"
        answer = {
            "access_token": key,
            "token_type": "Bearer",
            "refresh_token": refresh,
            "expires_in": 3600,
            "user": {"username": "ada", "groups": ["pets"]},
            **self.app_answer,
        }
        return {k: v for k, v in answer.items() if v is not None}

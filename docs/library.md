# The library

In Python and in TypeScript, with the same promises over HTTP ([ADR 1](adr/0001-two-languages-one-contract.md)). Python first; [TypeScript](#typescript) below.

For an MCP server of your own that needs more than a config file: hand-written tools beside the generated ones, a download that returns a file, a sign-in that mints a key for the person.

```bash
uv add sesamcp
```

## A server from a spec

```python
import os

from sesamcp.server import build_server, resolve_auth_mode, serve
from sesamcp.tools.spec import SpecSource, resolve_spec

spec, origin = resolve_spec(SpecSource(url="http://pets:8000/openapi.json"))
mcp = build_server(
    name="Pets MCP", service_name="Pets", spec=spec, api_url="http://pets:8000/api",
    headers_for=lambda grant: {"Authorization": f"Bearer {grant['api_key']}"},
    static_variable="api_key",          # token mode: the raw header is the key
    toolsets={"pets", "owners"}, never_exposed=("/admin",),
    guides={"listPets": "Start here."},
    annotation_sets={"read_only": {"searchPets"}, "open_world": {"importPet"}},
)
serve(mcp, resolve_auth_mode(os.environ))
```

| Part | Where | Does |
|---|---|---|
| `resolve_spec` | `sesamcp.tools.spec` | a URL, a file, or the app's version filled into a release URL, with a bundled fallback |
| `select_operations` | `sesamcp.tools.select` | toolsets, `never_exposed`, PUT dropped where PATCH exists, union bodies flattened |
| `describer` | `sesamcp.tools.describe` | `GET /path` first, your guide or the spec's text, read-only/destructive/idempotent hints, no output schema |
| `refusal_hook` | `sesamcp.tools.refusal` | the app's 401 as "sign in again", its 403 as "your login lacks this permission" |
| `GrantAuth` | `sesamcp.tools.auth` | every call carries `headers_for(grant)`; the client's own headers never reach the app |
| `build_error_server` | `sesamcp.server` | a stand-in that explains a failed start over a live connection |

A hand-written tool next to the generated ones is added to the server `build_server` returns. Pass your own `client=` to share it, and so the same credential.

## The sign-in

```python
from sesamcp.signin import LoginField, LoginOAuthProvider, LoginRejected, OidcLogin, build_store

async def check(form):            # the form
    if not await key_is_valid(form["api_key"]):
        raise LoginRejected("This key is not valid.")
    return {"api_key": form["api_key"]}          # the grant: what headers_for gets

async def who(claims):            # the provider's claims
    if "pets" not in claims.get("groups", []):
        raise LoginRejected("You may not use Pets.")
    return None                   # allowed; the key comes from the link (asked for once)

provider = LoginOAuthProvider(
    base_url="https://pets-mcp.example.org", service_name="Pets",
    store=build_store("/data/oauth", secret=os.environ["MCP_OAUTH_SECRET"], salt="pets-mcp"),
    fields=[LoginField("api_key", "API key", type="password", required=True)],
    check_login=check,
    oidc=OidcLogin(issuer="https://auth.example.org/application/o/pets/", client_id="...", name="Authentik"),
    check_identity=who,
    link=True,
)
mcp = build_server(..., auth=provider)
```

`check_login(form)` and `check_identity(claims)` return the grant or raise `LoginRejected` with the text the page shows. `check_identity` returning `None` asks for a link (with `link=True`). `on_revoke(grant)` runs when a client revokes; `verify_static(token)` accepts a raw token beside OAuth (`MCP_AUTH_MODE=both`).

Or let a config file describe it: `sesamcp.login.build_provider(load_config(os.environ), client, store_dir)`.

## Tools that act for a person

```python
from sesamcp.access import Access
from sesamcp.toolkit import Who, add_tool, refuse

access = Access(store, token_prefix="box_")
provider = LoginOAuthProvider(..., access=access)      # check_login's grant names the person: {"person": ..., "label": ...}

@add_tool(mcp, output={"text": str}, read_only=True)
async def echo(who: Who, text: str):
    """Says the text back."""
    return {"text": text, "guidance": ["Read it out."]} if text else refuse("nothing to say")
```

The first parameter is the caller and no tool parameter. Every result carries `guidance`, what to do now. What a tool throws goes to the log; the client reads "internal error".

With `access`, each client a person connected is a connection that can be listed and revoked, and a person can make API tokens for the app's REST API (`access.create_api_token`, `access.rest_caller(request.headers)`).

## Files by URL

A hand-written tool that takes a file takes an `upload_id` instead of bytes. `create_upload` gives out the URL; the file never passes through the model.

```python
from sesamcp.uploads import UploadError, Uploads, add_create_upload, owner_of

uploads = Uploads(data / "uploads", base_url=BASE, max_bytes=50 * 1024 * 1024)
add_create_upload(mcp, uploads)   # the tool, and PUT /uploads/{token}

@add_tool(mcp, output={"name": str})
async def add_photo(who: Who, upload_id: str):
    """Adds a photo."""
    try:
        taken = uploads.take(owner_of(who.person, who.client_id), [upload_id])
    except UploadError as e:
        return refuse(str(e))
    with taken:                    # nobody else takes it meanwhile
        [photo] = taken.files      # filename, path, size
        ...
        taken.used()               # deletes it; without this it stays for another try
    return {"name": photo.filename, "guidance": []}
```

In TypeScript `sesamcp/uploads` has `Uploads`, `createUploadTool`, `uploadOwner` and `take`, which answers with `done(used)`; the app's route for the URL calls `uploads.receive(req, token)`. Both keep the list in memory: one process, and a restart forgets what was waiting.

## Serving it

`sesamcp.server.run(app_from_env(mcp, mode))` serves the app on `MCP_HOST` and `MCP_PORT`; tests drive the same app (`sesamcp.testing`). `build_http_app(mcp, mode, health=..., mounts={"/": site})` answers `/health` with your own check and serves other ASGI apps next to the MCP endpoint. Mode `open` is a public server without a sign-in.

## TypeScript

```bash
npm install sesamcp
```

npm brings what it needs at the exact versions that belong together. An app that imports one of them itself (`zod`, `better-auth`, …) uses the same version: with a second Better Auth beside SesaMCP's, sign-in breaks quietly, so npm refuses another version of Better Auth, zod, kysely, better-sqlite3 or the MCP SDK. Email codes also need `nodemailer@10.5.0`.

Each entry of the package is for one job, and the server of any framework that answers a `Request` with a `Response` can use it:

| Entry | For |
|---|---|
| `sesamcp/signin` | accounts with mail code, passkey or provider (`openAuth`, `signInFromEnv`, `personOf`), on Better Auth |
| `sesamcp/tokens` | API tokens for the app's REST API |
| `sesamcp/mcp` | tools (`defineTool`, `refuse`), the endpoint (`mcpRoute`), connections, and the OAuth server for an app with accounts of its own (`oauthPlugins`) |
| `sesamcp/service` | what a config file describes, as a handler (`openService`) or served (`serve`) |
| `sesamcp/testing` | a signed-in person and their tool calls, in tests |
| `sesamcp/cli` | the `sesamcp` command: the service, `check`, `hash`, `token` |

```ts
import { defineTool, mcpRoute, refuse } from "sesamcp/mcp";
import { openAuth, signInFromEnv } from "sesamcp/signin";

const signIn = signInFromEnv(process.env, { prefix: "BOX", file: "/data/auth.sqlite", appName: "Box", log });
const auth = await openAuth(signIn, { apiTokenPrefix: "box_", texts });
const echo = defineTool({
  name: "echo",
  description: "Says the text back.",
  input: z.object({ text: z.string() }),
  output: z.object({ text: z.string() }),
  handle: async ({ text }, who) => (text ? { text, guidance: ["Read it out."] } : refuse("nothing to say")),
});
const ctx = { auth, signIn, tools: [echo], serverInfo: { name: "box", version: "1.0.0" }, instructions: "...", log };
export const POST = (req: Request) => mcpRoute(req, ctx);
```

An app can keep a setting of its own on the person, such as the time zone they chose, as a field of the user: `userFields` adds a column to the user table in `auth.sqlite`, and the field comes back on the session's user and in `auth.api`, typed.

```ts
const auth = await openAuth(signIn, {
  apiTokenPrefix: "box_",
  texts,
  userFields: { timeZone: { type: "string", input: true } },
});
const session = await auth.api.getSession({ headers: req.headers });
session?.user.timeZone; // string | null | undefined
```

- Every such field is optional: accounts made before it existed have none, and no way of signing in asks for it. `required` is refused, and so is a name Better Auth's user already has.
- The person may set a field through Better Auth's `/api/auth/update-user` only with `input: true`. Without it, only the app's server side writes it (`(await auth.$context).adapter`).
- An `auth.sqlite` that already has accounts gains the column at the next start; nothing else in it changes.
- `Auth` alone stands for any instance, whatever its fields, so `personOf`, `sesamcp/tokens` and the rest take one with fields as they are. In tests, `freshAuth` takes the same `userFields`.

An app can also serve the MCP SDK's server extensions, such as [events](https://modelcontextprotocol.io/extensions/events/overview): `extensions` in the context takes them, and `whoOf` says who a request acts for.

```ts
import { EventsExtension } from "@modelcontextprotocol/server/ext/events";
import { whoOf } from "sesamcp/mcp";

const events = new EventsExtension({ getPrincipal: c => whoOf(c)?.person ?? null });
events.registerEvent("box.filled", { payloadSchema, check });
const ctx = { auth, signIn, tools: [echo], extensions: [events], serverInfo, instructions, log };
```

The token is checked when the request arrives. An event stream stays open after that, so `check` has to make sure itself that the person, and their connection, are still allowed.

An app that has accounts already keeps them: it adds `oauthPlugins({ baseUrl, pages, api })` to its own Better Auth instance and passes `mcpRoute` a context with `person: (id) => ...`, which says who a token's user is, or null for someone who is gone.

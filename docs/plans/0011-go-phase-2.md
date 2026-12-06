# Plan: the service in Go, phase 2

[ADR 0011](../adr/0011-the-service-in-go.md) phase 2: OpenAPI mode in `go/`, at parity with the Python service, and the MCP and OAuth parts on established libraries (the maintainer's decision during this phase: "for these critical parts we want something official").

## Scope

In: tools from the spec (`url`, `file`, `version_url` with `template` or `version_header`, `bundled`, the wait and its retries), overlays (OpenAPI Overlay 1.x), `toolsets`/`MCP_TOOLSETS`/`toolset_prefix`/`never_exposed`, guides and the hint sets, `openapi.headers` with `{spec.…}`, files in answers, uploads (ADR 0002: `filename` with `content_base64` or `url`, `create_upload` and `PUT /uploads/<token>`, `POST /upload/<tool>`), discovery (ADR 0008), redaction, `max_file_bytes`/`max_upload_bytes`, `fetch_hosts`/`fetch_private`, the error server a start that failed serves, `MCP_ALLOWED_HOSTS`, `icons`, `permission_hint`, `login.oidc.credential.renew` on tool calls.

Out: nothing of OpenAPI mode; the conformance tests marked `library` stay skipped.

## How a tool is generated

Python generates with FastMCP, TypeScript with its own code (`typescript/src/service/operation.ts`, `request.ts`, `answer.ts`), and `conformance/test_inputs.py` holds the two equal. Go follows the TypeScript code, which was written to give what FastMCP gives, and Python where they differ: a tool has FastMCP's `title` (the name with `_` and `-` as spaces, in Python's `str.title()`), and a number keeps the spelling of the spec (`10.0` stays `10.0`). `test_inputs.py` then compares Go with Python in the `go` run.

Outside CI, the tools of the Karakeep, Paperless-ngx and InvoiceNinja specs are compared with the Python service's: the list of names and each tool's JSON (name, title, description, annotations, input schema), parsed.

## Layout

| Package | What |
|---|---|
| `internal/openapi` | the spec (load, fetch, parse JSON or YAML, overlays, `{spec.…}`), the selection (toolsets, never exposed, PUT beside PATCH, union bodies, headers the server sends), an operation as a tool's input, the request its arguments make, the answer as a result, redaction |
| `internal/uploads` | uploads by URL: `create_upload`, `PUT /uploads/<token>`, the room per person (`uploads.py`) |
| `internal/tools` | the MCP server of OpenAPI mode on the SDK: the generated tools, files in, `POST /upload/<tool>`, discovery, the error server |
| `internal/service` | both modes behind one sign-in |

## Libraries

- **MCP: `github.com/modelcontextprotocol/go-sdk`** for the MCP side of OpenAPI mode (the server, Streamable HTTP, stateless, protocol versions up to 2026-07-28). The maintainer's decision: no hand-written JSON-RPC. Its own dependencies come along (`google/jsonschema-go`, `segmentio/encoding`, `yosida95/uritemplate`, `golang.org/x/oauth2`, …).
- **Proxy mode** stays a byte-for-byte forwarder: `conformance/test_service.py` pins it as one (a non-MCP method, the raw body, the query, the upstream's session id, its stream chunks and its own 401 body pass as they are), which a proxy that ends MCP in an SDK server and starts it again in an SDK client cannot give. Open question for the maintainer, see the pull request.
- **OAuth**: to be moved to established libraries where they keep the rules of ADR 0004 and `docs/values.md` (opaque tokens in Sesamcp's encrypted store, an hour, a refresh token dead once used, bound to its connection, revoked gone at once, ADR 0001's redirect and registration rules): the SDK's `auth` package for the bearer gate and `oauthex` for the protected resource document, `golang.org/x/oauth2` and `github.com/coreos/go-oidc/v3` for signing in at a provider, `github.com/ory/fosite` for the authorization server. Each is checked against those rules first; one that can't keep a rule without bending it is not taken, and the pull request says which rule.

## Measured

Image, idle memory and memory while serving, in both modes, with InvoiceNinja's spec as the large one: in the pull request and below once measured.

## Differences from Python

In ADR 0001's table, as they are found.

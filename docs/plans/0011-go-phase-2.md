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

Decided during this phase ([ADR 0011](../adr/0011-the-service-in-go.md), approach 4): established libraries for the critical parts. `go/go.mod`, and why each module is there:

| Module | Why |
|---|---|
| `github.com/modelcontextprotocol/go-sdk` | the MCP server of OpenAPI mode (tools, JSON-RPC, Streamable HTTP, stateless, the protocol versions), the bearer check (`auth.RequireBearerToken`, with Sesamcp's store lookup as its verifier), the protected-resource document (`oauthex`), and the JSON-RPC and types the proxy reads `initialize` with |
| `golang.org/x/oauth2` | the token request of an OpenID Connect sign-in (code, PKCE verifier, client authentication); also a dependency of the SDK |
| `github.com/coreos/go-oidc/v3` | the provider's discovery document, its keys, and the ID token's signature, issuer, audience and expiry; the userinfo request |
| `go.yaml.in/yaml/v3` | the configuration file and YAML specs and overlays (phase 1) |
| `golang.org/x/crypto` | `argon2`, the key the store's encryption derives from the secret, as the Python service does (phase 1) |
| `golang.org/x/sys` | turning echo off for `sesamcp login`'s password prompt (phase 1) |
| indirect | `go-jose/v4` (go-oidc's JOSE), `google/jsonschema-go`, `segmentio/encoding` and `segmentio/asm`, `yosida95/uritemplate/v3`, `x/sync`, `x/time` (the SDK's) |

Not taken: `github.com/ory/fosite` for the authorization server. An empty program importing `fosite`, `handler/oauth2` and `handler/pkce` (v0.49.0) is 15.1 MB stripped and 248 packages (through `ory/x`: gRPC, OpenTelemetry, protobuf, `gobuffalo/pop`, logrus), against a 20 MB image for all of Sesamcp. And it doesn't have what Sesamcp's server is made of: dynamic client registration and the metadata documents (Hydra's, not fosite's), RFC 8707's `resource` binding, an authorize request that waits through the person's sign-in (it would have to be serialized and parsed again by hand); a reused refresh token revokes the whole family unless the storage adapter fakes deletion, and its error descriptions differ from Python's, which the suite pins. The authorization server stays the hand-written one of phase 1.

**Proxy mode** stays a byte forwarder (option c): `conformance/test_service.py` and the Python contract pin it as one (a method it doesn't know, the raw body, the query, the upstream's session id, its stream chunks and its own 401 body pass as they are); a transparent proxy must not drop what it doesn't re-implement. Where it reads or changes MCP, the SDK: `jsonrpc.DecodeMessage` recognizes an `initialize` request and its answer, `mcp.InitializeResult` reads that answer, and only `instructions` is changed in the message as it came.

## Parity with Python outside CI

`/tmp`-only script, not in the repository: both services started with the conformance suite's sign-in configuration and the `openapi` section of each project's own `sesamcp.yaml` (the spec as a local file, environment values filled in, no `direct`): Karakeep, Paperless-ngx, and InvoiceNinja's spec alone; each with the default toolsets and with `MCP_TOOLSETS=all` and discovery. `tools/list` of both, compared as parsed JSON without `_meta`, and the order of the names; then a `search_tools` call. Result: Karakeep 41 and 51 tools, Paperless-ngx 82 and 141, InvoiceNinja 380, 572 in all, every one equal and in the same order. The one difference is a `search_tools` result's `inputSchema` (ADR 0001).

## Measured

`go/Dockerfile` built for linux/amd64: an image of 11.8 MB (the binary, stripped, 11.7 MB). Memory is the binary's resident set (`VmRSS`, and `VmHWM` for the peak) with the conformance suite's fake app: idle two seconds after start, then 20 sign-ins and 5,000 tool calls from 50 clients at once.

| | idle | serving (peak) | target |
|---|---|---|---|
| proxy | 12.4 MB | 22.2 MB | < 20 MB idle, < 40 MB serving |
| OpenAPI, the suite's spec | 12.8 MB | 24.7 MB | |
| OpenAPI, InvoiceNinja's spec (380 tools, `tools/list` 561 kB) | 28.8 MB | 47.9 MB; 35.7 MB with `GOMEMLIMIT=28MiB` | |

InvoiceNinja's spec misses both targets. Every operation once kept its own copy of the spec's schemas (380 MB of heap); they share one now, and the heap after startup is 13 MB, which the runtime gives back right away (`debug.FreeOSMemory`). What is left is the spec, its schemas, and every tool's input schema twice (Sesamcp's and the SDK's resolved one for validation), with the room Go's collector leaves. A `GOMEMLIMIT` set in the deployment keeps the serving peak below 40 MB at the cost of more collections; the image doesn't set one.

## Differences from Python

In ADR 0001's table, as they are found.

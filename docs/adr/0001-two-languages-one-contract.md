# 1. Two languages, one contract

Date: 2026-11-29. Status: accepted.

SesaMCP exists in Python (`python/`) and TypeScript (`typescript/`). What both promise over HTTP is `conformance/`: black-box tests that start an example server, and the service with many configs, in one language. A release needs both green. Where the two differ, the suite decides.

Found by the suite and changed in Python: redirect addresses that aren't https, this computer or an app's own scheme are refused at registration; a request to the MCP endpoint with another site's Origin is refused; the metadata names public clients.

Differences that stay:

| | Python | TypeScript |
|---|---|---|
| A person signs in | on a form or at a provider, at every connection | with a session of the app (mail, passkey, provider), and agrees to each client once |
| A used refresh token | dead at once | answers with the same successor for 30 seconds (Better Auth's default for MCP), so a client whose answer got lost isn't signed out; dead afterwards |
| An access token | opaque, looked up at every call, an hour | a signed JWT, ten minutes, checked against the person's consent at every call |
| API of an OAuth client (`/api/v1` as a second resource) | no: API tokens only | yes |
| The service (`sesamcp` with a config file) | the same config, from the PyPI package; the image until the Go service took it over (ADR 0011) | the same config, from the npm package; no image |
| The service's OAuth issuer | `MCP_BASE_URL`, which may have a path | `<MCP_BASE_URL>/api/auth`; the URL has no path |
| A tool's `title` | FastMCP's rendering of its name | none |
| A service's store | encrypted files in `SESAMCP_DATA` | `auth.sqlite` in `SESAMCP_DATA`, what it holds sealed |

The Go service (ADR 0011, `go/`: proxy and OpenAPI mode) is a third implementation of the service, not of the library, and since 2026-12-07 the image `ghcr.io/marceltov/sesamcp`. Where Python and TypeScript differ above, it behaves as Python does, except:

| | Python service | Go service |
|---|---|---|
| A service's store | FastMCP's OAuth objects, encrypted, in `SESAMCP_DATA` | its own encrypted files in `SESAMCP_DATA/go`; it does not read Python's, so switching from the Python image means signing in once again |
| `openapi.headers` `match` in `sesamcp check` | Python's regular expressions | Go's (RE2): no lookarounds or backreferences, so `check` refuses such a pattern that Python accepts |
| `LOG_LEVEL` | Python's level names | Python's names and Go's (`WARN`) |
| MCP in OpenAPI mode | FastMCP: a session per client (`Mcp-Session-Id`) | the MCP Go SDK, stateless: no session id, every request stands alone; the SDK's own result fields (such as `ttlMs` and `cacheScope` in `tools/list`) |
| A tool's `inputSchema` | as FastMCP writes it: Python's key order and number spelling (`9.0`) | the same schema as parsed JSON, in Go's key order, a whole number without `.0` |
| A `search_tools` result's `inputSchema` | FastMCP's stored parameters: `$defs` kept, numbers as Python floats | the schema `tools/list` shows, references resolved |
| A wrong argument to `search_tools` or a `call_*` tool | pydantic's validation text, every error with its `type` and link | the same first lines (`1 validation error for call[search_tools]`, the field, `Input should be …`), without the link |
| `_meta.fastmcp` on a tool | FastMCP's tags | none |
| The MCP endpoint's 401 | no body | the SDK's: `text/plain`, a short reason (`no bearer token`, `invalid token`); the same `WWW-Authenticate` |
| The protected-resource document | `"scopes_supported": []` | without `scopes_supported` (`oauthex` leaves an empty list out) |
| A proxy's `initialize` | recognized in any JSON with that method | recognized only as a JSON-RPC 2.0 request, its answer only as an `InitializeResult` (the SDK's types); anything else passes untouched |
| The token request of an OIDC sign-in | `client_id` in the form, and the secret as Basic auth | `golang.org/x/oauth2`: with a secret, both as Basic auth only; without one, `client_id` in the form |
| `serverInfo.version` in OpenAPI mode | FastMCP's default, its own version | `dev` |

A person signing in to the service does so on the same page, at every connection, in both. The stores are not exchangeable: moving a service from one language to the other means signing in again.

Both generate their tools from a spec on their own (Python with FastMCP, TypeScript with its own code), so `conformance/test_inputs.py` compares what they generate from one awkward spec. On Karakeep's, Paperless-ngx's and InvoiceNinja's specs (566 tools) the names, descriptions, hints and inputs were the same when this was written; only number spelling (`10.0`, `10`) and `title` differed. Go generates them too (`go/internal/openapi`), and `test_inputs.py` holds it to Python's tools exactly, as parsed JSON; on the same three specs, with the default toolsets and with all of them (572 tools), Go's `tools/list` was Python's, tool for tool and in the same order (ADR 0011's plan says how this was compared).

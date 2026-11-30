# The service

The image `ghcr.io/marceltov/sesamcp` serves what one [config file](configuration.md) describes. It has two modes, decided by the file: `openapi` or `upstream`.

## OpenAPI mode

```yaml
openapi:
  api_url: http://app:8000/api
  spec: {url: http://app:8000/api/schema/}
  toolsets: [documents, tags]      # on by default; MCP_TOOLSETS=default,mail adds more, `all` every one
  never_exposed: [/api/users, /api/token]
  guides:
    documents_list: Filter on the server; never page through every document.
```

At start-up Sesamcp loads the spec (retrying while the app boots, up to `spec.wait` seconds), turns each selected operation into a tool, and serves them behind the sign-in. Each call carries `upstream_headers`, filled from the person's login, and nothing the client sent. A spec that can't be loaded starts an error server instead, whose `startup_error` tool says why, without credentials: whoever can reach the server may call it.

## Proxy mode

```yaml
upstream: http://trilium:8080/mcp
```

For an MCP server that already exists but takes only a static token, or no login at all. Sesamcp answers the OAuth side, then streams every request through, with the person's credential in `upstream_headers`; event streams and long calls stay open. `instructions` is added to the server's `initialize` answer. 

```mermaid
flowchart LR
  C[MCP client] -- Sesamcp token --> S
  subgraph S[Sesamcp]
    G[sign-in and gate] --> F[forward]
  end
  F -- the person's credential --> U[MCP server or API]
```

The token from the client stops at the gate; only `upstream_headers` go on.

The service exists in Python and in TypeScript, and the same file describes it in both. The image is the Python one. The TypeScript one is the `sesamcp` command of the npm package, with the same settings and `SESAMCP_DATA` for its store; [ADR 1](adr/0001-two-languages-one-contract.md) lists where the two differ.

## Commands

| Command | Does |
|---|---|
| `sesamcp` | serves `SESAMCP_CONFIG` (default `/config/sesamcp.yaml`) |
| `sesamcp check <file>` | loads a config as the service would, says which mode and which ways in |
| `sesamcp hash` | asks for a password twice and prints its argon2id hash, for `login.users` |

## Guessing

Wrong logins are limited over all sign-ins: 20 from one address (an IPv6 network counts as one) and 50 for one account in 15 minutes, besides the five of each sign-in. Who is over the limit waits, also with the right password. The counts live in memory.

Behind reverse proxies the address comes from `X-Forwarded-For`, which is believed only from a private address. `MCP_PROXY_HOPS` says how many proxies there are (default 1; 2 for a CDN before your own): with too few, everyone behind the CDN counts as one; with too many, a client can write its own address. When the address chosen is a private one although the header names another before it, a warning is logged once: the number is probably too low.

A request to the server behind a proxy-mode service may have 64 MiB.

## Endpoints

| Path | What |
|---|---|
| `/mcp` | the MCP server, behind the sign-in |
| `/health` | no sign-in; in proxy mode with `health` set, it also says whether the upstream answers |
| `/favicon.ico` | a redirect to `favicon`, so a client shows the app's icon |
| `/.well-known/…`, `/login`, and the endpoints the metadata names | the OAuth side, found by clients on their own |

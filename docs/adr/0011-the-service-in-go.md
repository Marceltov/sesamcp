# 11. The service in Go

Date: 2026-12-06. Status: accepted. Phase 3, the takeover, done on 2026-12-07 (https://github.com/Marceltov/sesamcp/pull/48), decided by the owner once Go passed the suite: the image `ghcr.io/marceltov/sesamcp` (`:main`, and from the next release its version tags and `latest`) is built from `go/`, the `:go` tag is no longer pushed, and the Python image is gone. Python's CLI stays in the PyPI package, unchanged, as the TypeScript one in the npm package.

## Intent

Sesamcp's service (the `sesamcp` command with one YAML file, shipped as the image `ghcr.io/marceltov/sesamcp`) is what people deploy without writing code. Today it is the Python implementation: about 85 MB of memory per running instance (measured 2026-12-06 on a homelab stack in proxy mode), in front of upstreams that are often smaller than that. The maintainer runs it in front of about nine services; anyone else who deploys it pays the same.

The goal: **the service with the smallest footprint we can reach**, so it can be dropped in front of an MCP server or an API at almost no cost. It is rewritten in Go, as a third implementation of the same contract (ADR 0001), and replaces the Python image once it passes that contract.

## Goals

- A Go implementation of the **service**, in `go/`: both modes (proxy and OpenAPI) and every way to sign in that the service supports today, from the same environment variables and the same config file (`docs/configuration.md`).
- **It passes `conformance/` as a third target, `go`**: `test_service.py`, the cross-language comparisons in `test_inputs.py` (which then compare Go with the other two), **and the OAuth and MCP rules in `test_signin.py`, `test_mcp.py`, `test_access.py` and `test_uploads.py`**. Those start the library's example server today; for `go`, `conftest.py` starts the Go service instead, with a config that stands in for the example server (a form login for `ada@example.com` and `anna@example.com` in front of a fake upstream that serves the same tools). Tests of what only a library has (API tokens, `list_connections`, `revoke_connection` as tools) are marked as library-only and skipped for `go`, each with the reason. *(Our call: without these files Go's hand-written OAuth would have no contract check.)* Where the docs and the suite are silent, the Python service is the reference: Go replaces it, so where Python and TypeScript differ (ADR 0001's table), Go behaves as Python does, with one exception: the store (below).
- **Small**: a static binary in an image built `FROM scratch` (plus CA certificates), running as a non-root user. Targets: image under 20 MB, idle memory under 20 MB, and under 40 MB while serving a client. These are targets to measure and report, not tests that block a release.
- **The image takes over the name** `ghcr.io/marceltov/sesamcp` (same tags: version, minor line, `latest`) once Go passes the suite, and has run the maintainer's proxy-mode stacks for a week.

## Non-goals

- A Go **library**. The library stays per language (Python's `build_server`, the TypeScript package); servers that embed Sesamcp keep their language.
- Changing the Python or TypeScript implementations, beyond what the suite needs to start a third target.
- New features. Anything new lands as it does today, and then in Go too (see Constraints).
- Reading the Python service's stored logins (see Store).

## Anti-goals

These would make it a failure even if it works:

- Crossing a line of `docs/values.md` (V1 to V3) to save memory or code: for example, an access token that is not checked against its connection at each call, a store that keeps anything usable unencrypted, a mode that starts open, logging a form value, claim, token or key.
- A behaviour difference from the Python service that is not written into ADR 0001's table.
- A dependency that is there for convenience and costs size: each one needs a reason (below).

## Constraints

- **Contract first** (ADR 0001): the suite decides. A difference the suite finds is fixed in Go, or, if Python is wrong, in Python with the suite extended.
- **A moving target.** Python's service keeps getting features while Go is built (the roadmap: credential renewal #29, refusals #28, a pick from a list #26, …). Each lands with conformance tests; Go catches up before it takes over the image. After the switch, a service feature needs Go and Python (as long as Python's CLI exists) in the same pull request, and the TypeScript service as today.
- **Values** (`docs/values.md`) hold unchanged. In particular V3: closed unless the config opens it; revoked is gone at once.
- **Licence**: AGPL-3.0 plus the commercial licence, CLA for outside contributions, as for the rest of the repository. No code copied from a source whose licence doesn't allow it (ADR 0006).
- **The maintainer's conventions** (Marceltov/engineering-conventions): formatting and compiler checks in CI (`gofmt`, `go vet`); the code rules are Teamscale's alone, Dependabot for `gomod` and the Dockerfile, the image built and published by the same workflow that tests it. There is no Go page in the conventions yet; one is added (via its `add-convention` process) once phase 1 shows what the setup is.

## Approaches considered

1. **A full replacement, judged by the existing suite (chosen).** One Go binary, standard library first, both modes, the same config; third target of `conformance/`; takes over the image name. Smallest footprint for every deployment, one service image, and a precise definition of done.
2. **A small proxy-only Go image next to the Python one.** Less work, but two service images with different features, and the OpenAPI deployments stay at Python's footprint. Against the goal.
3. **Go on an OAuth framework (e.g. fosite).** Faster to standard OAuth, but a bigger binary, and its own token model would have to be bent to Sesamcp's rules (a token stands on its connection, ADR 0004; revoked is gone). Two models of the same rules. Measured in phase 2 (fosite v0.49.0): an empty program that imports `fosite`, `handler/oauth2` and `handler/pkce` is 15.1 MB stripped and 248 packages (through `ory/x`: gRPC, OpenTelemetry, protobuf, `gobuffalo/pop`, logrus), which alone breaks the image target. Nor does it cover what Sesamcp's server is made of: no dynamic client registration and no metadata documents (Hydra's part, not fosite's), no `resource` binding (RFC 8707), and an authorize request that has to wait through the person's sign-in would have to be serialized and re-parsed by hand.
4. **Established libraries for the critical parts (chosen with 1, phase 2).** Where a part is security-critical and a small, maintained library covers it as Sesamcp needs it, the library: the MCP Go SDK for the MCP server, its `auth` package for the bearer check and `oauthex` for the resource metadata, `golang.org/x/oauth2` and `coreos/go-oidc` for signing in at an OpenID Connect provider (ID token signature, issuer, audience, expiry, keys). The authorization server stays written here (3).

## Decided

- **Language and scope:** Go, the service only, both modes, all sign-in ways.
- **Where:** `go/` in this repository, next to `python/` and `typescript/`; `conformance/service.py` gets a `go` entry in `COMMANDS` (the built binary).
- **Established libraries for the critical parts** (phase 2, approach 4), each with its reason in `docs/plans/0011-go-phase-2.md`.
- **The authorization server is written here, by hand,** following the Python service's behaviour (opaque access tokens looked up at each call, an hour; a refresh token dead once used; tokens bound to their connection; dynamic client registration and the redirect rules ADR 0001 lists; the metadata documents). No OAuth server framework: fosite was measured and checked against these rules in phase 2 (approach 3). The resource server's bearer check is the MCP SDK's `auth.RequireBearerToken`, with the store lookup as its verifier; the protected-resource document is `oauthex`'s type. Signing in at an OpenID Connect provider is `x/oauth2` and `go-oidc`.
- **MCP:** the official Go SDK (`github.com/modelcontextprotocol/go-sdk`) for the server side of OpenAPI mode: tools, JSON-RPC, Streamable HTTP. Proxy mode keeps forwarding bytes (the suite and the Python contract pin that: a method it doesn't know, the query string, the upstream's session id, its event stream as it comes, its error bodies): a transparent proxy must not drop what it doesn't re-implement. Where the proxy reads or changes MCP (an `initialize` request, and the `instructions` added to its answer) it reads with the SDK's JSON-RPC and types, and changes only that field in the message as it came.
- **Store: a fresh one, Go's own.** Encrypted with a key derived from `MCP_OAUTH_SECRET`, in `SESAMCP_DATA`; a changed secret turns every entry into a miss, as in Python. It does **not** read the Python store: that is FastMCP's OAuth objects in py-key-value's file-tree layout, and following two third-party libraries' internals is a drawback. Switching a deployment from the Python image to the Go image means everyone signs in once again; that goes into ADR 0001's table and the release notes.
- **Sign-in pages:** the same pages as Python's (`signin/pages.py`: markup, styles, icons, theme), so a person sees no difference.
- **Phases:**
  1. Proxy mode, every sign-in way (form checks `users`, `upstream`, `exchange`, `verify`; `oidc`, `app`, `email`), the store, `static_tokens`, `upstream_headers`, `revoke`, `health`, the guess limit, `sesamcp check`. The image is published as `ghcr.io/marceltov/sesamcp:go` (below) and the maintainer switches his proxy-mode stacks.
  2. OpenAPI mode: tools from the spec (fetched or bundled), toolsets, overlays, guides and hints, headers, files and uploads (ADR 0002), discovery (ADR 0008), redaction. Parity with Python is checked by `test_inputs.py` and, outside CI, on the Karakeep, Paperless-ngx and InvoiceNinja specs (566 tools when ADR 0001 was written). The maintainer's OpenAPI-mode stacks then switch to `:go` as well.
  3. Take over: Go passes the whole suite, and both the proxy-mode and the OpenAPI-mode stacks of the maintainer have run it for a week; then `ghcr.io/marceltov/sesamcp` is built from `go/`. The docs say so (`service.md`, `configuration.md`: `LOG_LEVEL` names Go's levels instead of Python's); ADR 0001 becomes three languages, the Go service only.
- **Until the switch, Go blocks nothing** *(our call)*. The `go` conformance job runs in CI but is not required, so a Python or TypeScript feature lands as today and Go catches up after it. Every push to `main` whose `go` job is green publishes the moving tag `:go`; it has no version of its own. At the switch, Go joins the repository's `v*` release: same version number, and a release needs all three targets green.
- **What happens to Python's CLI** after the switch is decided then, not now. Until then it stays, tested as today.

## Left to the builder

Small things the builder may settle as below *(our calls)*: the image keeps UID 10001 and `/data`; its `HEALTHCHECK` is a subcommand of the binary (a `scratch` image has no shell); `sesamcp hash` and link-once belong to phase 1; `LOG_LEVEL` accepts Python's names as well as Go's; the Go store keeps out of the Python store's files in `SESAMCP_DATA`.

Otherwise:

- Package layout inside `go/`, the YAML library, how OIDC tokens are verified (a small JOSE/JWT library or the standard library), the HTTP client for upstreams, the store's on-disk format and cipher (an AEAD from the standard library or `x/crypto`).
- How the suite builds and runs the Go target in CI, and the Dockerfile.
- Whether a feature Python has but the suite doesn't test is a missing test (add it, it runs against all targets) or a Python detail.
- The measurements against the size targets, reported in the pull request of each phase.

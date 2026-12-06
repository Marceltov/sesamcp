# Plan: the service in Go, phase 1

[ADR 0011](../adr/0011-the-service-in-go.md) phase 1: proxy mode with every way to sign in, in `go/`, as the third target of `conformance/`.

## Scope

In: the config file and environment as `docs/configuration.md` describes them (the `openapi` section is read and checked, so that `sesamcp check` judges every file as Python does); proxy mode; the OAuth side (metadata, registration, `/authorize`, `/token`, `/revoke`, the protected resource document); the sign-in page and its four form checks (`users`, `upstream`, `exchange`, `verify`); `oidc` (with `credential`, `renew` and `link`), `app`, `email` (with `link`); link once; `static_tokens`, `vars`, `upstream_headers`, `revoke`, `health`, `favicon`; the guess limit and `MCP_PROXY_HOPS`; `sesamcp check`, `sesamcp hash` and `sesamcp healthcheck` (the image's `HEALTHCHECK`, a `scratch` image has no shell).

Out (phase 2): serving OpenAPI mode. The Go service refuses to start with an `openapi` config and says so; `sesamcp check` accepts it.

## Layout

| Package | What |
|---|---|
| `cmd/sesamcp` | the command: serve, `check`, `hash`, `healthcheck` |
| `internal/config` | environment, `${NAME}` substitution, the YAML file, every check of `config.py`, placeholders (`credentials.py`) |
| `internal/store` | Go's own store: one file per entry in `SESAMCP_DATA/go/`, named by an HMAC of collection and key, sealed with AES-256-GCM; keys derived from `MCP_OAUTH_SECRET` with HKDF |
| `internal/signin` | the OAuth authorization server and the sign-in (`signin/provider.py`), its pages and icons (`pages.py`, `icons.py`, byte for byte), the guess limit (`limit.py`), the OIDC client and ID token check (`oidc.py`), the app's own sign-in (`app.py`), the code by email (`email.py`) |
| `internal/login` | what the config makes of the sign-in (`login.py`): the form checks, who the provider or the app signed in, the credential made and made again, revoke, static tokens |
| `internal/proxy` | forwarding `/mcp` (`proxy/forward.py`, `inject.py`) |
| `internal/service` | the HTTP server: routes, the Origin check, the bearer gate, `/health`, `/favicon.ico` |

## Dependencies

Standard library first. Each other one needs a reason:

- `go.yaml.in/yaml/v3`: the config file is YAML, and the standard library has no YAML parser. The YAML organisation's continuation of `gopkg.in/yaml.v3`.
- `golang.org/x/crypto` (`argon2` only): `login.users` holds argon2id hashes, and `sesamcp hash` makes them; the standard library has no argon2.
- `golang.org/x/sys` (`unix`): turns the terminal's echo off while `sesamcp hash` reads a password; `x/crypto` needs it anyway, so no further module.

Not taken: an OAuth server framework (ADR 0011), a JWT/JOSE library (RS256, PS256 and ES256 verification and a JWKS are a few dozen lines on `crypto/rsa` and `crypto/ecdsa`), an SMTP library (`net/smtp` does STARTTLS and PLAIN), the MCP Go SDK: proxy mode forwards bytes and never parses MCP beyond the one `initialize` answer it adds `instructions` to. The SDK is measured against the size targets for phase 2, where the service serves tools itself.

## Conformance

- `conformance/service.py`: a `go` entry in `COMMANDS`, the binary built by `go build -o go/dist/sesamcp ./cmd/sesamcp`.
- `conformance/conftest.py`: `--target go` starts the Go service with a config that stands in for the example server: an `exchange` form login (`email`, `password`) against a fake app that knows `ada@example.com` and `anna@example.com`, in front of a fake MCP server (`targets/go.py`, which writes that config and starts the binary) serving `whoami`, `echo` and `boom` as the example server does. Who calls reaches it as `upstream_headers`.
- Markers: `library` (what only a library has: API tokens, connections, the example's uploads) and `openapi` (phase 2) are skipped for `go`, each with its reason. A test that is about the sign-in and runs against an OpenAPI-mode service in the other languages runs against the same config in proxy mode for `go`.

## CI and image

- `go/Dockerfile`: a static binary (`CGO_ENABLED=0`, `-trimpath -ldflags=-s -w`) `FROM scratch` with the CA certificates, UID 10001, `/data`, `HEALTHCHECK CMD ["sesamcp", "healthcheck"]` (the binary in `/usr/local/bin`, so `docker run … sesamcp hash` works as with the Python image). Built on the build machine's platform and cross-compiled, so arm64 needs no emulation.
- `go.yml`: a workflow with one job `go` (gofmt, go vet, staticcheck, `go test`, conformance with `--target go`), not required. A workflow of its own, so that `publish.yml`'s Python image, which needs `ci.yml` whole, never waits for Go.
- `publish.yml`: a push to `main` whose `go` job (`go.yml` called again) is green publishes `ghcr.io/marceltov/sesamcp:go` (amd64 and arm64).
- Dependabot: `gomod` in `/go` and `docker` in `/go`.

## Measured

On 2026-12-06, linux/amd64, the image built from `go/Dockerfile`, against the targets (20 MB, 20 MB, 40 MB):

| | Measured | Target |
|---|---|---|
| Image | 8.9 MB (the binary 8.7 MB, stripped) | under 20 MB |
| Idle, after the start | 8.5 MB resident | under 20 MB |
| Serving: 20 sign-ins, then 5,000 tool calls from 50 clients at once | 18.4 MB resident at the peak | under 40 MB |

A `users` sign-in is the exception: argon2id with Python's parameters takes 64 MiB for the moment of the check (two at a time at most), and gives it back at once.

The MCP Go SDK (v1.9.0), measured the same way: a server with its streamable HTTP handler is 8.8 MB stripped, against 5.8 MB for `net/http` alone, so about 3 MB and 13 more modules. Phase 1 does not take it (above); with it the image would still be about 12 MB, so it remains open for phase 2.

## Differences from Python

In ADR 0001's table: the store (Go does not read the Python store; switching means signing in once again), `openapi.headers` patterns in `sesamcp check` (RE2), and `LOG_LEVEL` also taking Go's names.

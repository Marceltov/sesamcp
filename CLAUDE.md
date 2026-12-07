# CLAUDE.md

SesaMCP: per-person sign-in (form, OIDC, link once) in front of an OpenAPI-described API (generated tools) or an existing MCP server (proxy); a library (`sesamcp.server.build_server`, the npm package) and a YAML-configured service (the `sesamcp` command; the image `ghcr.io/marceltov/sesamcp` is the Go service in `go/`, ADR 0011).

```bash
cd python && uv sync && uv run --python 3.12 pytest -q   # unit tests (3.12 is the oldest supported; 3.14 hides a missing import in an annotation)
cd python && uv run ruff format .. && uv run ruff check --fix ..   # format and autofix all Python; a fixer, not a gate: Teamscale reports findings (CI checks the format)
uvx --with mkdocs-material==9.7.7 --with 'mkdocs<2' mkdocs build --strict   # docs
cd typescript && npm ci && npm run format:check && npm run typecheck && npm test   # Node 26
cd typescript && npm run build; cd go && go build -o dist/sesamcp ./cmd/sesamcp   # what the suite starts
cd conformance && uv run pytest -q --target python|typescript|go                 # all three must pass
cd go && test -z "$(gofmt -l .)" && go vet ./... && go test ./...   # the Go service
docker build -t sesamcp:dev go   # the image
```

- What SesaMCP stands for is `docs/values.md`: changes are judged against it, and a review names the point it touches ("this breaks V1").
- The roadmap is `docs/roadmap.yml`, rendered as a timeline by `docs_hooks/roadmap.py`; the pull request that finishes or changes a step updates it (`status: done`, a `date`, the PR link).
- AGPL-3.0 plus a commercial licence: outside pull requests need the CLA (`CLA.md`, `.github/workflows/cla.yml`).
- Never log form values, OIDC claims, tokens or keys.
- `signin/` came from mcp-login-oauth 0.6.0, `config.py`/`credentials.py`/`login.py`/`proxy/` from mcp-login-proxy 0.5.1, `tools/` and `server.py` from paperless-ngx-mcp and karakeep-mcp. Nothing from teamscale-mcp, and no Teamscale code is ever copied in (ADR 0006).
- The layers of the Python and TypeScript code are the architecture model `teamscale/sesamcp.architecture` (Teamscale reports a dependency it doesn't allow, and any file no component holds); it is changed in Teamscale, downloaded and committed in the pull request that changes the structure. Go is not in it: Teamscale's Go profiles have no architecture analysis.

# CLAUDE.md

Sesamcp: per-person sign-in (form, OIDC, link once) in front of an OpenAPI-described API (generated tools) or an existing MCP server (proxy); a library (`sesamcp.server.build_server`) and a YAML-configured service (`sesamcp` CLI, image `ghcr.io/marceltov/sesamcp`).

```bash
cd python && uv sync && uv run --python 3.12 pytest -q   # unit tests (3.12 is the image's; 3.14 hides a missing import in an annotation)
cd python && ./run-tests.sh -q                           # against a running image
uvx --with mkdocs-material==9.7.7 --with 'mkdocs<2' mkdocs build --strict   # docs
cd typescript && npm ci && npm run format:check && npm run lint && npm run typecheck && npm test   # Node 26
cd typescript && npm run build; cd conformance && uv run pytest -q --target python|typescript      # both must pass
docker build -t sesamcp:dev python
```

- AGPL-3.0 plus a commercial licence: outside pull requests need the CLA (`CLA.md`, `.github/workflows/cla.yml`).
- Never log form values, OIDC claims, tokens or keys.
- `signin/` came from mcp-login-oauth 0.6.0, `config.py`/`credentials.py`/`login.py`/`proxy/` from mcp-login-proxy 0.5.1, `tools/` and `server.py` from paperless-ngx-mcp and karakeep-mcp. Nothing from teamscale-mcp, and no Teamscale code is ever copied in (ADR 0006).

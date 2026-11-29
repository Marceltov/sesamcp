# CLAUDE.md

Sesamcp: per-person sign-in (form, OIDC, link once) in front of an OpenAPI-described API (generated tools) or an existing MCP server (proxy); a library (`sesamcp.server.build_server`) and a YAML-configured service (`sesamcp` CLI, image `ghcr.io/marceltov/sesamcp`).

```bash
uv sync
uv run pytest -q                       # unit tests
SESAMCP_COMPAT=1 uv run pytest -q tests/compat   # sign-ins of mcp-login-proxy 0.2.0–0.5.1 survive the swap to the image (SESAMCP_IMAGE)
uvx --with mkdocs-material==9.7.7 --with 'mkdocs<2' mkdocs build --strict   # docs
docker build -t sesamcp:dev .
```

- AGPL-3.0 plus a commercial licence: outside pull requests need the CLA (`CLA.md`, `.github/workflows/cla.yml`).
- Never log form values, OIDC claims, tokens or keys.
- `signin/` came from mcp-login-oauth 0.6.0, `config.py`/`credentials.py`/`login.py`/`proxy/` from mcp-login-proxy 0.5.1, `tools/` and `server.py` from paperless-ngx-mcp and karakeep-mcp. Nothing from teamscale-mcp.

# Contributing

Every change starts from an issue. The commands:

```bash
uv sync
uv run pytest -q          # unit tests
./run-tests.sh -q         # the dev stack (docker compose) and the live tests
SESAMCP_COMPAT=1 uv run pytest -q tests/compat   # a sign-in made by mcp-login-proxy survives the swap to sesamcp
uvx --with mkdocs-material==9.7.7 --with 'mkdocs<2' mkdocs serve
```

## The contributor licence agreement

Sesamcp is sold under a commercial licence as well as the AGPL, so the maintainer must be able to license every line. A pull request from outside is merged after its author comments on it:

> I have read the CLA and I agree to it.

The [agreement](https://github.com/Marceltov/sesamcp/blob/main/CLA.md) is the Apache Individual Contributor License Agreement, with the maintainer as the party. You keep the rights to your own contribution. A server of your own built on Sesamcp, in your own repository, needs no agreement.

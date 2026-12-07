# Conformance

What SesaMCP promises over HTTP, whatever language serves it. The suite starts an example server (`targets/`) and only talks HTTP to it; both implementations pass the same tests, and a release needs both green.

```bash
uv run pytest -q --target python
uv run pytest -q --target typescript
```

`test_service.py` starts the service itself (`service.py`) with a config file, in front of a fake app, MCP server and provider (`backend.py`). `test_style.py` and `test_inputs.py` compare the two languages with each other, in the `typescript` run.

An example server signs in `ada@example.com` and `anna@example.com` (nobody else) and serves the tools `whoami`, `echo`, `boom`, `create_api_token`, `list_api_tokens`, `revoke_api_token`, `list_connections`, `revoke_connection`, `create_upload`, `read_files`, and `GET /api/v1/whoami` for API tokens. How a person gets from the authorize URL to the code differs by language (a form, or a mailed code and a consent page): that is the one thing a target's adapter in `conftest.py` knows.

"""The `sesamcp` command: `check`, and openapi mode served from a YAML file."""

import json
from pathlib import Path

import httpx
import httpx2
import pytest
from starlette.testclient import TestClient

from sesamcp import cli
from sesamcp.app import build_service_app
from sesamcp.config import Config, load_service_config

HERE = Path(__file__).parent
CONFIGS = HERE / "configs"
ENV = {"OIDC_CLIENT_SECRET": "s", "MCP_GRAFANA_PUBLIC_SERVER_TOKEN": "t", "CONFIGS": str(CONFIGS)}
BASE = "http://localhost:8000"
ACCEPT = {"Accept": "application/json, text/event-stream"}

OPENAPI = f"""service_name: Pets
openapi:
  api_url: http://pets/api
  spec: {{file: {HERE / "specs" / "petstore.json"}}}
  toolsets: [pets]
  never_exposed: [/admin]
  guides: {{getPet: Look one pet up.}}
fields: [{{name: api_key, label: API key, type: password, required: true}}]
login:
  verify:
    request: {{url: "http://pets/api/me", headers: {{X-Api-Key: "{{api_key}}"}}}}
static_tokens: api_key
upstream_headers: {{X-Api-Key: "{{api_key}}"}}
instructions: Pets, the household's pets.
"""


@pytest.mark.parametrize("name", sorted(p.name for p in CONFIGS.glob("*.yaml")))
def test_check_accepts_every_config(name, monkeypatch, capsys):
    for k, v in ENV.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr("sys.argv", ["sesamcp", "check", str(CONFIGS / name)])
    with pytest.raises(SystemExit) as exit_:
        cli.main()
    assert exit_.value.code == 0 and "ok" in capsys.readouterr().out


def test_check_names_the_error(tmp_path, monkeypatch, capsys):
    bad = tmp_path / "bad.yaml"
    bad.write_text("service_name: X\nlogin: {users: \"\"}\nfields: [{name: user, label: U}]\n")
    monkeypatch.setattr("sys.argv", ["sesamcp", "check", str(bad)])
    with pytest.raises(SystemExit) as exit_:
        cli.main()
    assert exit_.value.code == 1 and "upstream or openapi" in capsys.readouterr().err


def test_openapi_mode_calls_the_api_with_the_grant(tmp_path):
    path = tmp_path / "pets.yaml"
    path.write_text(OPENAPI)
    seen = []

    def api(request):
        seen.append(request)
        return httpx2.Response(200, json=[{"id": "p1"}])
    config = Config(service=load_service_config(path, {}), base_url=BASE, oauth_secret="s")
    app = build_service_app(config, store_dir=tmp_path / "oauth", api_transport=httpx2.MockTransport(api),
                            http_app_args={"json_response": True, "stateless_http": True})
    with TestClient(app, base_url=BASE) as http:
        listed = http.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                           headers={**ACCEPT, "Authorization": "k1"}).json()["result"]["tools"]
        names = {t["name"]: t for t in listed}
        assert "resetAll" not in names and "adoptPet" not in names  # never exposed; owners toolset off
        assert names["getPet"]["description"].endswith("Look one pet up.")
        r = http.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                                    "params": {"name": "listPets", "arguments": {}}},
                      headers={**ACCEPT, "Authorization": "Bearer k1"})
        assert r.status_code == 200 and seen[-1].headers["x-api-key"] == "k1"
        assert str(seen[-1].url) == "http://pets/api/pets"
        init = http.post("/mcp", json={"jsonrpc": "2.0", "id": 3, "method": "initialize",
                                       "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                                                  "clientInfo": {"name": "t", "version": "1"}}},
                         headers={**ACCEPT, "Authorization": "k1"}).json()
        assert init["result"]["instructions"] == "Pets, the household's pets."
        assert http.get("/login", params={"id": "nope"}).status_code in (400, 404)  # the sign-in is there
        assert http.get("/health").status_code == 200


def test_openapi_mode_reports_a_spec_failure(tmp_path):
    path = tmp_path / "pets.yaml"
    path.write_text(OPENAPI.replace(str(HERE / "specs" / "petstore.json"), "/nonexistent.json"))
    config = Config(service=load_service_config(path, {}), base_url=BASE, oauth_secret="s")
    app = build_service_app(config, store_dir=tmp_path / "oauth",
                            http_app_args={"json_response": True, "stateless_http": True})
    with TestClient(app, base_url=BASE) as http:
        r = http.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                      headers={**ACCEPT, "Authorization": "k1"})
        assert "startup_error" in json.dumps(r.json())

"""A sign-in made by mcp-login-proxy keeps working when its container becomes sesamcp: the same /data,
secret and config, the old image swapped for the new one. Run with SESAMCP_COMPAT=1 (Docker; pulls the
old images). SESAMCP_IMAGE picks the new image (default: ghcr.io/marceltov/sesamcp:latest)."""

import base64
import hashlib
import os
import secrets
import subprocess
import time
import uuid
from pathlib import Path

import httpx
import pytest

HERE = Path(__file__).parent
NEW = os.environ.get("SESAMCP_IMAGE", "ghcr.io/marceltov/sesamcp:latest")
REDIRECT = "http://localhost:9/cb"
ACCEPT = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}


def docker(*args, check=True):
    return subprocess.run(["docker", *args], check=check, capture_output=True, text=True)


@pytest.fixture
def net(tmp_path):
    name = f"sesamcp-compat-{uuid.uuid4().hex[:8]}"
    docker("network", "create", name)
    docker("run", "-d", "--rm", "--name", f"{name}-up", "--network", name, "--network-alias", "fake-trilium",
           "-v", f"{HERE}:/t:ro", "python:3.12-slim", "python", "/t/fake_trilium.py")
    data = tmp_path / "data"
    data.mkdir()
    data.chmod(0o777)
    yield name, data
    docker("rm", "-f", f"{name}-up", f"{name}-proxy", check=False)
    docker("network", "rm", name, check=False)


def start(net, image):
    name, data = net
    docker("rm", "-f", f"{name}-proxy", check=False)
    docker("run", "-d", "--name", f"{name}-proxy", "--network", name, "-p", "127.0.0.1::8081",
           "-e", "MCP_BASE_URL=http://localhost:8081", "-e", "MCP_OAUTH_SECRET=compat-secret",
           "-v", f"{HERE / 'trilium.yaml'}:/config/proxy.yaml:ro", "-v", f"{data}:/data", image)
    port = docker("port", f"{name}-proxy", "8081").stdout.strip().split(":")[-1]
    base = f"http://127.0.0.1:{port}"
    for _ in range(60):
        try:
            if httpx.get(f"{base}/health", timeout=2).status_code == 200:
                return base
        except httpx.HTTPError:
            pass
        time.sleep(0.5)
    raise AssertionError(docker("logs", f"{name}-proxy").stderr[-2000:])


def sign_in(base) -> dict:
    with httpx.Client(base_url=base, headers={"Host": "localhost:8081"}) as http:
        client = http.post("/register", json={"client_name": "claude.ai", "redirect_uris": [REDIRECT],
                                              "token_endpoint_auth_method": "none",
                                              "grant_types": ["authorization_code", "refresh_token"],
                                              "response_types": ["code"]}).json()
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        r = http.get("/authorize", params={"response_type": "code", "client_id": client["client_id"],
                                           "redirect_uri": REDIRECT, "code_challenge": challenge,
                                           "code_challenge_method": "S256", "state": "s"})
        pending = httpx.URL(r.headers["location"]).params["id"]
        r = http.post("/login", data={"id": pending, "password": "pw", "totp": ""})
        assert r.status_code == 302, r.text
        code = httpx.URL(r.headers["location"]).params["code"]
        tokens = http.post("/token", data={"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT,
                                           "client_id": client["client_id"], "code_verifier": verifier}).json()
        return {**tokens, "client_id": client["client_id"]}


def upstream_saw(net, base, access) -> str | None:
    r = httpx.post(f"{base}/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                   headers={**ACCEPT, "Authorization": f"Bearer {access}", "Host": "localhost:8081"}, timeout=10)
    assert r.status_code == 200, r.text
    name, _ = net
    out = docker("exec", f"{name}-up", "python", "-c",
                 "import urllib.request;print(urllib.request.urlopen('http://127.0.0.1:8080/_seen').read().decode())")
    return out.stdout


@pytest.mark.parametrize("old", ["0.2.0", "0.3.1", "0.4.0", "0.5.1"])
def test_sign_in_survives_the_swap(net, old):
    base = start(net, f"ghcr.io/marceltov/mcp-login-proxy:{old}")
    tokens = sign_in(base)
    assert tokens["access_token"].startswith("tmpx_")
    assert "etapi-from-login" in upstream_saw(net, base, tokens["access_token"])

    base = start(net, NEW)
    assert "etapi-from-login" in upstream_saw(net, base, tokens["access_token"])  # the old access token
    refreshed = httpx.post(f"{base}/token", data={"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"],
                                                  "client_id": tokens["client_id"]},
                           headers={"Host": "localhost:8081"}).json()
    assert refreshed["access_token"].startswith("tmpx_"), refreshed
    assert "etapi-from-login" in upstream_saw(net, base, refreshed["access_token"])

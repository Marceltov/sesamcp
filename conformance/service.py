"""Starts the service of one language (the `sesamcp` command) with a config file, and signs a person in on its page."""

import contextlib
import os
import re
import socket
import subprocess
import time
from dataclasses import dataclass, field
from html import unescape
from pathlib import Path

import httpx
import yaml
from backend import Backend
from wire import REDIRECT, Server, Tokens, pkce

ROOT = Path(__file__).parent.parent
COMMANDS = {
    "python": ["uv", "run", "--project", str(ROOT / "python"), "--python", "3.12", "sesamcp"],
    "typescript": ["node", str(ROOT / "typescript" / "dist" / "cli.js")],
    "go": [str(ROOT / "go" / "dist" / "sesamcp")],
}


@dataclass
class Page:
    """A page the service answered with: its forms, as a browser would send them."""

    url: str
    status: int
    text: str

    def form(self, way: str) -> tuple[str, dict]:
        """The form that signs in this way: where it is sent, and its hidden fields."""
        for head, body in re.findall(r"<form([^>]*)>(.*?)</form>", self.text, re.S):
            if f'value="{way}"' in body:
                action = re.search(r'action="([^"]*)"', head)
                hidden = {unescape(n): unescape(v) for n, v in re.findall(r'<input type="hidden" name="([^"]*)" value="([^"]*)"', body)}
                return str(httpx.URL(self.url).join(unescape(action[1]) if action else "")), hidden
        raise AssertionError(f"no form {way} on {self.url}: {self.text[-600:]}")


@dataclass
class Service(Server):
    """A Sesamcp service started from a config file, with the fake app it stands in front of."""

    backend: Backend = field(default=None)
    mode: str = "openapi"  # or "proxy": what the config's service is

    def open(self, client_id: str | None = None, **changed) -> tuple[httpx.Client, Page, str, str]:
        """(the browser, the sign-in page, client id, PKCE verifier)."""
        client_id = client_id or self.new_client()
        verifier, challenge = pkce()
        browser = httpx.Client(timeout=30)
        r = self.authorize(browser, client_id, challenge, **changed)
        r = browser.get(self.page(r))
        return browser, Page(str(r.url), r.status_code, r.text), client_id, verifier

    def post(self, browser: httpx.Client, page: Page, way: str = "form", **values) -> httpx.Response:
        """Send one of the page's forms the way a browser would, from the service's own origin."""
        action, hidden = page.form(way)
        return browser.post(action, data={**hidden, "way": way, **values}, headers={"origin": self.base})

    def submit(self, browser, page, way="form", **values) -> str | Page:
        """Sends a form and follows it, over the provider too: the URL the client gets back, or the page that says why not."""
        r = self.post(browser, page, way, **values)
        while r.is_redirect:
            to = str(httpx.URL(r.url).join(r.headers["location"]))
            if to.startswith(REDIRECT):
                return to
            r = browser.get(to)
        return Page(str(r.url), r.status_code, r.text)

    def connect(self, way="form", client_id: str | None = None, **values) -> Tokens:
        """Sign in and trade the code for tokens, in one go; the form is filled with `values`."""
        browser, page, client_id, verifier = self.open(client_id)
        back = self.submit(browser, page, way, **values)
        assert isinstance(back, str), (back.status, back.text[-600:])
        r = self.trade(client_id, verifier, httpx.URL(back).params["code"])
        assert r.status_code == 200, r.text
        return Tokens(client_id, r.json()["access_token"], r.json()["refresh_token"], r.json())

    def revoke(self, t: Tokens, token: str | None = None, **changed) -> httpx.Response:
        """Revoke a token at the revocation endpoint; the refresh token unless `token` says otherwise."""
        return httpx.post(self.metadata()["revocation_endpoint"], data={"token": token or t.refresh, "client_id": t.client_id, **changed})


def check(target: str, config: dict | str, where: Path, **env) -> subprocess.CompletedProcess:
    """`sesamcp check` on a config, in the target's language."""
    file = where / "sesamcp.yaml"
    file.write_text(config if isinstance(config, str) else yaml.safe_dump(config))
    return subprocess.run([*COMMANDS[target], "check", str(file)], capture_output=True, text=True, env={**os.environ, **env})


@contextlib.contextmanager
def running(target: str, config: dict, backend: Backend, where: Path, secret: str = "a" * 40, **env):
    """A service of the target's language, running on this config until the block ends; its log is shown when it doesn't come up."""
    where.mkdir(exist_ok=True, parents=True)
    (where / "sesamcp.yaml").write_text(yaml.safe_dump(config))
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = env["MCP_PORT"] if env.get("MCP_PORT", "").isdigit() else s.getsockname()[1]
    base, out = f"http://localhost:{port}", where / "server.log"
    with out.open("w") as log:
        proc = subprocess.Popen(
            COMMANDS[target],
            stdout=log,
            stderr=subprocess.STDOUT,
            env={
                **os.environ,
                "SESAMCP_CONFIG": str(where / "sesamcp.yaml"),
                "SESAMCP_DATA": str(where / "data"),
                "MCP_BASE_URL": base,
                "MCP_OAUTH_SECRET": secret,
                "MCP_PORT": str(port),
                "MCP_HOST": "127.0.0.1",
                **env,
            },
        )
        try:
            for _ in range(300):
                with contextlib.suppress(httpx.HTTPError):
                    if httpx.get(f"{base}/health").status_code == 200:
                        break
                if proc.poll() is not None:
                    raise AssertionError("the service stopped:\n" + out.read_text())
                time.sleep(0.1)
            else:
                raise AssertionError("the service did not start:\n" + out.read_text())
            yield Service(base, None, out, backend=backend, mode="openapi" if "openapi" in config else "proxy")
        finally:
            proc.terminate()
            proc.wait(10)

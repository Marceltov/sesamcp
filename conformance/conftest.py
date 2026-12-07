"""Starts the example server of one language and knows how a person signs in there; everything else is in wire.py and the tests."""

import contextlib
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest
from wire import Server

HERE = Path(__file__).parent
ROOT = HERE.parent


def pytest_addoption(parser):
    """Which language's server the suite runs against: --target python, typescript or go."""
    parser.addoption("--target", choices=["python", "typescript", "go"], required=True)


class PythonTarget:
    """The Python library's example server, run with the repository's own sesamcp."""

    command = ("uv", "run", "--project", str(ROOT / "python"), "--python", "3.12", "python", str(HERE / "targets" / "server.py"))

    def __init__(self, data: Path):
        """Nothing to keep: its sign-in is a form with a password."""

    def sign_in(self, browser: httpx.Client, page: str, person: str) -> str | None:
        """From the page /authorize sent the browser to, to the URL the client gets back; None when the person is refused."""
        form = browser.post(page.split("?")[0], data={"id": httpx.URL(page).params["id"], "email": person, "password": "pw"})
        return form.headers["location"] if form.status_code == 302 else None


class TypescriptTarget:
    """The TypeScript library's example server, from its build in typescript/dist."""

    command = ("node", str(HERE / "targets" / "server.mjs"))

    def __init__(self, data: Path):
        """`data` is where its sign-in mails the codes, one file per person."""
        self.data = data

    def sign_in(self, browser: httpx.Client, page: str, person: str) -> str | None:
        """From the sign-in page to the URL the client gets back, through the code the server wrote to `data`; None when the person is refused."""
        url = httpx.URL(page)
        base = f"{url.scheme}://{url.netloc.decode()}"
        query, mail = url.query.decode(), self.data / f"{person}.code"
        mail.unlink(missing_ok=True)
        browser.post(
            f"{base}/api/auth/email-otp/send-verification-otp", headers={"origin": base}, json={"email": person, "type": "sign-in", "oauth_query": query}
        )
        if not mail.exists():
            return None
        signed = browser.post(
            f"{base}/api/auth/sign-in/email-otp", headers={"origin": base}, json={"email": person, "otp": mail.read_text(), "oauth_query": query}
        )
        consent = httpx.URL(base).join(signed.json()["url"])
        if consent.path != "/consent":
            return str(consent)  # this person allowed this client before
        agreed = browser.post(f"{base}/api/auth/oauth2/consent", headers={"origin": base}, json={"accept": True, "oauth_query": consent.query.decode()})
        return agreed.json()["url"]


class GoTarget(PythonTarget):
    """The Go service has no library: its run starts the service in proxy mode before a stand-in of the example server
    (targets/go.py), with the same sign-in form."""

    command = sys.executable, str(HERE / "targets" / "go.py")
    library = False


TARGETS = {"python": PythonTarget, "typescript": TypescriptTarget, "go": GoTarget}

# What the Go service doesn't do (ADR 0011): a test marked with one of these is skipped for it, with the reason.
NOT_IN_GO = {
    "library": "only a library has it: API tokens, uploads and tools written in code (the Go service is no library)",
    "openapi": "phase 2: OpenAPI mode is not in the Go service yet (ADR 0011)",
}


def pytest_configure(config):
    """Registers the markers of what the Go service doesn't do."""
    for marker, reason in NOT_IN_GO.items():
        config.addinivalue_line("markers", f"{marker}: {reason}")


def pytest_collection_modifyitems(config, items):
    """For the Go target, skips the tests marked with what it doesn't do, with the reason."""
    if config.getoption("--target") != "go":
        return
    for item in items:
        for marker, reason in NOT_IN_GO.items():
            if item.get_closest_marker(marker):
                item.add_marker(pytest.mark.skip(reason=reason))


@pytest.fixture(scope="session")
def server(request, tmp_path_factory):
    """The target's example server on a free port, for the whole session; its log is shown when it doesn't come up."""
    data = tmp_path_factory.mktemp("data")
    target = TARGETS[request.config.getoption("--target")](data)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    base = f"http://localhost:{port}"
    log = (data / "server.log").open("w")
    proc = subprocess.Popen(
        target.command, stdout=log, stderr=subprocess.STDOUT, env={**os.environ, "PORT": str(port), "PUBLIC_URL": base, "DATA_DIR": str(data)}
    )
    try:
        for _ in range(300):
            with contextlib.suppress(httpx.HTTPError):
                if httpx.get(f"{base}/health").status_code == 200:
                    break
            if proc.poll() is not None:
                break
            time.sleep(0.2)
        else:
            pytest.exit("the example server did not start:\n" + (data / "server.log").read_text())
        if proc.poll() is not None:
            pytest.exit("the example server stopped:\n" + (data / "server.log").read_text())
        yield Server(base, target.sign_in, data / "server.log", getattr(target, "library", True))
    finally:
        proc.terminate()
        proc.wait(10)
        log.close()

"""The Go service as the conformance suite's example server (README.md). Go has no library, so this starts the service in proxy mode
in front of a stand-in of the example server: an MCP server with the example's own tools (whoami, echo, boom), answering as
Python's toolkit does, and an app whose exchange step checks the example's people. What the suite then tests is the service:
the sign-in, the tokens, the gate on /mcp; the tools are only there to be reached."""

import json
import os
import signal
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import yaml

ROOT = Path(__file__).parent.parent.parent
DATA = Path(os.environ["DATA_DIR"])
PEOPLE = "ada@example.com", "anna@example.com"

GUIDANCE = {"type": "array", "items": {"type": "string"}}


def tool(name: str, description: str, inputs: dict, output: dict, read_only: bool = False) -> dict:
    """One of the example's tools as tools/list describes it, with the guidance every result carries."""
    properties = {k: {"type": v} for k, v in output.items()}
    return {
        "name": name,
        "description": description,
        "inputSchema": {"type": "object", "properties": {k: {"type": v} for k, v in inputs.items()}, "required": list(inputs)},
        "outputSchema": {"type": "object", "properties": {**properties, "guidance": GUIDANCE}, "required": [*output, "guidance"]},
        "annotations": {"readOnlyHint": read_only},
    }


TOOLS = [
    tool("whoami", "Who this call acts for.", {}, {"actor": "string", "person": "string"}, read_only=True),
    tool("echo", "Says the text back.", {"text": "string"}, {"text": "string"}),
    tool("boom", "Breaks.", {}, {}),
]


def text(value) -> dict:
    """A text content block: a string as it is, anything else as JSON."""
    return {"type": "text", "text": value if isinstance(value, str) else json.dumps(value)}


def ok(result: dict) -> dict:
    """A tool's result, as text and as structured content."""
    return {"content": [text(result)], "structuredContent": result, "isError": False}


def refused(message: str, guidance: list | None = None) -> dict:
    """A tool's error, with the guidance when there is some, as Python's toolkit answers."""
    if guidance is None:
        return {"content": [text(message)], "isError": True}
    return {"content": [text(message), text({"guidance": guidance})], "structuredContent": {"error": message, "guidance": guidance}, "isError": True}


def call(name: str, arguments: dict, headers) -> dict:
    """Runs the tool name for the person and actor the service's headers name."""
    if name == "whoami":
        return ok({"actor": headers["x-actor"], "person": headers["x-person"], "guidance": ["Tell the person who they are."]})
    if name == "echo":
        said = arguments.get("text")
        if not isinstance(said, str):
            return refused("text: a string expected")
        if said == "?":
            return refused("a question mark is no text", ["Ask the user what to say."])
        return ok({"text": said, "guidance": [f'Said "{said}".']}) if said else refused("nothing to say")
    if name == "boom":
        return refused("internal error")
    return refused(f"no tool {name}")


class Handler(BaseHTTPRequestHandler):
    """The stand-in: the example's MCP server on /mcp and the app's sign-in on /login."""

    def log_message(self, *_):
        """Keeps the test's output quiet."""
        pass

    def send(self, status: int, body: dict | None):
        """Answers with status and body as JSON, or with no body."""
        raw = json.dumps(body).encode() if body is not None else b""
        self.send_response(status)
        if body is not None:
            self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        """The app's sign-in, or one JSON-RPC message to the MCP server."""
        sent = json.loads(self.rfile.read(int(self.headers.get("content-length") or 0)) or b"{}")
        if self.path == "/login":  # the app's own sign-in, which the exchange step asks
            if sent.get("email") not in PEOPLE or sent.get("password") != "pw":
                return self.send(401, {"message": "Wrong email or password."})
            return self.send(200, {"person": sent["email"], "actor": f"{sent['email']} via {sent['client']}"})
        if self.path != "/mcp" or not self.headers.get("x-person"):
            return self.send(401, {"error": "who?"})
        method, ident = sent.get("method"), sent.get("id")
        if ident is None:
            return self.send(202, None)
        if method == "initialize":
            result = {
                "protocolVersion": sent["params"].get("protocolVersion", "2025-06-18"),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "conformance", "version": "0"},
                "instructions": "An example.",
            }
        elif method == "tools/list":
            result = {"tools": TOOLS}
        elif method == "tools/call":
            result = call(sent["params"]["name"], sent["params"].get("arguments") or {}, self.headers)
        else:
            return self.send(200, {"jsonrpc": "2.0", "id": ident, "error": {"code": -32601, "message": "Method not found"}})
        self.send(200, {"jsonrpc": "2.0", "id": ident, "result": result})

    def do_GET(self):
        """No event stream: the MCP server answers every request in its response."""
        self.send(405, None)


def main():
    """Starts the stand-in, writes the service's config in front of it, and runs the service until the suite stops it."""
    app = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=app.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{app.server_port}"
    config = {
        "service_name": "Conformance",
        "upstream": f"{url}/mcp",
        "fields": [{"name": "email", "label": "Email"}, {"name": "password", "label": "Password", "type": "password"}],
        "login": {
            "exchange": {
                "fields": ["email", "password"],
                "reason": ["message"],
                "steps": [
                    {
                        "request": {"url": f"{url}/login", "json": {"email": "{email}", "password": "{password}", "client": "{client_name}"}},
                        "take": {"person": "person", "actor": "actor"},
                    }
                ],
            }
        },
        "upstream_headers": {"X-Person": "{person}", "X-Actor": "{actor}"},
    }
    (DATA / "sesamcp.yaml").write_text(yaml.safe_dump(config))
    service = subprocess.Popen(
        [str(ROOT / "go" / "dist" / "sesamcp")],
        env={
            **os.environ,
            "SESAMCP_CONFIG": str(DATA / "sesamcp.yaml"),
            "SESAMCP_DATA": str(DATA / "oauth"),
            "MCP_BASE_URL": os.environ["PUBLIC_URL"],
            "MCP_OAUTH_SECRET": "conformance-" + "x" * 32,
            "MCP_PORT": os.environ["PORT"],
            "MCP_HOST": "127.0.0.1",
        },
    )
    signal.signal(signal.SIGTERM, lambda *_: service.terminate())
    sys.exit(service.wait())


if __name__ == "__main__":
    main()

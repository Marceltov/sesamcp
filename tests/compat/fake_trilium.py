"""A stand-in for Trilium as the proxy sees it: ETAPI login and logout, the health check, and an /mcp that
answers every JSON-RPC call and remembers the Authorization it was sent (GET /_seen)."""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SEEN = {"authorization": None}


class Handler(BaseHTTPRequestHandler):
    def _json(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/api/health-check":
            return self._json(200, {"status": "ok"})
        if self.path == "/_seen":  # read once: each check sees only what the proxy sent since the last
            seen, SEEN["authorization"] = dict(SEEN), None
            return self._json(200, seen)
        self._json(404, {})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("content-length") or 0)) or b"{}")
        if self.path == "/etapi/auth/login":
            if body.get("password") == "pw":
                return self._json(201, {"authToken": "etapi-from-login"})
            return self._json(401, {"code": "WRONG_PASSWORD"})
        if self.path == "/etapi/auth/logout":
            return self._json(204, {})
        if self.path.startswith("/mcp"):
            SEEN["authorization"] = self.headers.get("authorization")
            return self._json(200, {"jsonrpc": "2.0", "id": body.get("id"), "result": {"tools": []}})
        self._json(404, {})

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()

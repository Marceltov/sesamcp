"""A mail server that keeps what it is given. No TLS and no login; `tls` says it could (and then can't)."""

import contextlib
import email
import email.policy
import re
import socketserver
import threading
import time


class MailServer:
    """An SMTP server on a free port that keeps every mail and command; `slow` and `refuse` make it dawdle or say no."""

    def __init__(self):
        """Start serving at once, in a thread of its own."""
        self.mails: list[dict] = []
        self.commands: list[str] = []
        self.slow = 0.0
        self.refuse = False
        server = self

        class Handler(socketserver.StreamRequestHandler):
            def say(self, line):
                self.wfile.write(line.encode() + b"\r\n")

            def handle(self):
                with contextlib.suppress(ConnectionError):
                    self.talk()

            def talk(self):
                to, sender = [], ""
                time.sleep(server.slow)
                self.say("220 mail.example ESMTP")
                while line := self.rfile.readline().decode("latin-1").strip():
                    server.commands.append(line)
                    verb = line.split(" ")[0].split(":")[0].upper()
                    if verb == "QUIT":
                        self.say("221 bye")
                        return
                    if verb == "MAIL":
                        sender = line
                    if verb == "RCPT":
                        if server.refuse:
                            self.say("550 no such user")
                            continue
                        to.append(re.search(r"<([^>]*)>", line)[1])
                    if verb == "DATA":
                        self.say("354 go on")
                        data = b""
                        while (part := self.rfile.readline()) not in (b".\r\n", b""):
                            data += part[1:] if part.startswith(b"..") else part
                        message = email.message_from_bytes(data, policy=email.policy.default)
                        server.mails.append({"to": to, "sender": sender, "message": message, "text": message.get_content()})
                    self.say("250 ok" if verb != "EHLO" else "250 mail.example")

        class Server(socketserver.ThreadingTCPServer):
            daemon_threads = True

        self._server = Server(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    def close(self):
        """Stop the server."""
        self._server.shutdown()
        self._server.server_close()

    def wait(self, n: int = 1) -> list[dict]:
        """The mails once there are `n`, waiting up to ten seconds."""
        until = time.monotonic() + 10
        while len(self.mails) < n and time.monotonic() < until:
            time.sleep(0.02)
        assert len(self.mails) == n, self.commands
        return self.mails

    def code(self, n: int = 1) -> str:
        """The sign-in code in the `n`th mail, as written there ("1234 5678")."""
        return re.search(r"\b(\d{4} \d{4})\b", self.wait(n)[-1]["text"])[1]

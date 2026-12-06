"""Sign-in with a code sent by email. The code is typed into the browser that asked for it (provider.py); the mail holds a code and
never a link, so reading it finishes nothing."""

import asyncio
import hashlib
import logging
import re
import secrets
import smtplib
import ssl
from collections.abc import Awaitable, Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from email.message import EmailMessage
from email.utils import formatdate, make_msgid, parseaddr
from urllib.parse import parse_qs, unquote, urlsplit

log = logging.getLogger("sesamcp")

TTL = 600
PER_INBOX = 20  # higher than one sender's, so that no one sender can keep a person from their code
PER_SENDER = 10
TIMEOUT = 20

_LOCAL, _DOMAIN = r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*", r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+"
_ADDRESS, _AT_DOMAIN = re.compile(f"{_LOCAL}@{_DOMAIN}"), re.compile(f"@{_DOMAIN}")


def mail_address(text: str) -> str | None:
    """The one address this is, in lower case; None for anything else. ASCII only: another script's letter can look like one of these."""
    text = text.strip(" \t")
    return text.lower() if len(text) <= 254 and _ADDRESS.fullmatch(text) else None


def allowed_entry(text: str) -> str | None:
    """An address, or `@domain` for everyone at it."""
    text = text.strip()
    return text.lower() if _AT_DOMAIN.fullmatch(text) else mail_address(text)


@dataclass(frozen=True)
class Smtp:
    """The mail server codes are sent through; `tls` is "implicit", "starttls" or "off", and `user` none when it takes no login."""

    host: str
    port: int
    tls: str  # "implicit", "starttls" or "off"
    user: str | None = None
    password: str = ""


def parse_smtp(url: str) -> Smtp:
    """smtp:// is STARTTLS, smtps:// TLS from the start. ValueError never repeats the URL: it holds a password."""
    try:
        u = urlsplit(url)
        port, query = u.port, parse_qs(u.query, keep_blank_values=True, strict_parsing=bool(u.query))
    except ValueError:
        raise ValueError("smtp is not a valid URL, e.g. smtps://user:password@mail.example.com") from None
    if u.scheme not in ("smtp", "smtps") or not u.hostname or u.path.strip("/") or u.fragment:
        raise ValueError("smtp is smtp://[user:password@]host[:port] or smtps://…")
    off = query == {"tls": ["off"]} and u.scheme == "smtp"
    if query and not off:
        raise ValueError("smtp takes no option but ?tls=off (on smtp://)")
    if off and u.username:
        raise ValueError("smtp with ?tls=off would send the password unencrypted: leave out the user, or use TLS")
    if bool(u.username) != bool(u.password):
        raise ValueError("smtp needs a user and a password, or neither")
    return Smtp(
        u.hostname,
        port or (465 if u.scheme == "smtps" else 587),
        "off" if off else "implicit" if u.scheme == "smtps" else "starttls",
        unquote(u.username) if u.username else None,
        unquote(u.password or ""),
    )


def check_from(text: str) -> str:
    """The config's `from`, when it is one address with no line break in it; a ValueError otherwise."""
    if any(c in text for c in "\r\n") or not mail_address(parseaddr(text)[1]):
        raise ValueError('from is an address, e.g. "Pets <login@example.com>"')
    return text


def new_code() -> str:
    """A new sign-in code: eight digits, from the secrets module."""
    return f"{secrets.randbelow(10**8):08d}"


def code_hash(round_id: str, code: str) -> str:
    """What is stored of a code: its hash, bound to the round it was sent in, so it opens no other."""
    return hashlib.sha256(f"{round_id}\n{code}".encode()).hexdigest()


def typed_code(text: str) -> str:
    """The code as typed, without the spaces and dashes a person may add or copy along."""
    return re.sub(r"[\s-]", "", text)


def _plain(name: str) -> str:
    """What a client calls itself, without anything a mail program would make a link of. Anyone can register a client."""
    return " ".join(re.sub(r"[^A-Za-z0-9 -]", "", name).split())[:40].strip()


def compose(*, service: str, client: str, code: str, sender: str, to: str) -> EmailMessage:
    """The mail with a code: the code in the subject, and the name of the client asking, so a person who didn't ask can tell."""
    service, client = " ".join(service.split()), _plain(client)
    shown = f"{code[:4]} {code[4:]}"
    m = EmailMessage()
    m["Subject"] = f"{shown} is your sign-in code for {service}"
    m["From"], m["To"] = sender, to
    m["Date"], m["Message-ID"] = formatdate(), make_msgid(domain=parseaddr(sender)[1].rpartition("@")[2])
    m["Auto-Submitted"] = "auto-generated"
    asking = f'An app that calls itself "{client}"' if client else "An app"
    m.set_content(
        f"Your code: {shown}\n\n"
        f"{asking} wants access to your {service}. If you started this, type the code into the page you started it on. "
        "It works there only, once, for at most ten minutes.\n\n"
        "Never give this code to anyone. If you didn't start this, ignore this mail: without the code nobody gets in.\n"
    )
    return m


def send(smtp: Smtp, message: EmailMessage) -> None:
    """Send the mail through the SMTP server, blocking; it runs in a thread of its own."""
    context = ssl.create_default_context()
    if smtp.tls == "implicit":
        server: smtplib.SMTP = smtplib.SMTP_SSL(smtp.host, smtp.port, timeout=TIMEOUT, context=context)
    else:
        server = smtplib.SMTP(smtp.host, smtp.port, timeout=TIMEOUT)
    with server:
        if smtp.tls == "starttls":
            server.starttls(context=context)  # raises where there is none: never unencrypted
        if smtp.user is not None:
            server.login(smtp.user, smtp.password)
        server.send_message(message)


class EmailLogin:
    """Who may ask for a code, and what sends it. `deliver(address, code, client name)` replaces SMTP."""

    def __init__(
        self,
        *,
        allowed: list[str],
        service_name: str = "",
        smtp: Smtp | None = None,
        sender: str = "",
        link: bool = False,
        deliver: Callable[[str, str, str], Awaitable[None]] | None = None,
    ):
        """`allowed` lists addresses and @domains; the codes go through `smtp` from `sender`, or to `deliver` instead."""
        if not allowed or not all(map(allowed_entry, allowed)):
            raise ValueError("allowed lists addresses and @domains, at least one")
        if not deliver and not (smtp and sender):
            raise ValueError("email needs smtp and sender, or deliver")
        self._allowed = {allowed_entry(a) for a in allowed}
        self.link = link
        self._service, self._smtp, self._sender = service_name, smtp, sender
        self._deliver = deliver or self._send
        self._pool = ThreadPoolExecutor(4, thread_name_prefix="mail")
        self._sending: set[asyncio.Task] = set()

    def allows(self, address: str) -> bool:
        """Whether the address, or its domain, is on the allowed list."""
        return address in self._allowed or address[address.rindex("@") :] in self._allowed

    async def _send(self, address: str, code: str, client: str) -> None:
        message = compose(service=self._service, client=client, code=code, sender=self._sender, to=address)
        await asyncio.get_running_loop().run_in_executor(self._pool, send, self._smtp, message)

    def post(self, address: str, code: str, client: str) -> None:
        """Sends in the background: how long it takes, or that it failed, would tell who is allowed."""

        async def run():
            try:
                await self._deliver(address, code, client)
            except Exception as e:  # its text can hold the address
                log.error(
                    "a sign-in mail could not be sent: %s%s", type(e).__name__, f" ({e.smtp_code})" if isinstance(e, smtplib.SMTPResponseException) else ""
                )

        task = asyncio.create_task(run())
        self._sending.add(task)
        task.add_done_callback(self._sending.discard)

"""How often wrong logins may be tried: per address and per account, over all sign-ins. Kept in memory; a restart forgets."""

import ipaddress
import time
from collections.abc import Sequence

WINDOW = 15 * 60
PER_ADDRESS = 20
PER_ACCOUNT = 50  # higher: one who knows a name must not lock its person out with a few tries
MAX_KEYS = 20_000

# Who may say in X-Forwarded-For whom it speaks for: a proxy on this machine or network.
PRIVATE = [ipaddress.ip_network(n) for n in ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7", "fe80::/10")]


def _ip(text: str):
    try:
        ip = ipaddress.ip_address(text.strip())
    except ValueError:
        return None
    return getattr(ip, "ipv4_mapped", None) or ip


def address(peer: str | None, forwarded: Sequence[str], hops: int) -> str | None:
    """Who sent a request. A proxy appends whom it got the request from, so the entry that many `hops` from the end is
    the first a proxy wrote; what stands before it is the client's own claim. An IPv6 network counts as one."""
    ip = _ip(peer or "")
    if ip is None:
        return None
    if any(ip in n for n in PRIVATE if n.version == ip.version):
        chain = [p for value in forwarded for p in value.split(",")]
        if chain:
            ip = _ip(chain[max(0, len(chain) - hops)]) or ip
    return str(ipaddress.ip_network((ip, 64), strict=False)) if ip.version == 6 else str(ip)


HOPS_HINT = (
    "the address sign-ins are counted under is a private one, although X-Forwarded-For names another before it: "
    "MCP_PROXY_HOPS is probably too low, and everyone counts as one"
)


def _private(ip) -> bool:
    return any(ip in n for n in PRIVATE if n.version == ip.version)


def too_few_hops(peer: str | None, forwarded: Sequence[str], hops: int) -> bool:
    """Whether the entry chosen is a proxy's: private, with another before it."""
    ip, chain = _ip(peer or ""), [p for value in forwarded for p in value.split(",")]
    if ip is None or not _private(ip) or len(chain) <= hops:
        return False
    chosen = _ip(chain[-hops])
    return chosen is not None and _private(chosen)


class Limit:
    """Sign-in tries counted per key (an address, a pending login) over the last WINDOW seconds, in memory; a try that was no wrong sign-in is given back."""

    def __init__(self):
        """No tries counted yet."""
        self._tries: dict[str, list[float]] = {}

    def reserve(self, keys: dict[str, int]) -> float | int:
        """Counts one try under every key, before it is checked: the try, to be given back when it was no wrong login.
        When a key is at its limit nothing is counted, and the answer is the whole seconds to wait, as an int."""
        now = time.monotonic()
        wait = 0
        for key, limit in keys.items():
            tries = self._tries[key] = [t for t in self._tries.get(key, []) if t > now - WINDOW]
            if len(tries) >= limit:
                wait = max(wait, int(tries[0] + WINDOW - now) + 1)
            if not tries:
                del self._tries[key]
        if wait:
            return wait
        for key in keys:
            self._tries.setdefault(key, []).append(now)
        if len(self._tries) > MAX_KEYS:
            self._tries = {k: t for k, t in self._tries.items() if t[-1] > now - WINDOW}
            while len(self._tries) > MAX_KEYS:
                del self._tries[next(iter(self._tries))]
        return now

    def give_back(self, keys: dict[str, int], tried: float) -> None:
        """Take back a try `reserve` counted, when it turned out to be no wrong sign-in."""
        for key in keys:
            tries = self._tries.get(key, [])
            if tried in tries:
                tries.remove(tried)
                if not tries:
                    del self._tries[key]

"""URLs as they may be logged and shown."""

import re


def _host(m: re.Match) -> str:
    """Scheme, host and port. With an @ that isn't plainly the end of the userinfo, any part may be a password."""
    scheme, rest = m.group(1), m.group(2)
    authority = re.split(r"[/?#]", rest, maxsplit=1)[0]
    if "@" in rest[len(authority):] and "@" not in authority:
        return f"{scheme}..."
    host = authority.rpartition("@")[2]
    return f"{scheme}{host}" + ("/..." if rest != authority and rest[len(authority):] not in ("/", ".") else "")


def without_secrets(text: str) -> str:
    """Every URL in `text` without its userinfo, path, query and fragment, where credentials stand."""
    return re.sub(r"(\b\w[\w+.-]*://)([^\s'\"]*)", _host, text)

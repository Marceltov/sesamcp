"""A configured URL as it may be logged and shown."""

import re

_PLAIN = re.compile(r"(https?://)(?:[^/?#]*@)?([\w.-]+(?::\d+)?|\[[0-9a-f:.]+\](?::\d+)?)(?:[/?#][^@]*)?", re.I | re.A)


def host_of(url: str) -> str:
    """Its scheme, host and port: anything else may be a credential. A URL that isn't plainly one is not told at all."""
    found = _PLAIN.fullmatch(url)
    return found.group(1) + found.group(2) if found else "the configured URL"


def yaml_where(e: Exception) -> str:
    """Where a YAML error is, without the line itself: a value that stands there may be a secret."""
    mark = getattr(e, "problem_mark", None)
    return f": line {mark.line + 1}, column {mark.column + 1}" if mark else ""

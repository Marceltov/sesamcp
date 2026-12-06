"""Field names the config takes out of the app's answers: wherever they stand in a JSON answer, error answers
included, before a tool, a refusal or the upload route reads it. A removed field is gone; a masked text keeps
its first and last few characters and the rest becomes `*` (all of it when it is that short). A masked field
that holds no text (a number, an object) is removed; null stays null.
"""

import json
from collections.abc import Collection, Mapping

import httpx2

from sesamcp.tools.files import _in_route, _in_tool, _is_text


def masked(text: str, first: int, last: int) -> str:
    """The text with all but its first and last characters starred; a text too short for both is starred whole."""
    if len(text) <= first + last:
        return "*" * len(text)
    return text[:first] + "*" * (len(text) - first - last) + text[len(text) - last :]


def redacted(value, remove: Collection[str], mask: Mapping[str, tuple[int, int]]):
    """A JSON value with the `remove` keys gone and the `mask` keys' strings masked, at every depth."""
    if isinstance(value, list):
        return [redacted(v, remove, mask) for v in value]
    if not isinstance(value, dict):
        return value
    out = {}
    for key, v in value.items():
        if key in remove:
            continue
        if key in mask:
            if v is None or isinstance(v, str):
                out[key] = v if v is None else masked(v, *mask[key])
            continue
        out[key] = redacted(v, remove, mask)
    return out


def redact_hook(remove: Collection[str], mask: Mapping[str, tuple[int, int]]):
    """An httpx2 response hook, after tools.files.file_hook (which has read the answer, up to its limit)."""
    remove, mask = frozenset(remove), dict(mask)

    async def redact(response: httpx2.Response) -> None:
        if not (_in_tool.get() or _in_route.get()):
            return
        if not _is_text(response.headers.get("content-type", "").split(";", 1)[0].strip().lower()):
            return
        await response.aread()
        try:
            body = json.loads(response.content)
        except ValueError:
            return
        if isinstance(body, (dict, list)) and (clean := redacted(body, remove, mask)) != body:
            response._content = json.dumps(clean, ensure_ascii=False, separators=(",", ":")).encode()  # noqa: SLF001 - httpx has no public setter for a response's body

    return redact

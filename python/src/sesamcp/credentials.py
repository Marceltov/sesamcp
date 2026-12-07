"""`{name}` placeholders in the config file's requests and headers, filled per login or per request.

`{{` and `}}` are literal braces. In a JSON body, a string that renders empty drops its key, so an optional
form field left blank is not sent at all.
"""

import base64
import contextlib
import re
import string
from collections.abc import Mapping
from typing import Any

_FORMATTER = string.Formatter()

# The functions a `vars:` entry may use: {"name": {"<function>": "<template>"}}.
VAR_FUNCTIONS = {"base64": lambda s: base64.b64encode(s.encode()).decode()}


def placeholders(value: Any) -> set[str]:
    """Every placeholder name in a string, or in the strings of a mapping or list, recursively."""
    if isinstance(value, str):
        return {name for _, name, _, _ in _FORMATTER.parse(value) if name is not None}
    if isinstance(value, Mapping):
        return set().union(*(placeholders(v) for v in value.values())) if value else set()
    if isinstance(value, list):
        return set().union(*(placeholders(v) for v in value)) if value else set()
    return set()


def render(value: str, variables: Mapping[str, str]) -> str:
    """Fill the placeholders. A missing name raises KeyError; no format specs or attribute access."""
    out = []
    for literal, name, spec, conversion in _FORMATTER.parse(value):
        out.append(literal)
        if name is None:
            continue
        if spec or conversion or not name.isidentifier():
            raise ValueError(f"only plain {{name}} placeholders are allowed, got {{{name}}}")
        out.append(str(variables[name]))
    return "".join(out)


def render_json(value: Any, variables: Mapping[str, str]) -> Any:
    """Fill the placeholders in every string of a JSON value; a key whose value comes out empty is left out."""
    if isinstance(value, str):
        return render(value, variables)
    if isinstance(value, Mapping):
        rendered = {k: render_json(v, variables) for k, v in value.items()}
        return {k: v for k, v in rendered.items() if v != ""}
    if isinstance(value, list):
        return [render_json(v, variables) for v in value]
    return value


def pick(data: Any, path: str) -> Any:
    """The value at a dotted path, e.g. `data.0.token`: names into objects, numbers into lists. KeyError
    when it isn't there."""
    for part in path.split("."):
        if isinstance(data, Mapping) and part in data:
            data = data[part]
        elif isinstance(data, list) and part.isdecimal() and int(part) < len(data):
            data = data[int(part)]
        else:
            raise KeyError(path)
    return data


class Ambiguous(KeyError):
    """A take path's selector matched more than one entry of the list."""


# A part of a take path that picks one entry of a list: `data[company.id="x"]`, the name before it optional.
_SELECTOR = re.compile(r'([^\[\]"]*)\[([^\[\]"=]+)="([^"]+)"\]')
_NO_PATH = 'is no path: a list entry is picked with name[field="value"]'


def _parts(path: str) -> list[str]:
    """The path split at the dots that stand outside a selector's brackets and quotes."""
    parts, part, bracket, quote = [], "", False, False
    for c in path:
        if c == "." and not bracket:
            parts.append(part)
            part = ""
            continue
        if bracket and c == '"':
            quote = not quote
        elif c == "[" and not quote:
            bracket = True
        elif c == "]" and not quote:
            bracket = False
        part += c
    parts.append(part)
    return parts


def take_path(path: str) -> list[tuple[str, tuple[str, str] | None]]:
    """A take path's parts: each a name, and the field and value its selector picks a list entry by.
    ValueError for a selector that isn't `name[field="value"]` with a value."""
    out: list[tuple[str, tuple[str, str] | None]] = []
    for part in _parts(path):
        if not any(c in part for c in '[]"'):
            out.append((part, None))
        elif m := _SELECTOR.fullmatch(part):
            out.append((m[1], (m[2], m[3])))
        else:
            raise ValueError(f"{path!r} {_NO_PATH}")
    return out


def _text(value: Any) -> str | None:
    """A value as a selector compares it: a text, or a whole number."""
    if isinstance(value, str):
        return value
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    return None


def _matching(data: Any, field: str, value: str) -> list:
    """The entries of a list whose field is the value; none when data is no list."""
    found = []
    for entry in data if isinstance(data, list) else []:
        with contextlib.suppress(KeyError):
            if _text(pick(entry, field)) == value:
                found.append(entry)
    return found


def take(data: Any, path: str) -> Any:
    """The value at a take path: a dotted path as `pick` follows it, where `name[field="value"]` is the one entry of
    the list at `name` whose `field` (a dotted path in the entry) is that text or number. KeyError when it isn't
    there or no entry matches; Ambiguous when more than one does."""
    for name, select in take_path(path):
        if name or select is None:
            try:
                data = pick(data, name)
            except KeyError:
                raise KeyError(path) from None
        if select is None:
            continue
        found = _matching(data, *select)
        if len(found) > 1:
            raise Ambiguous(path)
        if not found:
            raise KeyError(path)
        data = found[0]
    return data


def compute_vars(defs: Mapping[str, Mapping[str, str]], variables: Mapping[str, str]) -> dict[str, str]:
    """The derived variables, e.g. {"basic": {"base64": "{user}:{token}"}}, added to `variables`."""
    out = dict(variables)
    for name, definition in defs.items():
        ((function, template),) = definition.items()
        out[name] = VAR_FUNCTIONS[function](render(template, out))
    return out


def headers_for(service, grant: dict) -> list[tuple[bytes, bytes]]:
    """The headers every request to the app carries for this grant: `upstream_headers` with `vars` derived."""
    variables = compute_vars(service.vars, grant)
    return [(name.lower().encode("latin-1"), render(value, variables).encode("latin-1")) for name, value in service.upstream_headers.items()]

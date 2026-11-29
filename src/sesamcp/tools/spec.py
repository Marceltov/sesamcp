"""Where the OpenAPI spec comes from: the app's own URL, a file, or the app's version filled into a template.

An explicit `url` or `file` that doesn't work is an error. The version route falls back to a `bundled`
file with a warning, since a snapshot of an older release is better than no tools.
"""

import json
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import httpx2
import yaml


class SpecError(RuntimeError):
    pass


@dataclass(frozen=True)
class SpecSource:
    url: str | None = None
    file: Path | None = None
    version_url: str | None = None
    version_field: str = "version"
    template: str | None = None  # "{version}" is replaced, e.g. a release's openapi.json
    bundled: Path | None = None
    wait: float = 60  # seconds the app may take to come up (5xx and connection errors are retried)
    headers: tuple[tuple[str, str], ...] = ()  # e.g. a token when the spec route needs one


def parse_spec(text: str, origin: str) -> dict:
    """An OpenAPI document, JSON or YAML."""
    if not text.strip():
        raise SpecError(f"OpenAPI spec from {origin} is empty.")
    try:
        spec = json.loads(text)
    except ValueError:
        try:
            spec = yaml.safe_load(text)
        except yaml.YAMLError as e:
            raise SpecError(f"OpenAPI spec from {origin} is neither JSON nor YAML: {e}") from e
    if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict):
        raise SpecError(f"OpenAPI spec from {origin} is not a valid OpenAPI document.")
    return spec


def load_spec(path: Path) -> dict:
    if not path.exists():
        raise SpecError(f"OpenAPI spec not found at {path}.")
    return parse_spec(path.read_text(), str(path))


def fetch(url: str, wait: float, *, transport=None, headers=(), sleep: Callable[[float], None] = time.sleep):
    """GET `url`, retrying connection errors and 5xx answers for up to `wait` seconds (the app and this
    server start together); any other error answer won't fix itself and fails at once."""
    deadline = time.monotonic() + wait
    with httpx2.Client(transport=transport, timeout=30, follow_redirects=True, headers=dict(headers)) as client:
        while True:
            try:
                response = client.get(url)
                if response.status_code < 500:
                    if response.is_error:
                        raise SpecError(f"{url} answered HTTP {response.status_code}.")
                    return response
                problem = f"HTTP {response.status_code}"
            except httpx2.HTTPError as e:
                problem = str(e) or e.__class__.__name__
            if time.monotonic() >= deadline:
                raise SpecError(f"{url} not reachable after {wait:g}s ({problem}).")
            sleep(2)


def _release_url(source: SpecSource, get) -> str:
    try:
        version = get(source.version_url, source.wait).json()[source.version_field]
    except (ValueError, KeyError, TypeError) as e:
        raise SpecError(f"{source.version_url} did not name a {source.version_field!r}.") from e
    return source.template.format(version=str(version).removeprefix("v"))


def resolve_spec(source: SpecSource, *, transport=None, sleep: Callable[[float], None] = time.sleep
                 ) -> tuple[dict, str]:
    """The spec and where it came from."""
    get = lambda url, wait: fetch(url, wait, transport=transport, headers=source.headers, sleep=sleep)  # noqa: E731
    if source.file:
        return load_spec(Path(source.file)), str(source.file)
    if source.url or (source.version_url and source.template):
        try:
            url = source.url or _release_url(source, get)
            return parse_spec(get(url, source.wait if source.url else 0).text, url), url
        except SpecError as e:
            if not source.bundled:
                raise
            print(f"Could not download the OpenAPI spec: {e} Falling back to the bundled {source.bundled.name}, "
                  "which may not match the running version.", file=sys.stderr)
    if source.bundled:
        return load_spec(Path(source.bundled)), f"{Path(source.bundled).name} (bundled)"
    raise SpecError("no OpenAPI spec source: set url, file, version_url with template, or bundled")

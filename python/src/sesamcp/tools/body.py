"""Body fields the spec doesn't declare still reach the app.

Specs leave fields out, and FastMCP's request director drops every argument it doesn't know, so the call
succeeds and silently changes nothing. Here what is left over becomes part of the JSON body, and only of
the body: an undeclared name can never become a header, a query value or part of the path. An operation
without an object as its JSON body has no place for it, so the call is refused, naming the field.
"""

import json

import httpx2
from fastmcp.exceptions import ToolError
from fastmcp.server.providers.openapi import OpenAPITool


def _empty(value) -> bool:
    if isinstance(value, dict):
        return all(_empty(v) for v in value.values())
    if isinstance(value, (list, tuple)):
        return not value or any(_empty(v) for v in value)
    return value == ""


def refuse_empty_path(route, arguments) -> None:
    """An empty value would address another resource: DELETE /pets/{id} would become DELETE /pets/."""
    places = getattr(route, "parameter_map", None) or {}
    for name, value in arguments.items():
        if (places.get(name) or {}).get("location") == "path" and _empty(value):
            raise ToolError(f"Path parameter '{name}' cannot be empty")


def _object_body(route) -> bool:
    body = route.request_body
    content_type, schema = next(iter((body.content_schema or {}).items()), ("", None)) if body else ("", None)
    # the director sends the first type listed; only a JSON body can take another field
    if content_type.split(";")[0].strip().lower() != "application/json" or not isinstance(schema, dict):
        return False
    if ref := schema.get("$ref"):
        schema = (route.request_schemas or {}).get(ref.rsplit("/", 1)[-1], {})
    return schema.get("type") == "object" or "properties" in schema


class _PassingDirector:
    """FastMCP's request director, with the arguments it would drop merged into the JSON body."""

    def __init__(self, inner, declared: set[str]):
        self.inner, self.declared = inner, declared

    def build(self, route, arguments, base_url="http://localhost"):
        refuse_empty_path(route, arguments)
        extra = {k: v for k, v in arguments.items() if k not in self.declared}
        request = self.inner.build(route, {k: v for k, v in arguments.items() if k in self.declared}, base_url)
        if not extra:
            return request
        body = {**(json.loads(request.content) if request.content else {}), **extra}
        headers = [(k, v) for k, v in request.headers.multi_items() if k.lower() not in ("content-length", "content-type", "transfer-encoding")]
        return httpx2.Request(request.method, request.url, headers=headers, json=body)


class _Refusing(_PassingDirector):
    def build(self, route, arguments, base_url="http://localhost"):
        refuse_empty_path(route, arguments)
        if extra := sorted(set(arguments) - self.declared):
            raise ToolError(
                f"{route.method.upper()} {route.path} takes no {', '.join(extra)}: the operation has no JSON body for a field its spec does not declare."
            )
        return self.inner.build(route, arguments, base_url)


def pass_undeclared(route, tool) -> None:
    """Let a generated tool pass fields its spec doesn't declare into an object body, and refuse them where there is none."""
    if not isinstance(tool, OpenAPITool):
        return
    declared = set(tool.parameters.get("properties", {}))
    if _object_body(route):
        tool.parameters = {**tool.parameters, "additionalProperties": True}
        tool._director = _PassingDirector(tool._director, declared)  # noqa: SLF001 - fastmcp's OpenAPITool has no public way to wrap its request director
    else:
        tool._director = _Refusing(tool._director, declared)  # noqa: SLF001 - fastmcp's OpenAPITool has no public way to wrap its request director

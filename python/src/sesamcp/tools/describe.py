"""How a generated tool reads: the endpoint first, a hand-written guide or the spec's text, and hints."""

from collections.abc import Collection, Mapping

from fastmcp.server.providers.openapi import OpenAPITool
from mcp.types import ToolAnnotations

CURSOR_NOTE = "Paginated: pass the result's `nextCursor` as `cursor` for the next page; null means there is no more."
DELETE_NOTE = "Deletes permanently; this cannot be undone."


def tool_annotations(method: str, name: str, *, not_destructive: Collection[str] = (),
                     read_only: Collection[str] = (), destructive: Collection[str] = (),
                     open_world: Collection[str] = ()) -> ToolAnnotations:
    """GET reads. DELETE is destructive and idempotent, and so is PUT (it replaces), unless `not_destructive`
    lists it (a DELETE that only detaches, a PUT that only adds).
    PATCH is an idempotent edit. POST creates. The sets name the operations the method gets wrong
    (a POST search reads, a POST action destroys) and the ones that reach beyond the app."""
    method = method.upper()
    reads = method == "GET" or name in read_only
    return ToolAnnotations(
        read_only_hint=reads,
        destructive_hint=not reads and (name in destructive
                                       or (method in ("DELETE", "PUT") and name not in not_destructive)),
        idempotent_hint=reads or method in ("DELETE", "PUT", "PATCH"),
        open_world_hint=name in open_world)


def tool_description(route, name: str, spec_text: str, guides: Mapping[str, str],
                     *, not_destructive: Collection[str] = ()) -> str:
    """The endpoint, then a guide where there is one, else the spec's text; a DELETE says it is final."""
    method = route.method.upper()
    parts = [f"{method} {route.path}"]
    if name in guides:
        parts.append(guides[name].strip())
    else:
        if spec_text:
            parts.append(spec_text)
        if any(p.name == "cursor" for p in route.parameters):
            parts.append(CURSOR_NOTE)
    if method == "DELETE" and name not in not_destructive and "cannot be undone" not in parts[-1].lower():
        parts.append(DELETE_NOTE)
    return "\n\n".join(parts)


def describer(guides: Mapping[str, str] = {}, **annotation_sets: Collection[str]):
    """FastMCP's mcp_component_fn: description, annotations, and no output schema (with
    validate_output=False FastMCP reduces it to "any object", wrong for a 204, and clients that check a
    result against it reject a call that succeeded)."""
    def describe(route, component) -> None:
        if not isinstance(component, OpenAPITool):
            return
        # The config names operations as the spec does; the tool's name is made from that.
        name, own = component.name, getattr(route, "operation_id", None) or component.name
        sets = {k: {name} if own in names or name in names else () for k, names in annotation_sets.items()}
        guide = {name: guides[own]} if own in guides else guides
        component.description = tool_description(route, name, (component.description or "").strip(), guide,
                                                  not_destructive=sets.get("not_destructive", ()))
        component.annotations = tool_annotations(route.method, name, **sets)
        component.output_schema = None
    return describe

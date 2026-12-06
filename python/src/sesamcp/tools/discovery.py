"""Discovery mode (ADR 0008): for a large spec, the client lists a few tools instead of every operation.

`search_tools` names the toolsets and finds tools with their descriptions, annotations and input schemas;
`call_read`, `call_write` and `call_destructive` call one by name, each only an operation of its kind, so the
hints a client asks by are those of the operation it reaches. A call runs the generated tool itself, so
headers, credential, files, refusals, uploads and limits are those of a direct call. The operations
`openapi.direct` names are also listed as tools of their own.
"""

import json
import re
from collections.abc import Collection
from typing import Annotated, Any

from fastmcp.exceptions import ToolError
from fastmcp.tools import Tool, ToolResult
from mcp.types import TextContent, ToolAnnotations
from pydantic import Field

from sesamcp.tools.select import toolset_of

SEARCH, READ, WRITE, DESTROY = "search_tools", "call_read", "call_write", "call_destructive"
NAMES = (SEARCH, READ, WRITE, DESTROY)
# The same texts as typescript/src/service/discovery.ts.
SEARCH_TEXT = (
    "Finds this server's tools by words of their names and descriptions, in every toolset or in one. Each comes "
    "with its description, annotations (readOnlyHint, destructiveHint, idempotentHint, openWorldHint), input "
    "schema, and `call`: the tool that calls it (call_read, call_write or call_destructive). Without a query, "
    "every tool of the toolset; without a query and a toolset, the toolsets with their tools' names."
)
CALL_TEXT = (
    "Calls a tool {what}, by its name from search_tools, with the arguments its input schema describes. Other "
    "tools are refused: search_tools says which call tool each takes."
)
WHAT = {READ: "that only reads", WRITE: "that changes something but destroys nothing", DESTROY: "that destroys or replaces something, or can't be taken back"}
QUERY = "Words of the tool's name or description; empty for every tool."
TOOLSET = "Only tools of this toolset."
LIMIT = "How many tools at most."
NAME = "The tool's name, from search_tools."
ARGUMENTS = "The tool's arguments, as its input schema describes."


class Entry:
    """A tool as search_tools finds it: its name, its toolset, and which call tool runs it."""

    def __init__(self, tool, path: str, prefix: str, direct: bool = False):
        """The toolset comes from the operation's path after `prefix`; `direct` tools stay tools of their own."""
        self.tool, self.name, self.toolset, self.direct = tool, tool.name, toolset_of(path, prefix), direct
        hints = tool.annotations
        self.call = DESTROY if hints.destructive_hint else READ if hints.read_only_hint else WRITE

    def found(self) -> dict:
        """What search_tools shows of the tool: name, toolset, description, annotations, input schema and its call tool."""
        hints = self.tool.annotations.model_dump(by_alias=True, exclude_none=True)
        return {
            "name": self.name,
            "toolset": self.toolset,
            "description": self.tool.description or "",
            "annotations": hints,
            "inputSchema": self.tool.parameters,
            "call": self.call,
            "direct": self.direct,
        }


def words(text: str) -> list[str]:
    """The lowercase words and numbers of a text, as search_tools matches them."""
    return re.findall(r"[a-z0-9]+", text.lower())


def search(entries: list[Entry], query: str, toolset: str | None, limit: int) -> dict:
    """Two points for a word in the name, one for a word in the description; best first, then by name."""
    pool = [e for e in entries if toolset is None or e.toolset == toolset.lower()]
    wanted = words(query)
    scored = []
    for e in pool:
        name, text = e.name.lower(), (e.tool.description or "").lower()
        score = sum(2 * (w in name) + (w in text) for w in wanted)
        if score or not wanted:
            scored.append((-score, e.name, e))
    scored.sort(key=lambda s: s[:2])
    return {"tools": [e.found() for *_, e in scored[:limit]], "more": max(0, len(scored) - limit)}


def _answer(result: dict) -> ToolResult:
    return ToolResult(content=[TextContent(type="text", text=json.dumps(result))], structured_content=result)


def _hints(call: str, entries: list[Entry]) -> ToolAnnotations:
    return ToolAnnotations(
        read_only_hint=call == READ,
        destructive_hint=call == DESTROY,
        idempotent_hint=call == READ,
        open_world_hint=any(e.tool.annotations.open_world_hint for e in entries if e.call == call),
    )


def add_discovery(mcp, generated: list[tuple[Any, str, str | None]], prefix: str, direct: Collection[str] = ()) -> None:
    """`generated` is every generated tool with its operation's path and operationId; `direct` names the operations
    (by operationId or tool name) that are also listed as tools of their own."""
    entries = [Entry(tool, path, prefix, tool.name in direct or own in direct) for tool, path, own in generated]
    by_name = {e.name: e for e in entries}
    if clash := sorted(e.name for e in entries if e.direct and e.name in NAMES):
        raise ValueError(f"openapi.direct: the operation {', '.join(clash)} has the name of a discovery tool")
    mcp.disable(names={e.name for e in entries if not e.direct}, components={"tool"})
    toolsets = sorted({e.toolset for e in entries})

    async def search_tools(
        query: Annotated[str, Field(description=QUERY)] = "",
        toolset: Annotated[str | None, Field(description=TOOLSET)] = None,
        limit: Annotated[int, Field(ge=1, le=50, description=LIMIT)] = 10,
    ) -> ToolResult:
        if toolset is not None and toolset.lower() not in toolsets:
            raise ToolError(f"No toolset {toolset!r}: there are {', '.join(toolsets)}.")
        if not words(query) and toolset is None:
            return _answer({"toolsets": [{"name": t, "tools": sorted(e.name for e in entries if e.toolset == t)} for t in toolsets]})
        return _answer(search(entries, query, toolset, limit))

    async def call(how: str, name: str, arguments: dict | None) -> ToolResult:
        entry = by_name.get(name)
        if entry is None:
            raise ToolError(f"No tool {name!r}: search_tools finds them.")
        if entry.call != how:
            raise ToolError(f"{name} is a tool {WHAT[entry.call]}: call it with {entry.call}.")
        result = await entry.tool._run(arguments or {})  # noqa: SLF001 - the server's own entry point, so the tool runs as if called directly
        return entry.tool._apply_result_transforms(result)  # noqa: SLF001 - the server's own result transforms, as on a direct call

    def caller(how: str):
        async def call_one(
            name: Annotated[str, Field(description=NAME)], arguments: Annotated[dict[str, Any] | None, Field(description=ARGUMENTS)] = None
        ) -> ToolResult:
            return await call(how, name, arguments)

        call_one.__name__ = how
        return call_one

    found = ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False)
    mcp.add_tool(Tool.from_function(search_tools, description=SEARCH_TEXT, output_schema=None, annotations=found))
    for how in (READ, WRITE, DESTROY):
        if any(e.call == how for e in entries):
            mcp.add_tool(
                Tool.from_function(caller(how), name=how, description=CALL_TEXT.format(what=WHAT[how]), output_schema=None, annotations=_hints(how, entries))
            )

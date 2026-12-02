"""Discovery mode (ADR 0008): for a large spec, the client lists a few tools instead of every operation.

`list_toolsets` names the groups and their tools, `search_tools` finds tools with their descriptions,
annotations and input schemas, and `call_read` / `call_write` call one by name. A call runs the generated
tool itself, so headers, credential, files, refusals, uploads and limits are those of a direct call. An
operation that destroys stays a tool of its own, so a client asks before it as it would without discovery;
reads and writes go through two tools whose hints say which they are.
"""

import json
import re
from typing import Annotated, Any

from fastmcp.exceptions import ToolError
from fastmcp.tools import Tool, ToolResult
from mcp.types import TextContent, ToolAnnotations
from pydantic import Field

from sesamcp.tools.select import toolset_of

LIST, SEARCH, READ, WRITE, DIRECT = "list_toolsets", "search_tools", "call_read", "call_write", "direct"
NAMES = (LIST, SEARCH, READ, WRITE)
# The same texts as typescript/src/service/discovery.ts.
LIST_TEXT = ("The groups this server's tools come in, each with its tools' names. search_tools gives a tool's description, "
             "annotations and input schema, and says how to call it.")
SEARCH_TEXT = ("Finds this server's tools by words of their names and descriptions, in every toolset or in one (list_toolsets). "
               "Each comes with its description, annotations (readOnlyHint, destructiveHint, idempotentHint, openWorldHint), "
               "input schema, and `call`: call_read, call_write, or `direct` for a tool of its own. Without a query, every "
               "tool of the toolset.")
READ_TEXT = "Calls a tool that only reads, by its name from search_tools, with the arguments its input schema describes."
WRITE_TEXT = ("Calls a tool that changes something but destroys nothing, by its name from search_tools, with the arguments "
              "its input schema describes. A tool that destroys is a tool of its own.")
QUERY = "Words of the tool's name or description; empty for every tool."
TOOLSET = "Only tools of this toolset."
LIMIT = "How many tools at most."
NAME = "The tool's name, from search_tools."
ARGUMENTS = "The tool's arguments, as its input schema describes."


class Entry:
    def __init__(self, tool, path: str, prefix: str):
        self.tool, self.name, self.toolset = tool, tool.name, toolset_of(path, prefix)
        hints = tool.annotations
        self.call = DIRECT if hints.destructive_hint else READ if hints.read_only_hint else WRITE

    def found(self) -> dict:
        hints = self.tool.annotations.model_dump(by_alias=True, exclude_none=True)
        return {"name": self.name, "toolset": self.toolset, "description": self.tool.description or "",
                "annotations": hints, "inputSchema": self.tool.parameters, "call": self.call}


def words(text: str) -> list[str]:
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


def _hints(read: bool, entries: list[Entry]) -> ToolAnnotations:
    return ToolAnnotations(read_only_hint=read, destructive_hint=False, idempotent_hint=read,
                           open_world_hint=any(e.tool.annotations.open_world_hint for e in entries))


def add_discovery(mcp, generated: list[tuple[Any, str]], prefix: str) -> None:
    """`generated` is every generated tool with its operation's path."""
    entries = [Entry(tool, path, prefix) for tool, path in generated]
    by_name = {e.name: e for e in entries}
    if clash := sorted(e.name for e in entries if e.call == DIRECT and e.name in NAMES):
        raise ValueError(f"openapi.discovery: the operation {', '.join(clash)} has the name of a discovery tool")
    mcp.disable(names={e.name for e in entries if e.call != DIRECT}, components={"tool"})
    toolsets = sorted({e.toolset for e in entries})

    async def list_toolsets() -> ToolResult:
        return _answer({"toolsets": [{"name": t, "tools": sorted(e.name for e in entries if e.toolset == t)} for t in toolsets]})

    async def search_tools(query: Annotated[str, Field(description=QUERY)] = "",
                           toolset: Annotated[str | None, Field(description=TOOLSET)] = None,
                           limit: Annotated[int, Field(ge=1, le=50, description=LIMIT)] = 10) -> ToolResult:
        if toolset is not None and toolset.lower() not in toolsets:
            raise ToolError(f"No toolset {toolset!r}: there are {', '.join(toolsets)}.")
        return _answer(search(entries, query, toolset, limit))

    async def call(how: str, name: str, arguments: dict | None) -> ToolResult:
        entry = by_name.get(name)
        if entry is None:
            raise ToolError(f"No tool {name!r}: search_tools finds them.")
        if entry.call != how:
            raise ToolError(f"{name} is a tool of its own: call it directly." if entry.call == DIRECT
                            else f"{name} {'only reads' if entry.call == READ else 'changes something'}: call it with {entry.call}.")
        result = await entry.tool._run(arguments or {})
        return entry.tool._apply_result_transforms(result)

    async def call_read(name: Annotated[str, Field(description=NAME)],
                        arguments: Annotated[dict[str, Any] | None, Field(description=ARGUMENTS)] = None) -> ToolResult:
        return await call(READ, name, arguments)

    async def call_write(name: Annotated[str, Field(description=NAME)],
                         arguments: Annotated[dict[str, Any] | None, Field(description=ARGUMENTS)] = None) -> ToolResult:
        return await call(WRITE, name, arguments)

    reading = [e for e in entries if e.call == READ]
    writing = [e for e in entries if e.call == WRITE]
    found = ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False)
    tools = [(list_toolsets, LIST_TEXT, found), (search_tools, SEARCH_TEXT, found)]
    if reading:
        tools.append((call_read, READ_TEXT, _hints(True, reading)))
    if writing:
        tools.append((call_write, WRITE_TEXT, _hints(False, writing)))
    for fn, text, hints in tools:
        mcp.add_tool(Tool.from_function(fn, description=text, output_schema=None, annotations=hints))

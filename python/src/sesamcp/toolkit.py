"""Hand-written tools the way every app has them: they act for a person, every result says what to do now, and a failure shows nothing.

    @add_tool(mcp, output={"text": str}, read_only=True)
    async def echo(who: Who, text: str):
        '''Says the text back.'''
        return {"text": text, "guidance": [...]} if text else refuse("nothing to say")

The function's first parameter is the caller and no tool parameter. `guidance: list[str]` is added to the output schema, and a result
without it is an error. What a tool throws goes to the log; the client reads "internal error".
"""

import functools
import inspect
import json
import logging
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any

from fastmcp import FastMCP
from fastmcp.server.dependencies import get_access_token
from fastmcp.tools import Tool, ToolResult
from mcp.types import TextContent, ToolAnnotations
from pydantic import create_model

log = logging.getLogger("sesamcp")


@dataclass(frozen=True)
class Who:
    """Who a call acts for: the person, the name to show for them, and what records name them by ("<label> via <client>")."""

    person: str
    label: str
    actor: str
    client_id: str


@dataclass(frozen=True)
class Refused:
    """A tool's refusal: the message the client shows, and what the person can do about it."""

    message: str
    guidance: tuple[str, ...] = ()


def refuse(message: str, *, guidance: list[str] | tuple[str, ...] = ()) -> Refused:
    """A tool's no: an error with this message, and what to do so the call succeeds next time."""
    return Refused(message, tuple(guidance))


def caller() -> Who:
    """Who the current call acts for (a server with sign-in and `access=`)."""
    access = get_access_token()
    grant = access.claims.get("grant") if access else None
    if not isinstance(grant, dict) or not grant.get("person"):
        raise RuntimeError("no person behind this call: the server's sign-in needs access=")
    label = grant.get("label") or grant["person"]
    return Who(grant["person"], label, f"{label} via {grant.get('client_name') or access.client_id}", access.client_id)


def _text(value: Any) -> TextContent:
    return TextContent(type="text", text=value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, separators=(",", ":")))


def _answer(name: str, result: Any) -> ToolResult:
    if isinstance(result, Refused):
        if not result.guidance:
            return ToolResult(content=[_text(result.message)], is_error=True)
        guidance = list(result.guidance)
        return ToolResult(
            content=[_text(result.message), _text({"guidance": guidance})], is_error=True, structured_content={"error": result.message, "guidance": guidance}
        )
    lines = result.get("guidance") if isinstance(result, dict) else None
    if not isinstance(lines, list) or not all(isinstance(line, str) for line in lines):
        raise TypeError(f"{name}: a result needs guidance: list[str]")
    return ToolResult(content=[_text(result)], structured_content=result)


def add_tool(mcp: FastMCP, *, output: Mapping[str, Any], name: str | None = None, read_only: bool | None = None, destructive: bool | None = None) -> Callable:
    """Adds the function as a tool of `mcp`. `output` names the result's fields and their types, without guidance."""
    if "guidance" in output:
        raise ValueError("output declares guidance; it is added to every tool")

    def add(fn: Callable[..., Awaitable[Any]]):
        tool_name = name or fn.__name__
        if not inspect.iscoroutinefunction(fn):
            raise TypeError(f"{tool_name}: a tool is an async function")
        signature = inspect.signature(fn, eval_str=True)
        who, *parameters = signature.parameters.values()
        if who.annotation is not Who:
            raise TypeError(f"{tool_name}: the first parameter is the caller (who: Who)")
        fields = {k: (t, ...) for k, t in {**output, "guidance": list[str]}.items()}
        schema = create_model(f"{tool_name}Output", **fields).model_json_schema(mode="serialization")

        @functools.wraps(fn)
        async def run(*args, **kwargs):
            try:
                return _answer(tool_name, await fn(caller(), *args, **kwargs))
            except Exception:
                log.exception("tool %s failed", tool_name)
                return ToolResult(content=[_text("internal error")], is_error=True)

        run.__signature__ = signature.replace(parameters=parameters, return_annotation=inspect.Signature.empty)
        run.__annotations__ = {p.name: p.annotation for p in parameters}
        del run.__wrapped__
        mcp.add_tool(
            Tool.from_function(
                run,
                name=tool_name,
                description=inspect.getdoc(fn),
                output_schema=schema,
                annotations=ToolAnnotations(readOnlyHint=read_only, destructiveHint=destructive),
            )
        )
        return fn

    return add

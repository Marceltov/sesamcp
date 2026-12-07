// Discovery mode (ADR 0008): for a large spec, the client lists a few tools instead of every operation. `search_tools` names the toolsets and
// finds tools with their descriptions, annotations and input schemas; `call_read`, `call_write` and `call_destructive` call one by name, each
// only an operation of its kind, so the hints a client asks by are those of the operation it reaches. A call runs the generated tool's own
// call, so headers, credential, files, refusals, uploads and limits are those of a direct call. The operations `openapi.direct` names are
// also listed as tools of their own.
import type { CallToolResult, Tool } from "@modelcontextprotocol/server";
import { isObject } from "./credentials.js";
import { ToolError } from "./answer.js";
import type { Args } from "./request.js";

/** The tool that finds the operations. */
export const SEARCH = "search_tools";
/** The tool that calls an operation that only reads. */
export const READ = "call_read";
/** The tool that calls an operation that writes, without destroying anything. */
export const WRITE = "call_write";
/** The tool that calls an operation that destroys something. */
export const DESTROY = "call_destructive";
/** The discovery tools' names, which no operation listed as a tool of its own may have. */
export const NAMES = [SEARCH, READ, WRITE, DESTROY];
type Call = typeof READ | typeof WRITE | typeof DESTROY;

// The same texts as python/src/sesamcp/tools/discovery.py.
const SEARCH_TEXT =
  "Finds this server's tools by words of their names and descriptions, in every toolset or in one. Each comes with its description, annotations (readOnlyHint, destructiveHint, idempotentHint, openWorldHint), input schema, and `call`: the tool that calls it (call_read, call_write or call_destructive). Without a query, every tool of the toolset; without a query and a toolset, the toolsets with their tools' names.";
const WHAT: Record<Call, string> = {
  [READ]: "that only reads",
  [WRITE]: "that changes something but destroys nothing",
  [DESTROY]: "that destroys or replaces something, or can't be taken back",
};
const callText = (call: Call) =>
  `Calls a tool ${WHAT[call]}, by its name from search_tools, with the arguments its input schema describes. Other tools are refused: search_tools says which call tool each takes.`;

const CALL_INPUT: Tool["inputSchema"] = {
  type: "object",
  properties: {
    name: { description: "The tool's name, from search_tools.", type: "string" },
    arguments: {
      anyOf: [{ additionalProperties: true, type: "object" }, { type: "null" }],
      default: null,
      description: "The tool's arguments, as its input schema describes.",
    },
  },
  required: ["name"],
  additionalProperties: false,
};

const FINDS = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false };

/** An operation discovery finds: its tool, its toolset, the call tool it is called through, and whether it is a tool of its own as well. */
export type Entry = { name: string; toolset: string; tool: Tool; call: Call; direct: boolean };

/** The call tool for an operation, from its hints: destroying, else read-only, else writing. */
export function callOf(tool: Tool): Call {
  if (tool.annotations?.destructiveHint) {
    return DESTROY;
  }
  return tool.annotations?.readOnlyHint ? READ : WRITE;
}

const found = (e: Entry) => ({
  name: e.name,
  toolset: e.toolset,
  description: e.tool.description ?? "",
  annotations: e.tool.annotations,
  inputSchema: e.tool.inputSchema,
  call: e.call,
  direct: e.direct,
});

const words = (text: string) => text.toLowerCase().match(/[a-z0-9]+/g) ?? [];

/** Two points for a word in the name, one for a word in the description; best first, then by name. */
export function search(entries: Entry[], query: string, toolset: string | null, limit: number) {
  const wanted = words(query);
  const scored = entries
    .filter(e => toolset === null || e.toolset === toolset.toLowerCase())
    .map(e => {
      const name = e.name.toLowerCase();
      const text = (e.tool.description ?? "").toLowerCase();
      return { e, score: wanted.reduce((n, w) => n + 2 * Number(name.includes(w)) + Number(text.includes(w)), 0) };
    })
    .filter(({ score }) => score > 0 || !wanted.length)
    .sort((a, b) => b.score - a.score || Number(a.e.name > b.e.name) - Number(a.e.name < b.e.name));
  return { tools: scored.slice(0, limit).map(({ e }) => found(e)), more: Math.max(0, scored.length - limit) };
}

const answer = (result: Record<string, unknown>): CallToolResult => ({ structuredContent: result, content: [{ type: "text", text: JSON.stringify(result) }] });

/** The discovery tools, and their call: undefined for a tool that isn't one of them. */
export type Discovery = {
  tools: Tool[];
  call: (name: string, args: Args, run: (name: string, args: Args) => Promise<CallToolResult>) => Promise<CallToolResult> | undefined;
};

const unknownOf = (args: Args, known: string[]) => Object.keys(args).find(k => !known.includes(k));

/** search_tools: the toolsets when asked for nothing, else the tools that fit the words best. */
function searchTools(args: Args, entries: Entry[], toolsets: string[]): Promise<CallToolResult> {
  const unknown = unknownOf(args, ["query", "toolset", "limit"]);
  if (unknown !== undefined) {
    throw new ToolError(`${SEARCH} takes no ${unknown}.`);
  }
  const { query = "", toolset = null, limit = 10 } = args;
  if (typeof query !== "string" || !(toolset === null || typeof toolset === "string")) {
    throw new ToolError("query and toolset are texts.");
  }
  if (!Number.isInteger(limit) || (limit as number) < 1 || (limit as number) > 50) {
    throw new ToolError("limit is a whole number from 1 to 50.");
  }
  if (toolset !== null && !toolsets.includes(toolset.toLowerCase())) {
    throw new ToolError(`No toolset '${toolset}': there are ${toolsets.join(", ")}.`);
  }
  if (!words(query).length && toolset === null) {
    const sets = toolsets.map(t => ({
      name: t,
      tools: entries
        .filter(e => e.toolset === t)
        .map(e => e.name)
        .sort(),
    }));
    return Promise.resolve(answer({ toolsets: sets }));
  }
  return Promise.resolve(answer(search(entries, query, toolset, limit as number)));
}

/** search_tools, and a call tool for each kind of call there is: their hints say what the operations behind them may do. */
function toolsFor(entries: Entry[]): Tool[] {
  const hints = (call: Call) => ({
    readOnlyHint: call === READ,
    destructiveHint: call === DESTROY,
    idempotentHint: call === READ,
    openWorldHint: entries.some(e => e.call === call && e.tool.annotations?.openWorldHint === true),
  });
  const calls = ([READ, WRITE, DESTROY] as const).filter(c => entries.some(e => e.call === c));
  return [
    {
      name: SEARCH,
      description: SEARCH_TEXT,
      inputSchema: {
        type: "object",
        properties: {
          query: { default: "", description: "Words of the tool's name or description; empty for every tool.", type: "string" },
          toolset: { anyOf: [{ type: "string" }, { type: "null" }], default: null, description: "Only tools of this toolset." },
          limit: { default: 10, description: "How many tools at most.", maximum: 50, minimum: 1, type: "integer" },
        },
        additionalProperties: false,
      },
      annotations: FINDS,
    },
    ...calls.map(c => ({ name: c, description: callText(c), inputSchema: CALL_INPUT, annotations: hints(c) })),
  ];
}

/** The discovery tools over `entries`; throws when an operation listed as a tool of its own has one of their names. */
export function discovery(entries: Entry[]): Discovery {
  const clash = entries.filter(e => e.direct && NAMES.includes(e.name)).map(e => e.name).sort(); // prettier-ignore
  if (clash.length) {
    throw new Error(`openapi.direct: the operation ${clash.join(", ")} has the name of a discovery tool`);
  }
  const byName = new Map(entries.map(e => [e.name, e]));
  const toolsets = [...new Set(entries.map(e => e.toolset))].sort();
  const tools = toolsFor(entries);
  const listed = new Set(tools.map(t => t.name));

  const call: Discovery["call"] = (name, args, run) => {
    if (!listed.has(name)) {
      return undefined;
    }
    if (name === SEARCH) {
      return searchTools(args, entries, toolsets);
    }
    const unknown = unknownOf(args, ["name", "arguments"]);
    if (unknown !== undefined) {
      throw new ToolError(`${name} takes no ${unknown}.`);
    }
    const { name: wanted, arguments: given = null } = args;
    if (typeof wanted !== "string" || !(given === null || isObject(given))) {
      throw new ToolError("name is a text, arguments an object.");
    }
    const entry = byName.get(wanted);
    if (!entry) {
      throw new ToolError(`No tool '${wanted}': search_tools finds them.`);
    }
    if (entry.call !== name) {
      throw new ToolError(`${wanted} is a tool ${WHAT[entry.call]}: call it with ${entry.call}.`);
    }
    return run(wanted, { ...(given ?? {}) });
  };
  return { tools, call };
}

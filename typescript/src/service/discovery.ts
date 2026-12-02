// Discovery mode (ADR 0008): for a large spec, the client lists a few tools instead of every operation. `list_toolsets` names the groups and
// their tools, `search_tools` finds tools with their descriptions, annotations and input schemas, and `call_read` / `call_write` call one by
// name. A call runs the generated tool's own call, so headers, credential, files, refusals, uploads and limits are those of a direct call. An
// operation that destroys stays a tool of its own, so a client asks before it as it would without discovery; reads and writes go through
// two tools whose hints say which they are.
import type { CallToolResult, Tool } from "@modelcontextprotocol/server";
import { isObject } from "./credentials.js";
import { ToolError } from "./answer.js";
import type { Args } from "./request.js";

export const LIST = "list_toolsets";
export const SEARCH = "search_tools";
export const READ = "call_read";
export const WRITE = "call_write";
const DIRECT = "direct";
export const NAMES = [LIST, SEARCH, READ, WRITE];
type Call = typeof READ | typeof WRITE | typeof DIRECT;

// The same texts as python/src/sesamcp/tools/discovery.py.
const LIST_TEXT =
  "The groups this server's tools come in, each with its tools' names. search_tools gives a tool's description, annotations and input schema, and says how to call it.";
const SEARCH_TEXT =
  "Finds this server's tools by words of their names and descriptions, in every toolset or in one (list_toolsets). Each comes with its description, annotations (readOnlyHint, destructiveHint, idempotentHint, openWorldHint), input schema, and `call`: call_read, call_write, or `direct` for a tool of its own. Without a query, every tool of the toolset.";
const READ_TEXT = "Calls a tool that only reads, by its name from search_tools, with the arguments its input schema describes.";
const WRITE_TEXT =
  "Calls a tool that changes something but destroys nothing, by its name from search_tools, with the arguments its input schema describes. A tool that destroys is a tool of its own.";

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

export type Entry = { name: string; toolset: string; tool: Tool; call: Call };

export const callOf = (tool: Tool): Call => (tool.annotations?.destructiveHint ? DIRECT : tool.annotations?.readOnlyHint ? READ : WRITE);

const found = (e: Entry) => ({
  name: e.name,
  toolset: e.toolset,
  description: e.tool.description ?? "",
  annotations: e.tool.annotations,
  inputSchema: e.tool.inputSchema,
  call: e.call,
});

const words = (text: string) => text.toLowerCase().match(/[a-z0-9]+/g) ?? [];

/** Two points for a word in the name, one for a word in the description; best first, then by name. */
export function search(entries: Entry[], query: string, toolset: string | null, limit: number) {
  const wanted = words(query);
  const scored = entries
    .filter((e) => toolset === null || e.toolset === toolset.toLowerCase())
    .map((e) => {
      const name = e.name.toLowerCase();
      const text = (e.tool.description ?? "").toLowerCase();
      return { e, score: wanted.reduce((n, w) => n + (name.includes(w) ? 2 : 0) + (text.includes(w) ? 1 : 0), 0) };
    })
    .filter(({ score }) => score > 0 || !wanted.length)
    .sort((a, b) => b.score - a.score || (a.e.name < b.e.name ? -1 : a.e.name > b.e.name ? 1 : 0));
  return { tools: scored.slice(0, limit).map(({ e }) => found(e)), more: Math.max(0, scored.length - limit) };
}

const answer = (result: Record<string, unknown>): CallToolResult => ({ structuredContent: result, content: [{ type: "text", text: JSON.stringify(result) }] });

export type Discovery = {
  tools: Tool[];
  call: (name: string, args: Args, run: (name: string, args: Args) => Promise<CallToolResult>) => Promise<CallToolResult> | undefined;
};

/** The discovery tools over `entries`; throws when an operation that stays a tool of its own has one of their names. */
export function discovery(entries: Entry[]): Discovery {
  const clash = entries.filter((e) => e.call === DIRECT && NAMES.includes(e.name)).map((e) => e.name).sort(); // prettier-ignore
  if (clash.length) throw new Error(`openapi.discovery: the operation ${clash.join(", ")} has the name of a discovery tool`);
  const byName = new Map(entries.map((e) => [e.name, e]));
  const toolsets = [...new Set(entries.map((e) => e.toolset))].sort();
  const hints = (read: boolean, call: Call) => ({
    readOnlyHint: read,
    destructiveHint: false,
    idempotentHint: read,
    openWorldHint: entries.some((e) => e.call === call && e.tool.annotations?.openWorldHint === true),
  });
  const tools: Tool[] = [
    { name: LIST, description: LIST_TEXT, inputSchema: { type: "object", properties: {}, additionalProperties: false }, annotations: FINDS },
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
    ...(entries.some((e) => e.call === READ) ? [{ name: READ, description: READ_TEXT, inputSchema: CALL_INPUT, annotations: hints(true, READ) }] : []),
    ...(entries.some((e) => e.call === WRITE) ? [{ name: WRITE, description: WRITE_TEXT, inputSchema: CALL_INPUT, annotations: hints(false, WRITE) }] : []),
  ];
  const listed = new Set(tools.map((t) => t.name));

  const unknownOf = (args: Args, known: string[]) => Object.keys(args).find((k) => !known.includes(k));
  const call: Discovery["call"] = (name, args, run) => {
    if (!listed.has(name)) return undefined;
    if (name === LIST) {
      const unknown = unknownOf(args, []);
      if (unknown !== undefined) throw new ToolError(`${LIST} takes no ${unknown}.`);
      return Promise.resolve(answer({ toolsets: toolsets.map((t) => ({ name: t, tools: entries.filter((e) => e.toolset === t).map((e) => e.name).sort() })) })); // prettier-ignore
    }
    if (name === SEARCH) {
      const unknown = unknownOf(args, ["query", "toolset", "limit"]);
      if (unknown !== undefined) throw new ToolError(`${SEARCH} takes no ${unknown}.`);
      const { query = "", toolset = null, limit = 10 } = args;
      if (typeof query !== "string" || !(toolset === null || typeof toolset === "string")) throw new ToolError("query and toolset are texts.");
      if (!Number.isInteger(limit) || (limit as number) < 1 || (limit as number) > 50) throw new ToolError("limit is a whole number from 1 to 50.");
      if (toolset !== null && !toolsets.includes(toolset.toLowerCase())) throw new ToolError(`No toolset '${toolset}': there are ${toolsets.join(", ")}.`);
      return Promise.resolve(answer(search(entries, query, toolset, limit as number)));
    }
    const unknown = unknownOf(args, ["name", "arguments"]);
    if (unknown !== undefined) throw new ToolError(`${name} takes no ${unknown}.`);
    const { name: wanted, arguments: given = null } = args;
    if (typeof wanted !== "string" || !(given === null || isObject(given))) throw new ToolError("name is a text, arguments an object.");
    const entry = byName.get(wanted);
    if (!entry) throw new ToolError(`No tool '${wanted}': search_tools finds them.`);
    if (entry.call !== name)
      throw new ToolError(
        entry.call === DIRECT
          ? `${wanted} is a tool of its own: call it directly.`
          : `${wanted} ${entry.call === READ ? "only reads" : "changes something"}: call it with ${entry.call}.`,
      );
    return run(wanted, { ...(given ?? {}) });
  };
  return { tools, call };
}

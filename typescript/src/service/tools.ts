// The MCP server whose tools are generated from the app's OpenAPI spec, each call made with the signed-in person's own credential and
// nothing else the client sent.
import { createMcpHandler, Server, type CallToolResult, type Tool } from "@modelcontextprotocol/server";
import { has, headersFor, type Vars } from "./credentials.js";
import { refuse, result, ToolError, type App } from "./answer.js";
import type { Env, Service } from "./config.js";
import type { Grant, Log } from "./login.js";
import { namer, operation, type Operation } from "./operation.js";
import { build, takesMore, type Args, type Outgoing } from "./request.js";
import { checkNames, patched, resolveSpec, resolveToolsets, selected, specValues, type Node, type Spec } from "./spec.js";
import { buildUpload, fileOf, formOf, uploadRoute, uploadTool, type Upload } from "./upload.js";
import { version } from "../version.js";

const CURSOR_NOTE = "Paginated: pass the result's `nextCursor` as `cursor` for the next page; null means there is no more.";
const DELETE_NOTE = "Deletes permanently; this cannot be undone.";

export type ToolServer = {
  mcp: (req: Request, grant: Grant) => Promise<Response>;
  upload: (req: Request, grant: Grant) => Promise<Response>;
};

type Generated = { op: Operation; tool: Tool; upload?: Upload };

/** The endpoint, then a guide where there is one, else the spec's text; a DELETE says it is final. */
function description(op: Operation, s: Service): string {
  const o = s.openapi!;
  const parts = [`${op.method} ${op.path}`];
  if (has(o.guides, op.name)) parts.push(o.guides[op.name]!.trim());
  else {
    if (op.text.trim()) parts.push(op.text.trim());
    if (Object.values(op.places).some((p) => p.in !== "body" && p.name === "cursor")) parts.push(CURSOR_NOTE);
  }
  if (op.method === "DELETE" && !o.not_destructive.includes(op.name) && !/cannot be undone/i.test(parts.at(-1)!)) parts.push(DELETE_NOTE);
  return parts.join("\n\n");
}

/**
 * GET reads. DELETE is destructive and idempotent, and so is PUT (it replaces). PATCH is an idempotent edit. POST creates. The config's
 * sets name the operations the method gets wrong, and the ones that reach beyond the app.
 */
function annotations({ method, name }: Operation, s: Service): Tool["annotations"] {
  const o = s.openapi!;
  const reads = method === "GET" || o.read_only.includes(name);
  const replaces = ["DELETE", "PUT"].includes(method) && !o.not_destructive.includes(name);
  return {
    readOnlyHint: reads,
    destructiveHint: !reads && (o.destructive.includes(name) || replaces),
    idempotentHint: reads || ["DELETE", "PUT", "PATCH"].includes(method),
    openWorldHint: o.open_world.includes(name),
  };
}

function generate(spec: Spec, s: Service, env: Env, log: Log): Generated[] {
  const o = s.openapi!;
  const name = namer();
  return selected(spec, o, resolveToolsets(o.toolsets, env.MCP_TOOLSETS)).map(({ path, method, op: node, item }) => {
    let op = operation(spec, name(method, path, node), method, path, node, item);
    const form = formOf(op);
    const asUpload = form && uploadTool(op, form, o.fetch_hosts.length > 0);
    if (Array.isArray(asUpload)) log(`${op.name} has its own ${asUpload.join(", ")}: it does not become an upload tool`);
    else if (asUpload) op = asUpload;
    const upload = form && asUpload && !Array.isArray(asUpload) ? { op, form } : undefined;
    if (!upload && takesMore(op)) op = { ...op, input: { ...op.input, additionalProperties: true } };
    const tool = { name: op.name, description: description(op, s), inputSchema: op.input, annotations: annotations(op, s) } as Tool;
    return { op, tool, ...(upload ? { upload } : {}) };
  });
}

const icons = (s: Service) => s.icons.map((i) => ({ src: i.src, ...(i.mime_type ? { mimeType: i.mime_type } : {}), ...(i.sizes ? { sizes: i.sizes } : {}) }));

const failed = (text: string): CallToolResult => ({ content: [{ type: "text", text }], isError: true });

/** Loads the spec and generates the tools. Fails with the reason when there is nothing to serve. */
export async function openTools(s: Service, env: Env, log: Log): Promise<ToolServer> {
  const o = s.openapi!;
  const [loaded, origin] = await resolveSpec(o.spec, log);
  let spec = loaded;
  for (const path of o.overlays) spec = patched(spec, path, log);
  const fixed: Vars = Object.fromEntries(Object.entries(o.headers).map(([k, v]) => [k, specValues(v, spec)]));
  checkNames(spec, o, log);
  spec = withoutSent(spec, new Set([...Object.keys(s.upstream_headers), ...Object.keys(fixed), "authorization"].map((h) => h.toLowerCase())));
  const tools = new Map(generate(spec, s, env, log).map((t) => [t.op.name, t]));
  log(`OpenAPI spec: ${origin}, ${tools.size} tools`);

  const base = o.api_url.replace(/\/+$/, "");
  const app: App = { service: s.service_name, prefix: new URL(base).pathname.replace(/\/+$/, ""), hint: s.permission_hint, limit: o.max_file_bytes };
  const send = (grant: Grant) => (r: Outgoing) => {
    const headers = new Headers(fixed);
    for (const [k, v] of [...r.headers, ...Object.entries(headersFor(s, grant))]) headers.set(k, v);
    // redirects are the app's answer: followed, they could take the credential elsewhere
    const { method, url, body } = r;
    return fetch(url, { method, headers, redirect: "manual", signal: AbortSignal.timeout(60_000), ...(body === undefined ? {} : { body }) });
  };

  const call = async ({ op, upload }: Generated, given: Args, grant: Grant): Promise<CallToolResult> => {
    const args = { ...given };
    let request: Outgoing;
    if (upload) {
      const unknown = Object.keys(args).filter((k) => !has(op.places, k) && !["filename", "content_base64", "url"].includes(k));
      if (unknown.length) throw new ToolError(`This upload takes no ${unknown.sort().join(", ")}.`);
      const file = await fileOf(args, o);
      request = buildUpload(op, upload.form, base, args, [file]);
    } else {
      const more = Object.keys(args).filter((k) => !has(op.input.properties, k));
      if (more.length && !takesMore(op))
        throw new ToolError(
          `${op.method} ${op.path} takes no ${more.sort().join(", ")}: the operation has no JSON body for a field its spec does not declare.`,
        );
      const extra = Object.fromEntries(more.map((k) => [k, args[k]]));
      request = build(op, base, Object.fromEntries(Object.entries(args).filter(([k]) => !has(extra, k))), extra);
    }
    let r: Response;
    try {
      r = await send(grant)(request);
    } catch (e) {
      throw new ToolError(`Request error (${(e as Error).name}): ${((e as Error).cause as NodeJS.ErrnoException | undefined)?.code ?? (e as Error).message}`, {
        cause: e,
      });
    }
    await refuse(r, request.method, request.url, app);
    return result(r, op.name, o.max_file_bytes);
  };

  const info = { name: o.name ?? `${s.service_name} MCP`, version, ...(s.icons.length ? { icons: icons(s) } : {}) };
  const options = { capabilities: { tools: {} }, ...(s.instructions ? { instructions: s.instructions } : {}) };
  const server = (grant: Grant) => {
    const mcp = new Server(info, options);
    mcp.setRequestHandler("tools/list", () => ({ tools: [...tools.values()].map((t) => t.tool) }));
    mcp.setRequestHandler("tools/call", async ({ params }) => {
      const found = tools.get(params.name);
      if (!found) return failed(`Unknown tool: '${params.name}'`);
      try {
        return await call(found, params.arguments ?? {}, grant);
      } catch (e) {
        if (e instanceof ToolError) return failed(e.message);
        log(`${params.name}: ${(e as Error).stack}`);
        return failed("internal error");
      }
    });
    return mcp;
  };
  const uploads = new Map([...tools.values()].flatMap((t) => (t.upload ? [[t.op.name, t.upload] as const] : [])));
  return {
    mcp: (req, grant) => createMcpHandler(() => server(grant), { legacy: "stateless" }).fetch(req),
    upload: (req, grant) => uploadRoute(req, uploads, o, app, send(grant)),
  };
}

/** Header parameters this server sends itself are nothing a model fills in. */
function withoutSent(spec: Spec, names: Set<string>): Spec {
  const shared = (spec.components as Node | undefined)?.parameters as Record<string, Node> | undefined;
  const keep = (p: Node) => {
    const param = typeof p.$ref === "string" ? (shared?.[p.$ref.split("/").at(-1)!] ?? p) : p;
    return param.in !== "header" || !names.has(String(param.name ?? "").toLowerCase());
  };
  const trim = (n: unknown): unknown =>
    typeof n === "object" && n !== null && Array.isArray((n as Node).parameters) ? { ...n, parameters: ((n as Node).parameters as Node[]).filter(keep) } : n;
  const paths = Object.entries(spec.paths).map(([path, item]) => [path, Object.fromEntries(Object.entries(trim(item) as Node).map(([k, v]) => [k, trim(v)]))]);
  return { ...spec, paths: Object.fromEntries(paths) as Record<string, Node> };
}

/** A stand-in that reports a startup failure over a live connection instead of dying opaquely. */
export function errorServer(name: string, error: Error): (req: Request) => Promise<Response> {
  const summary = error.message.trim() || error.name;
  const instructions =
    `This ${name} server FAILED TO START and exposes none of its tools.\n\nReason: ${summary}\n\n` +
    "Fix the configuration and restart. Call the `startup_error` tool for the full error.";
  const text = `The ${name} server failed to start, so none of its tools are available.\n\n--- Full error ---\n${error.stack ?? summary}`;
  const tool = { name: "startup_error", description: "Explain why this server failed to start.", inputSchema: { type: "object" as const, properties: {} } };
  const handler = createMcpHandler(
    () => {
      const mcp = new Server({ name: `${name} (startup failed)`, version }, { capabilities: { tools: {} }, instructions });
      mcp.setRequestHandler("tools/list", () => ({ tools: [tool] }));
      mcp.setRequestHandler("tools/call", () => ({ content: [{ type: "text" as const, text }] }));
      return mcp;
    },
    { legacy: "stateless" },
  );
  return (req) => handler.fetch(req);
}

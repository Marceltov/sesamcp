// The MCP server whose tools are generated from the app's OpenAPI spec, each call made with the signed-in person's own credential and
// nothing else the client sent.
import { readFile } from "node:fs/promises";
import { createMcpHandler, Server, type CallToolResult, type Tool } from "@modelcontextprotocol/server";
import { has, headersFor, type Vars } from "./credentials.js";
import { refuse, result, ToolError, type App } from "./answer.js";
import type { Env, OpenApi, Service } from "./config.js";
import { ACCOUNT, type Grant, type Log } from "./login.js";
import { namer, operation, type Operation } from "./operation.js";
import { build, takesMore, type Args, type Outgoing } from "./request.js";
import { checkNames, patched, resolveSpec, resolveToolsets, selected, specValues, toolsetOf, type Node, type Spec } from "./spec.js";
import { callOf, discovery, type Discovery } from "./discovery.js";
import { redactAnswer } from "./redact.js";
import { buildUpload, fileOf, formOf, uploadRoute, uploadTool, type Upload, type UploadFile } from "./upload.js";
import { CREATE_UPLOAD, plainName, uploadGuidance, uploadOwner, type Taken, type Uploads } from "../uploads/index.js";
import { VERSION } from "../version.js";
import { withoutTrailingSlashes } from "./urls.js";

const CURSOR_NOTE = "Paginated: pass the result's `nextCursor` as `cursor` for the next page; null means there is no more.";
const DELETE_NOTE = "Deletes permanently; this cannot be undone.";

/** What the service answers on /mcp and /upload with the tools made from the spec. */
export type ToolServer = {
  /** `who` is the signed-in person, null for a caller with the app's own key. */
  mcp: (req: Request, grant: Grant, who: Signed | null, again?: Again) => Promise<Response>;
  upload: (req: Request, grant: Grant, again?: Again) => Promise<Response>;
};

/** The grant with its credential made again, after the app refused the one in `refused`; null when it can't be. */
export type Again = (refused: Grant) => Promise<Grant | null>;

/** Who is signed in: the person, and the client they signed in through. */
export type Signed = { person: string; clientId: string };

type Generated = { op: Operation; tool: Tool; upload?: Upload };

// The config names operations as the spec does; the tool's name is made from that.
const lists = (names: string[], op: Operation): boolean => names.includes(op.name) || (op.id !== undefined && names.includes(op.id));
function named(texts: Record<string, string>, op: Operation): string | undefined {
  const key = [op.id, op.name].find(k => k !== undefined && has(texts, k));
  return key === undefined ? undefined : texts[key];
}

/** The endpoint, then a guide where there is one, else the spec's text; a DELETE says it is final. */
function description(op: Operation, s: Service): string {
  const o = s.openapi!;
  const parts = [`${op.method} ${op.path}`];
  if (named(o.guides, op)) {
    parts.push(named(o.guides, op)!.trim());
  } else {
    if (op.text.trim()) {
      parts.push(op.text.trim());
    }
    if (Object.values(op.places).some(p => p.in !== "body" && p.name === "cursor")) {
      parts.push(CURSOR_NOTE);
    }
  }
  if (op.method === "DELETE" && !lists(o.not_destructive, op) && !/cannot be undone/i.test(parts.at(-1)!)) {
    parts.push(DELETE_NOTE);
  }
  return parts.join("\n\n");
}

/**
 * GET reads. DELETE is destructive and idempotent, and so is PUT (it replaces). PATCH is an idempotent edit. POST creates. The config's
 * sets name the operations the method gets wrong, and the ones that reach beyond the app.
 */
function annotations(op: Operation, s: Service): Tool["annotations"] {
  const o = s.openapi!;
  const { method } = op;
  const reads = method === "GET" || lists(o.read_only, op);
  const replaces = ["DELETE", "PUT"].includes(method) && !lists(o.not_destructive, op);
  return {
    readOnlyHint: reads,
    destructiveHint: !reads && (lists(o.destructive, op) || replaces),
    idempotentHint: reads || ["DELETE", "PUT", "PATCH"].includes(method),
    openWorldHint: lists(o.open_world, op),
  };
}

function generate(spec: Spec, s: Service, env: Env, log: Log, withId: boolean): Generated[] {
  const o = s.openapi!;
  const name = namer();
  return selected(spec, o, resolveToolsets(o.toolsets, env.MCP_TOOLSETS)).map(({ path, method, op: node, item }) => {
    let op = operation(spec, name(method, path, node), method, path, node, item);
    if (typeof node.operationId === "string") {
      op.id = node.operationId;
    }
    const form = formOf(op);
    const asUpload = form && uploadTool(op, form, o.fetch_hosts.length > 0, withId);
    if (Array.isArray(asUpload)) {
      log(`${op.name} has its own ${asUpload.join(", ")}: it does not become an upload tool`);
    } else if (asUpload) {
      op = asUpload;
    }
    const upload = form && asUpload && !Array.isArray(asUpload) ? { op, form } : undefined;
    if (!upload && takesMore(op)) {
      op = { ...op, input: { ...op.input, additionalProperties: true } };
    }
    const tool = { name: op.name, description: description(op, s), inputSchema: op.input, annotations: annotations(op, s) } as Tool;
    return { op, tool, ...(upload ? { upload } : {}) };
  });
}

/** Whether an upload tool takes create_upload's upload_id: not when the operation has an upload_id of its own. */
const takesId = ({ op, upload }: Pick<Generated, "op" | "upload">) => upload !== undefined && !has(op.places, "upload_id");

const KEY_ONLY = "Uploads by URL need a sign-in. With the app's own key, send the file to POST /upload/<tool> with that key.";

const icons = (s: Service) =>
  s.icons.map(i => {
    const icon: { src: string; mimeType?: string; sizes?: string[] } = { src: i.src };
    if (i.mime_type) {
      icon.mimeType = i.mime_type;
    }
    if (i.sizes) {
      icon.sizes = i.sizes;
    }
    return icon;
  });

const CREATE = {
  name: "create_upload",
  description: CREATE_UPLOAD,
  inputSchema: {
    type: "object",
    properties: {
      filename: { type: "string", description: "The file's name, with its extension." },
      size: {
        anyOf: [{ type: "integer" }, { type: "null" }],
        default: null,
        description: "The file's size in bytes; the upload then takes exactly that many.",
      },
    },
    required: ["filename"],
    additionalProperties: false,
  },
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
} satisfies Tool;

/** Each login is a person of its own here; what it stands for at the app says whose room its files take. */
const ownerOf = (who: Signed, grant: Grant): string =>
  uploadOwner(who, grant[ACCOUNT] ?? JSON.stringify(Object.entries(grant).sort(([a], [b]) => (a < b ? -1 : 1))));

const failed = (text: string): CallToolResult => ({ content: [{ type: "text", text }], isError: true });

/** Loads the spec and generates the tools. Fails with the reason when there is nothing to serve. */
export async function openTools(s: Service, env: Env, log: Log, files: Uploads): Promise<ToolServer> {
  const o = s.openapi!;
  const [loaded, origin] = await resolveSpec(o.spec, log);
  let spec = loaded;
  for (const path of o.overlays) {
    spec = patched(spec, path, log);
  }
  const fixed: Vars = Object.fromEntries(Object.entries(o.headers).map(([k, v]) => [k, specValues(v, spec)]));
  checkNames(spec, o, log);
  spec = withoutSent(spec, new Set([...Object.keys(s.upstream_headers), ...Object.keys(fixed), "authorization"].map(h => h.toLowerCase())));
  let generated = generate(spec, s, env, log, true);
  // create_upload is this server's own, unless the app has an operation of that name; it is only there when something takes its upload_id.
  let urls = generated.some(takesId);
  if (urls && generated.some(t => t.op.name === CREATE.name)) {
    log(`${CREATE.name} is an operation of the app: uploads have no URL of their own`);
    generated = generate(spec, s, env, log, false);
    urls = false;
  }
  const tools = new Map(generated.map(t => [t.op.name, t]));
  // Discovery: every operation is found and called through discovery's tools; those `direct` names are tools of their own as well.
  const own = (t: Generated) => !o.discovery || lists(o.direct, t.op);
  let found: Discovery | undefined;
  if (o.discovery) {
    found = discovery(
      generated.map(t => ({ name: t.op.name, toolset: toolsetOf(t.op.path, o.toolset_prefix), tool: t.tool, call: callOf(t.tool), direct: own(t) })),
    );
  }
  log(`OpenAPI spec: ${origin}, ${tools.size} tools`);
  const served = new ServedTools(s, log, files, { fixed, tools, urls, own, found });
  const uploads = new Map([...tools.values()].flatMap(t => (t.upload ? [[t.op.name, t.upload] as const] : [])));
  return {
    mcp: (req, grant, who, again) => createMcpHandler(() => served.server(grant, who, again), { legacy: "stateless" }).fetch(req),
    upload: (req, grant, again) => uploadRoute(req, uploads, o, served.app, served.send(grant, again)),
  };
}

/** What the spec gave: the tools by name, whether uploads have URLs, which tools are listed, and discovery. */
type Generation = {
  fixed: Vars;
  tools: Map<string, Generated>;
  urls: boolean;
  own: (t: Generated) => boolean;
  found: Discovery | undefined;
};

/** The generated tools, served to each caller with their grant. */
class ServedTools {
  /** What an error tells about the app: its name, where its API lives, the permission hint, the size limit. */
  readonly app: App;
  private readonly o: OpenApi;
  private readonly base: string;
  private readonly info: ConstructorParameters<typeof Server>[0];
  private readonly options: ConstructorParameters<typeof Server>[1];
  private readonly listed: Generated[];

  constructor(
    private readonly s: Service,
    private readonly log: Log,
    private readonly files: Uploads,
    private readonly g: Generation,
  ) {
    this.o = s.openapi!;
    this.base = withoutTrailingSlashes(this.o.api_url);
    this.app = { service: s.service_name, prefix: withoutTrailingSlashes(new URL(this.base).pathname), hint: s.permission_hint, limit: this.o.max_file_bytes };
    this.info = { name: this.o.name ?? `${s.service_name} MCP`, version: VERSION, ...(s.icons.length ? { icons: icons(s) } : {}) };
    this.options = { capabilities: { tools: {} }, ...(s.instructions ? { instructions: s.instructions } : {}) };
    this.listed = [...g.tools.values()].filter(g.own);
  }

  /** Sends a request with the person's credential; a credential the app refuses is made again where the config allows it. */
  send(grant: Grant, again?: Again): (r: Outgoing) => Promise<Response> {
    const once = (r: Outgoing, current: Grant) => {
      const headers = new Headers(this.g.fixed);
      for (const [k, v] of [...r.headers, ...Object.entries(headersFor(this.s, current))]) {
        headers.set(k, v);
      }
      // redirects are the app's answer: followed, they could take the credential elsewhere
      const { method, url, body } = r;
      return fetch(url, { method, headers, redirect: "manual", signal: AbortSignal.timeout(60_000), ...(body === undefined ? {} : { body }) });
    };
    return async (r: Outgoing) => {
      let answer = await once(r, grant);
      // The app refused the credential: made again where the config allows it, and the call sent once more.
      const fresh = answer.status === 401 && again ? await again(grant) : null;
      if (fresh) {
        await answer.body?.cancel();
        answer = await once(r, fresh);
      }
      return redactAnswer(answer, this.o.redact, this.o.max_file_bytes);
    };
  }

  private async call({ op, upload }: Generated, given: Args, grant: Grant, who: Signed | null, again?: Again): Promise<CallToolResult> {
    const args = { ...given };
    const byId = this.g.urls && takesId({ op, upload });
    const id = byId ? args.upload_id : undefined;
    if (id !== undefined && id !== null) {
      if (args.content_base64 != null || args.url != null) {
        throw new ToolError("Give upload_id without content_base64 or url.");
      }
      if (!who) {
        throw new ToolError(KEY_ONLY);
      }
      const taken = await this.files.take(ownerOf(who, grant), [String(id)]);
      if ("error" in taken) {
        throw new ToolError(taken.error);
      }
      let answer: CallToolResult | undefined;
      try {
        answer = await this.run({ op, upload }, args, grant, again, taken);
        return answer;
      } finally {
        await taken.done(answer !== undefined && !answer.isError);
      }
    }
    if (byId) {
      delete args.upload_id;
    }
    return this.run({ op, upload }, args, grant, again);
  }

  private async uploadRequest(op: Operation, upload: Upload, args: Args, taken?: Taken): Promise<Outgoing> {
    const unknown = Object.keys(args).filter(k => !has(op.places, k) && !["filename", "content_base64", "url", ...(taken ? ["upload_id"] : [])].includes(k));
    if (unknown.length) {
      throw new ToolError(`This upload takes no ${unknown.sort().join(", ")}.`);
    }
    let file: UploadFile;
    if (taken) {
      const [sent] = taken.files;
      const name = typeof args.filename === "string" ? plainName(args.filename) : "";
      for (const k of ["filename", "content_base64", "url", "upload_id"]) {
        delete args[k];
      }
      file = [name || sent!.filename, await readFile(sent!.path)];
    } else {
      file = await fileOf(args, this.o);
    }
    return buildUpload(op, upload.form, this.base, args, [file]);
  }

  private request(op: Operation, args: Args): Outgoing {
    const more = Object.keys(args).filter(k => !has(op.input.properties, k));
    if (more.length && !takesMore(op)) {
      throw new ToolError(`${op.method} ${op.path} takes no ${more.sort().join(", ")}: the operation has no JSON body for a field its spec does not declare.`);
    }
    const extra = Object.fromEntries(more.map(k => [k, args[k]]));
    return build(op, this.base, Object.fromEntries(Object.entries(args).filter(([k]) => !has(extra, k))), extra);
  }

  private async run({ op, upload }: Pick<Generated, "op" | "upload">, args: Args, grant: Grant, again?: Again, taken?: Taken): Promise<CallToolResult> {
    const request = upload ? await this.uploadRequest(op, upload, args, taken) : this.request(op, args);
    let r: Response;
    try {
      r = await this.send(grant, again)(request);
    } catch (e) {
      throw new ToolError(`Request error (${(e as Error).name}): ${((e as Error).cause as NodeJS.ErrnoException | undefined)?.code ?? (e as Error).message}`, {
        cause: e,
      });
    }
    await refuse(r, request.method, request.url, this.app);
    return result(r, op.name, this.o.max_file_bytes);
  }

  private async create(args: Args, who: Signed | null, grant: Grant): Promise<CallToolResult> {
    const unknown = Object.keys(args).find(k => !(k in CREATE.inputSchema.properties));
    if (unknown !== undefined) {
      return failed(`${CREATE.name} takes no ${unknown}.`);
    }
    if (!who) {
      return failed(KEY_ONLY);
    }
    const { filename, size } = args;
    if (typeof filename !== "string" || !(size === undefined || size === null || typeof size === "number")) {
      return failed("filename is a text, size a number.");
    }
    const made = await this.files.create(ownerOf(who, grant), { filename, ...(typeof size === "number" ? { size } : {}) });
    if ("error" in made) {
      return failed(made.error);
    }
    const answer = { ...made, guidance: uploadGuidance(made) };
    return { structuredContent: answer, content: [{ type: "text", text: JSON.stringify(answer) }] };
  }

  private async callTool(name: string, args: Args, grant: Grant, who: Signed | null, again?: Again): Promise<CallToolResult> {
    const { tools, own, found } = this.g;
    const tool = tools.get(name);
    try {
      const viaDiscovery = found?.call(name, args, (n, given) => this.call(tools.get(n)!, given, grant, who, again));
      if (viaDiscovery) {
        return await viaDiscovery;
      }
      if (!tool || !own(tool)) {
        return failed(`Unknown tool: '${name}'`);
      }
      return await this.call(tool, args, grant, who, again);
    } catch (e) {
      if (e instanceof ToolError) {
        return failed(e.message);
      }
      this.log(`${name}: ${(e as Error).stack}`);
      return failed("internal error");
    }
  }

  /** One caller's MCP server: create_upload where uploads have URLs, discovery's tools or the operations, each called with `grant`. */
  server(grant: Grant, who: Signed | null, again?: Again): Server {
    const { found, urls } = this.g;
    const mcp = new Server(this.info, this.options);
    mcp.setRequestHandler("tools/list", () => ({ tools: [...(urls ? [CREATE] : []), ...(found?.tools ?? []), ...this.listed.map(t => t.tool)] }));
    mcp.setRequestHandler("tools/call", async ({ params }) => {
      if (urls && params.name === CREATE.name) {
        return this.create(params.arguments ?? {}, who, grant);
      }
      return this.callTool(params.name, params.arguments ?? {}, grant, who, again);
    });
    return mcp;
  }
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
  // Whoever reaches the server may read this: the reason, without credentials and without the stack.
  const summary = error.message.trim() || error.name;
  const instructions = `This ${name} server FAILED TO START and exposes none of its tools.\n\nReason: ${summary}\n\n` + "Fix the configuration and restart.";
  const text = `The ${name} server failed to start, so none of its tools are available.\n\nReason: ${summary}`;
  const tool = { name: "startup_error", description: "Explain why this server failed to start.", inputSchema: { type: "object" as const, properties: {} } };
  const handler = createMcpHandler(
    () => {
      const mcp = new Server({ name: `${name} (startup failed)`, version: VERSION }, { capabilities: { tools: {} }, instructions });
      mcp.setRequestHandler("tools/list", () => ({ tools: [tool] }));
      mcp.setRequestHandler("tools/call", () => ({ content: [{ type: "text" as const, text }] }));
      return mcp;
    },
    { legacy: "stateless" },
  );
  return req => handler.fetch(req);
}

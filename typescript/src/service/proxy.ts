// Transparent, streaming forwarding of /mcp to the upstream MCP server. Only the Authorization header changes: the client's is always
// dropped, and the headers the config's `upstream_headers` render from the grant are added. Bodies, methods, the query string and the
// other headers pass through, and answers stream back as they arrive. One exception is read whole first: with `instructions`, the answer
// to `initialize`, to which they are added.
import { request as httpRequest, type IncomingMessage } from "node:http";
import { request as httpsRequest } from "node:https";
import { Readable } from "node:stream";
import { isObject, type Vars } from "./credentials.js";
import type { Log } from "./login.js";

// RFC 9110 hop-by-hop headers.
const HOP_BY_HOP = ["connection", "keep-alive", "transfer-encoding", "te", "trailer", "upgrade", "proxy-authorization", "proxy-authenticate", "proxy-connection"]; // prettier-ignore

/** Headers named in Connection are hop-by-hop too. */
const listed = (connection: string | null | undefined) => (connection ?? "").split(",").map(v => v.trim().toLowerCase());

function withInstructions(message: unknown, instructions: string): unknown {
  const result = isObject(message) ? message.result : null;
  if (!isObject(message) || !isObject(result) || !("protocolVersion" in result)) {
    return null;
  }
  const own = result.instructions;
  const merged = typeof own === "string" && own.trim() ? `${own}\n\n${instructions}` : instructions;
  return { ...message, result: { ...result, instructions: merged } };
}

function changed(text: string, instructions: string): string | null {
  try {
    const message = withInstructions(JSON.parse(text), instructions);
    return message === null ? null : JSON.stringify(message);
  } catch {
    return null;
  }
}

/** The body with the house rules in its initialize result, plain or as a server-sent event; unchanged when it holds none. */
export function injectInstructions(body: string, contentType: string, instructions: string): string {
  if (!/^text\/event-stream\b/i.test(contentType)) {
    return changed(body, instructions) ?? body;
  }
  return body.replace(/^data:(.*?)(\r?)$/gm, (line, data: string, end: string) => {
    const message = changed(data, instructions);
    return message === null ? line : `data: ${message}${end}`;
  });
}

function isInitialize(body: Buffer): boolean {
  try {
    const message: unknown = JSON.parse(body.toString());
    return isObject(message) && message.method === "initialize";
  } catch {
    return false;
  }
}

const bytes = async (r: IncomingMessage): Promise<Buffer> => Buffer.concat(await r.toArray());

/** Forwards /mcp to the upstream MCP server with the person's credential, and puts the config's instructions into its initialize answer. */
export class Forwarder {
  constructor(
    private readonly upstream: URL,
    private readonly instructions: string | undefined,
    private readonly log: Log,
  ) {}

  /** `again`: the headers with the credential made again, after the upstream refused it (401); null when it can't be. */
  async forward(req: Request, body: Buffer, added: Vars, again?: () => Promise<Vars | null>): Promise<Response> {
    const rewrite = this.instructions !== undefined && isInitialize(body);
    const target = new URL(this.upstream.pathname + new URL(req.url).search, this.upstream);
    const sent = (added: Vars) => {
      const drop = new Set([...HOP_BY_HOP, "host", "authorization", "content-length", ...listed(req.headers.get("connection")), ...Object.keys(added)]);
      const headers = Object.fromEntries([...req.headers].filter(([k]) => !drop.has(k)));
      if (rewrite) {
        headers["accept-encoding"] = "identity";
      }
      return this.send(target, req.method, { ...headers, ...added, ...(body.length ? { "content-length": String(body.length) } : {}) }, body, req.signal);
    };
    let r: IncomingMessage;
    try {
      r = await sent(added);
      const fresh = r.statusCode === 401 && again ? await again() : null;
      if (fresh) {
        r.resume();
        r = await sent(fresh);
      }
    } catch (e) {
      this.log(`the upstream is unreachable: ${(e as NodeJS.ErrnoException).code ?? (e as Error).name}`);
      return Response.json({ error: "upstream unreachable" }, { status: 502 });
    }
    const gone = new Set([...HOP_BY_HOP, ...listed(r.headers.connection)]);
    const out = new Headers();
    for (let i = 0; i < r.rawHeaders.length; i += 2) {
      const name = r.rawHeaders[i]!.toLowerCase();
      if (!gone.has(name)) {
        out.append(name, r.rawHeaders[i + 1]!);
      }
    }
    const status = r.statusCode!;
    if ([204, 205, 304].includes(status)) {
      r.resume();
      return new Response(null, { status, headers: out });
    }
    if (rewrite && !r.headers["content-encoding"]) {
      out.delete("content-length");
      const text = (await bytes(r)).toString();
      return new Response(injectInstructions(text, r.headers["content-type"] ?? "", this.instructions!), { status, headers: out });
    }
    return new Response(Readable.toWeb(r) as ReadableStream, { status, headers: out });
  }

  // No total timeout: event streams and long tool calls stay open as long as the upstream keeps them.
  private send(url: URL, method: string, headers: Vars, body: Buffer, signal: AbortSignal): Promise<IncomingMessage> {
    return new Promise((done, fail) => {
      const req = (url.protocol === "https:" ? httpsRequest : httpRequest)(url, { method, headers, signal }, done);
      req.setTimeout(0);
      const connecting = setTimeout(() => req.destroy(new Error("connect timeout")), 10_000);
      req.on("socket", s => (s.connecting ? s.once("connect", () => clearTimeout(connecting)) : clearTimeout(connecting)));
      req.on("close", () => clearTimeout(connecting));
      req.on("error", fail);
      req.end(body);
    });
  }
}

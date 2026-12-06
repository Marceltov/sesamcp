// The service: what the config file describes, served with its sign-in. Everything about the app (the login page, how a login is checked,
// what is added to each request) comes from the file.
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { join } from "node:path";
import { Uploads } from "../uploads/index.js";
import { readUpTo } from "./answer.js";
import { allowedHosts, type Config, type Env } from "./config.js";
import { headersFor } from "./credentials.js";
import { loginHooks, type Grant, type Log } from "./login.js";
import { PEERS } from "./limit.js";
import { OAuth } from "./oauth.js";
import { Forwarder } from "./proxy.js";
import { Login } from "./signin.js";
import { errorServer, openTools, type ToolServer } from "./tools.js";

export { ConfigError, loadConfig, loadServiceConfig } from "./config.js";
export type { Config, Env, Service } from "./config.js";

/** Answers a request. */
export type Handler = (req: Request) => Promise<Response>;

// What a login, a registration or a token request needs; /mcp, /upload and /uploads have limits of their own.
const MAX_FORM = 16 * 1024;

const json = (status: number, body: object, headers: Record<string, string> = {}) => Response.json(body, { status, headers });
// A request to the MCP server behind: a file in base64 fits, and memory doesn't run out.
const MAX_MCP = 64 * 1024 * 1024;
const methodNotAllowed = () => json(405, { error: "method not allowed" });

/** The service as a fetch-style handler; `dir` keeps auth.sqlite. */
export async function openService(config: Config, dir: string, env: Env, log: Log): Promise<Handler> {
  const { service: s, baseUrl: base } = config;
  let tools: ToolServer | null = null;
  let files: Uploads | null = null;
  if (s.openapi) {
    try {
      files = new Uploads({
        dir: join(dir, "uploads"),
        url: token => `${base}/uploads/${token}`,
        maxBytes: s.openapi.max_upload_bytes,
      });
      tools = await openTools(s, env, log, files);
    } catch (e) {
      log(`sesamcp: ${(e as Error).message}`);
      return broken(errorServer(s.openapi.name ?? `${s.service_name} MCP`, e as Error));
    }
  }
  if (s.login.email) {
    await import("nodemailer").catch(() => {
      throw new Error("login.email needs nodemailer: npm install nodemailer");
    });
  }
  const hooks = loginHooks(s, log, config.secret);
  const oauth = await OAuth.open(config, dir, hooks, log);
  const login = new Login(s, oauth, hooks, log, config.proxyHops);
  const forwarder = s.upstream ? new Forwarder(new URL(s.upstream), s.instructions, log) : null;
  const routes = new Routes({ s, base, tools, files, oauth, login, forwarder, hosts: s.openapi ? allowedHosts(env) : [] });
  return req => routes.handle(req);
}

/** The health check's answer: with a health URL in the config, whether the app behind answers it. */
async function health(s: Config["service"]): Promise<Response> {
  if (s.openapi) {
    return new Response("ok");
  }
  if (!s.health) {
    return json(200, { status: "ok" });
  }
  const ok = await fetch(s.health, { signal: AbortSignal.timeout(5000), redirect: "manual" }).then(
    r => r.ok,
    () => false,
  );
  return json(200, { status: "ok", upstream: ok ? "ok" : "unreachable" });
}

/** What a running service is made of. */
type Parts = {
  s: Config["service"];
  base: string;
  tools: ToolServer | null;
  files: Uploads | null;
  oauth: OAuth;
  login: Login;
  forwarder: Forwarder | null;
  hosts: string[];
};

/** The service's routes: health, the files sent to an upload URL, /mcp and /upload, then the OAuth server and the sign-in pages. */
class Routes {
  constructor(private readonly p: Parts) {}

  /** Answers a request on the route it belongs to; 404 for a path none serves. */
  async handle(req: Request): Promise<Response> {
    const { s, files, tools, hosts, oauth, login } = this.p;
    const { pathname } = new URL(req.url);
    // a container's health check sends whatever Host it likes
    if (pathname === "/health") {
      return health(s);
    }
    if (hosts.length && !named(req.headers.get("host") ?? "", hosts)) {
      return new Response("unknown host", { status: 421 });
    }
    if (pathname === "/favicon.ico") {
      return s.favicon ? new Response(null, { status: 302, headers: { location: s.favicon } }) : new Response(null, { status: 404 });
    }

    // Its token is the only credential: whoever holds the URL may send this one file.
    if (files && pathname.startsWith("/uploads/")) {
      return files.receive(req, pathname.slice("/uploads/".length));
    }

    const upload = !!tools && pathname.startsWith("/upload/");
    if (pathname === "/mcp" || upload) {
      return this.mcp(req, upload);
    }
    return (await oauth.route(req)) ?? (await login.route(req)) ?? json(404, { error: "not found" });
  }

  /** /mcp, and /upload/<tool>: the person's grant on every request, which the tools or the MCP server behind are called with. */
  private async mcp(req: Request, upload: boolean): Promise<Response> {
    const { s, base, tools, oauth, forwarder } = this.p;
    const origin = req.headers.get("origin");
    if (origin !== null && origin !== base) {
      return json(403, { jsonrpc: "2.0", id: null, error: { code: -32600, message: "forbidden origin" } });
    }
    if (!(upload ? ["POST"] : ["GET", "POST", "DELETE"]).includes(req.method)) {
      return methodNotAllowed();
    }
    const grant = await oauth.grantOf(req.headers.get("authorization"));
    if (!grant) {
      return json(401, { error: "invalid_token", error_description: "sign in" }, { "www-authenticate": oauth.challenge() });
    }
    const who = await oauth.signedIn(req.headers.get("authorization"));
    // login.oidc.credential.renew: the app refused the credential, so it is made again, once per call
    const renews = !!s.login.oidc?.credential?.renew;
    const again = renews && who ? (refused: Grant) => oauth.reissue(who.person, refused) : undefined;
    if (tools) {
      return upload ? tools.upload(req, grant, again) : tools.mcp(withoutCredentials(req), grant, who, again);
    }
    const body = await readUpTo(req.body, MAX_MCP);
    if (!body) {
      return json(413, { error: "too large" }, { connection: "close" });
    }
    const fresh = again && (async () => (g => g && headersFor(s, g))(await again(grant)));
    return forwarder!.forward(req, body, headersFor(s, grant), fresh);
  }
}

/** What the MCP library reads of a request never includes the login. */
function withoutCredentials(req: Request): Request {
  const out = new Request(req);
  out.headers.delete("authorization");
  return out;
}

/** `pets.example`, with any port, or the port it names. */
const named = (host: string, hosts: string[]) => hosts.some(h => h === host.toLowerCase() || h === host.toLowerCase().replace(/:\d+$/, ""));

function broken(mcp: Handler): Handler {
  return async req => {
    const { pathname } = new URL(req.url);
    if (pathname === "/health") {
      return new Response("ok");
    }
    if (pathname !== "/mcp") {
      return json(404, { error: "not found" });
    }
    return req.headers.get("authorization") ? mcp(req) : json(401, { error: "unauthorized" });
  };
}

// -- over HTTP --------------------------------------------------------------------------------------------

/** A request as fetch knows it, on the public address; aborted when the client goes away. */
async function incoming(r: IncomingMessage, res: ServerResponse, base: string): Promise<Request | null> {
  const headers = new Headers();
  for (let i = 0; i < r.rawHeaders.length; i += 2) {
    headers.append(r.rawHeaders[i]!, r.rawHeaders[i + 1]!);
  }
  const gone = new AbortController();
  res.on("close", () => res.writableFinished || gone.abort());
  const url = new URL(base + (r.url?.startsWith("/") ? r.url : "/"));
  const init = { method: r.method ?? "GET", headers, signal: gone.signal };
  if (init.method === "GET" || init.method === "HEAD") {
    return new Request(url, init);
  }
  if (url.pathname === "/mcp" || /^\/uploads?\//.test(url.pathname)) {
    return new Request(url, { ...init, body: Readable.toWeb(r) as ReadableStream, duplex: "half" } as RequestInit);
  }
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of r as AsyncIterable<Buffer>) {
    if ((size += chunk.length) > MAX_FORM) {
      return null;
    }
    chunks.push(chunk);
  }
  return new Request(url, { ...init, body: Buffer.concat(chunks) });
}

async function outgoing(answer: Response, res: ServerResponse): Promise<void> {
  res.statusCode = answer.status;
  for (const [k, v] of answer.headers) {
    if (k !== "set-cookie") {
      res.setHeader(k, v);
    }
  }
  const cookies = answer.headers.getSetCookie();
  if (cookies.length) {
    res.setHeader("set-cookie", cookies);
  }
  if (!answer.body) {
    res.end();
    return;
  }
  res.flushHeaders(); // a stream's client sees its answer start, not its first event
  await pipeline(Readable.fromWeb(answer.body as Parameters<typeof Readable.fromWeb>[0]), res);
}

/** A Node HTTP server that answers with `handler`; `base` is the public URL requests are read against. */
export function httpServer(handler: Handler, base: string, log: Log): Server {
  const answer = async (r: IncomingMessage, res: ServerResponse) => {
    try {
      const req = await incoming(r, res, base);
      if (!req) {
        res.setHeader("connection", "close");
        await outgoing(json(413, { error: "too large" }), res);
        r.destroy();
        return;
      }
      if (r.socket.remoteAddress) {
        PEERS.set(req, r.socket.remoteAddress);
      }
      await outgoing(await handler(req), res);
    } catch (e) {
      // the client left
      if (res.destroyed) {
        return;
      }
      log(`${r.method} ${r.url?.split("?")[0]!.replace(/^\/uploads\/.*/, "/uploads/…")}: ${(e as Error).stack}`);
      if (res.headersSent) {
        res.destroy();
      } else {
        await outgoing(json(500, { error: "internal error" }), res);
      }
    }
  };
  const server = createServer((r, res) => {
    answer(r, res);
  });
  server.requestTimeout = 0; // a large upload over a slow line
  return server;
}

/** Serves the config's service, until the process is told to stop. */
export async function serve(config: Config, env: Env, log: Log): Promise<void> {
  const handler = await openService(config, env.SESAMCP_DATA?.trim() || "/data/oauth", env, log);
  const server = httpServer(handler, config.baseUrl, log);
  const host = env.MCP_HOST?.trim() || "0.0.0.0";
  await new Promise<void>((up, fail) => server.on("error", fail).listen(config.port, host, up));
  log(`Serving on http://${host}:${config.port}`);
  const stop = () => {
    server.close(() => process.exit(0));
    server.closeAllConnections();
  };
  process.on("SIGTERM", stop);
  process.on("SIGINT", stop);
}

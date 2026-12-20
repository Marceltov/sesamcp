// POST /mcp: what may reach the tools, and in whose name they
// act. The bearer is an access token Better Auth issued for /mcp (sesamcp/signin), so every call acts for the person who allowed the
// client, and records say so: "<email> via <client>". Checked at every request, not only when a token is issued: the origin, the token
// (signature, issuer, audience, expiry), that the person still exists with their address on the allowlist, and that they still allow the
// client. An API token, a token for /api/v1 and a session cookie are no such token. The base URL is
// always the configured PUBLIC_URL (never taken from request headers). A tool that throws
// is answered as a tool error saying only "internal error": what it threw (a path, a query, a stack) is for the app's log, not the client.
import { requireMcpAuth } from "@better-auth/mcp";
import { McpServer, createMcpHandler, type AuthInfo, type CallToolResult, type McpServerOptions, type ServerContext } from "@modelcontextprotocol/server";
import type { Auth, SignInSettings } from "../signin/accounts.js";
import { allowedPerson, type Person } from "../signin/person.js";
import { clientName, connected, type AnyAuth } from "./connections.js";
import { refusalGuidanceOf, refusalOf, type Guided, type Tool, type Who } from "./tools.js";

/** What /mcp serves: the app's sign-in, its tools, and what the server says about itself. */
export type McpContext = {
  auth: AnyAuth;
  tools: Tool[];
  serverInfo: { name: string; version: string };
  instructions: string;
  /** The app's log (pino in an app): a tool that throws is logged here as `mcp <tool>: <message>`. */
  log: (line: string) => void;
  /** The text of a result, for clients that only read text; default its JSON. The structured content is always the whole result. */
  text?: (result: Record<string, unknown>) => string;
  /** The largest request body, in bytes; default 1 MiB. */
  maxBytes?: number;
  /**
   * The MCP SDK's server extensions, such as its EventsExtension; whoOf says who one of their requests acts for. Who may call is checked
   * when a request arrives: an event stream outlives that, so its event type has to check again before each delivery.
   */
  extensions?: McpServerOptions["extensions"];
} & (
  | { signIn: SignInSettings; person?: undefined }
  // An app with accounts of its own (oauthPlugins): who a token's user id is, null for one who is gone or may no longer sign in.
  | { signIn: Pick<SignInSettings, "baseUrl"> & Partial<Pick<SignInSettings, "jwksUrl">>; person: (id: string) => Promise<Person | null> }
);

/** The MCP protocol version the endpoint speaks. */
export const PROTOCOL = "2026-07-28";

/**
 * A refusal is its message; its guidance, if any, follows as the second content item and in structuredContent (which MCP does not check
 * against the output schema for an error), so a client reading either finds it.
 */
function refusedResult(refused: string, guidance: string[]): CallToolResult {
  if (!guidance.length) {
    return { isError: true, content: [{ type: "text", text: refused }] };
  }
  return {
    isError: true,
    structuredContent: { error: refused, guidance },
    content: [
      { type: "text", text: refused },
      { type: "text", text: JSON.stringify({ guidance }) },
    ],
  };
}

function serverFor(ctx: McpContext, who: Who): McpServer {
  const s = new McpServer(ctx.serverInfo, { instructions: ctx.instructions, extensions: ctx.extensions });
  for (const t of ctx.tools) {
    s.registerTool(
      t.name,
      { description: t.description, inputSchema: t.inputSchema, outputSchema: t.outputSchema, annotations: t.annotations },
      async (input: unknown): Promise<CallToolResult> => {
        let r: Awaited<ReturnType<Tool["run"]>>;
        try {
          r = await t.run(input, who);
        } catch (e) {
          ctx.log(`mcp ${t.name}: ${e instanceof Error ? e.message : String(e)}`);
          return { isError: true, content: [{ type: "text", text: "internal error" }] };
        }
        const refused = refusalOf(r);
        if (refused !== null) {
          return refusedResult(refused, refusalGuidanceOf(r));
        }
        const more = t.content ? await t.content(r as Guided<Record<string, unknown>>, who) : [];
        return {
          structuredContent: r,
          content: [{ type: "text", text: ctx.text ? ctx.text(r as Guided<Record<string, unknown>>) : JSON.stringify(r) }, ...more],
        };
      },
    );
  }
  return s;
}

type WhoAuth = AuthInfo & { extra: Who };

/** Who an extension's request acts for, from the SDK's context (an EventsExtension's getPrincipal gets it); null outside mcpAs. */
export const whoOf = (ctx: ServerContext): Who | null => (ctx.http?.authInfo as WhoAuth | undefined)?.extra ?? null;

// One handler per context: an app passes the same context object on every request. The server itself is built per request, for its caller.
const HANDLERS = new WeakMap<McpContext, ReturnType<typeof createMcpHandler>>();
function handlerFor(ctx: McpContext) {
  let h = HANDLERS.get(ctx);
  if (!h) {
    h = createMcpHandler(({ authInfo }) => serverFor(ctx, (authInfo as WhoAuth).extra), { legacy: "reject", maxRequestBodySize: ctx.maxBytes ?? 1024 * 1024 });
    HANDLERS.set(ctx, h);
  }
  return h;
}

/** Answers one MCP request as `who`; the caller has checked who that is. sesamcp/testing's callTool uses it too. */
export const mcpAs = (req: Request, ctx: McpContext, who: Who): Promise<Response> =>
  handlerFor(ctx).fetch(req, { authInfo: { token: "", clientId: who.clientId, scopes: [], extra: who } satisfies WhoAuth });

const rpcError = (status: number, message: string, headers?: Record<string, string>) =>
  Response.json({ jsonrpc: "2.0", error: { code: -32600, message } }, { status, headers });

/**
 * Who a token's person and client stand for: the person must still exist with their address on the allowlist and still allow the client,
 * so taking an address off the list or revoking a connection stops its tokens at the next call. A string says why not.
 */
export async function whoFor(ctx: McpContext, person: string, clientId: string, issuedAt: number | undefined): Promise<Who | string> {
  const p = ctx.person ? await ctx.person(person) : await allowedPerson(ctx.signIn, ctx.auth as Auth, person);
  if (!p) {
    return "this person no longer exists or is no longer allowed to sign in";
  }
  if (!(await connected(ctx.auth, person, clientId, issuedAt))) {
    return "this connection was revoked";
  }
  return { actor: `${p.email} via ${await clientName(ctx.auth, clientId)}`, person: p.id, clientId, base: ctx.signIn.baseUrl };
}

/** The answer to a browser page of another site (the SDK doesn't check Origin); null when the request is ours or no browser's. */
function foreignOrigin(req: Request, base: string): Response | null {
  const origin = req.headers.get("origin");
  if (origin === null) {
    return null;
  }
  let from: string | null = null;
  try {
    from = new URL(origin).origin;
  } catch {
    // Not a URL ("null" included): no origin of ours.
  }
  // The whole origin, scheme and port included: http://host is not https://host.
  return from === new URL(base).origin ? null : rpcError(403, "forbidden origin");
}

/**
 * Who a request to /mcp acts for, or the answer that refuses it: our own origin or none, then an access token for /mcp of a person who
 * still may and a client they still allow. For an app whose /mcp takes more than these tokens; the others call mcpRoute.
 */
export async function authenticate(req: Request, ctx: McpContext): Promise<Who | Response> {
  const base = ctx.signIn.baseUrl;
  const foreign = foreignOrigin(req, base);
  if (foreign) {
    return foreign;
  }
  let who: Who | string = "invalid token";
  const checked = await requireMcpAuth(
    ctx.auth as Auth,
    async (_req, claims) => {
      const clientId = [claims.azp, claims.client_id].find((v): v is string => typeof v === "string") ?? null;
      if (typeof claims.sub === "string" && clientId) {
        who = await whoFor(ctx, claims.sub, clientId, claims.iat);
      }
      return new Response(null, { status: 204 });
    },
    { resource: `${base}/mcp`, jwksUrl: ctx.signIn.jwksUrl },
  )(req);
  if (checked.status !== 204) {
    return checked;
  }
  if (typeof who === "string") {
    return rpcError(401, who, { "www-authenticate": `Bearer error="invalid_token", resource_metadata="${base}/.well-known/oauth-protected-resource/mcp"` });
  }
  return who;
}

/** POST /mcp: answers for whoever `authenticate` finds, or with its refusal. */
export async function mcpRoute(req: Request, ctx: McpContext): Promise<Response> {
  const who = await authenticate(req, ctx);
  return who instanceof Response ? who : mcpAs(req, ctx, who);
}

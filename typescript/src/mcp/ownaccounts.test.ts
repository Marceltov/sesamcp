// An app with accounts of its own: a Better Auth instance that is not openAuth's, with Sesamcp's OAuth server in it (oauthPlugins), and the
// app's own say on who a token's person is.
import BetterSqlite3 from "better-sqlite3";
import { betterAuth } from "better-auth";
import { getMigrations } from "better-auth/db/migration";
import { expect, test } from "vitest";
import * as z from "zod";
import { authenticate, defineTool, DISABLED_PATHS, mcpAs, mcpRoute, oauthPlugins, type McpContext } from "./index.js";

const base = "http://localhost:3999";

async function open(person: (id: string) => Promise<{ id: string; email: string } | null>) {
  const options = {
    database: new BetterSqlite3(":memory:"),
    baseURL: base,
    basePath: "/api/auth",
    secret: "x".repeat(48),
    disabledPaths: DISABLED_PATHS,
    emailAndPassword: { enabled: true },
    plugins: [...oauthPlugins({ baseUrl: base, pages: { signIn: "/enter", consent: "/allow" }, api: false })],
  };
  await (await getMigrations(options)).runMigrations();
  const auth = betterAuth(options);
  const ctx: McpContext = {
    auth,
    signIn: { baseUrl: base, jwksUrl: `${base}/api/auth/jwks` },
    person,
    tools: [
      defineTool({
        name: "whoami",
        description: "Who is asking",
        input: z.object({}),
        output: z.object({ person: z.string() }),
        handle: async (_, who) => ({ person: who.person, guidance: ["next"] }),
        content: async () => [{ type: "text" as const, text: "an extra" }],
      }),
    ],
    serverInfo: { name: "own", version: "1" },
    instructions: "",
    log: () => {},
    text: (r) => `short: ${String(r.person)}`,
  };
  return { auth, ctx };
}

const call = () =>
  new Request(`${base}/mcp`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      "mcp-protocol-version": "2026-07-28",
      "mcp-method": "tools/call",
      "mcp-name": "whoami",
    },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: {
        name: "whoami",
        arguments: {},
        _meta: {
          "io.modelcontextprotocol/protocolVersion": "2026-07-28",
          "io.modelcontextprotocol/clientInfo": { name: "t", version: "0" },
          "io.modelcontextprotocol/clientCapabilities": {},
        },
      },
    }),
  });

test("theAppSaysWhoThePersonIs", async () => {
  let gone = false;
  const { auth, ctx } = await open(async (id) => (gone ? null : { id, email: "no. 1234" }));
  const { adapter } = await auth.$context;
  const made = await auth.api.signUpEmail({ body: { email: "a@example.com", password: "a long password", name: "A" } });
  const client = await auth.handler(
    new Request(`${base}/api/auth/oauth2/register`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ client_name: "Claude", redirect_uris: ["https://claude.example/cb"], token_endpoint_auth_method: "none" }),
    }),
  );
  expect(client.status).toBe(201);
  const { client_id } = (await client.json()) as { client_id: string };
  const { whoFor } = await import("./index.js");
  const now = Math.floor(Date.now() / 1000);
  expect(await whoFor(ctx, made.user.id, client_id, now)).toBe("this connection was revoked");
  await adapter.create({
    model: "oauthConsent",
    data: { userId: made.user.id, clientId: client_id, scopes: ["openid"], createdAt: new Date(), updatedAt: new Date() } as Record<string, unknown>,
  });
  expect(await whoFor(ctx, made.user.id, client_id, now)).toMatchObject({ actor: "no. 1234 via Claude", person: made.user.id });
  gone = true;
  expect(await whoFor(ctx, made.user.id, client_id, now)).toContain("no longer");
});

test("textAndContentOfAResult", async () => {
  const { ctx } = await open(async (id) => ({ id, email: "x" }));
  const r = (await (await mcpAs(call(), ctx, { actor: "a", person: "7", clientId: "c", base })).json()) as {
    result: { content: { text: string }[]; structuredContent: object };
  };
  expect(r.result.content.map((c) => c.text)).toEqual(["short: 7", "an extra"]);
  expect(r.result.structuredContent).toEqual({ person: "7", guidance: ["next"] });
});

test("withoutATokenTheChallenge", async () => {
  const { ctx } = await open(async () => null);
  const refused = await authenticate(call(), ctx);
  expect(refused).toBeInstanceOf(Response);
  const r = await mcpRoute(call(), ctx);
  expect(r.status).toBe(401);
  expect(r.headers.get("www-authenticate")).toContain(`${base}/.well-known/oauth-protected-resource/mcp`);
});

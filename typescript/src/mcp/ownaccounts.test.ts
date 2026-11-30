// An app with accounts of its own: a Better Auth instance that is not openAuth's, with Sesamcp's OAuth server in it (oauthPlugins), and the
// app's own say on who a token's person is.
import BetterSqlite3 from "better-sqlite3";
import { betterAuth } from "better-auth";
import { getMigrations } from "better-auth/db/migration";
import { expect, test } from "vitest";
import * as z from "zod";
import {
  authenticate,
  authenticateApi,
  connections,
  defineTool,
  DISABLED_PATHS,
  dropUnreadableKeys,
  endConnectionsBefore,
  mcpAs,
  mcpRoute,
  oauthPlugins,
  type McpContext,
} from "./index.js";

const base = "http://localhost:3999";

async function open(person: (id: string) => Promise<{ id: string; email: string } | null>, secret = "x".repeat(48), database = new BetterSqlite3(":memory:")) {
  const options = {
    database,
    baseURL: base,
    basePath: "/api/auth",
    secret,
    disabledPaths: DISABLED_PATHS,
    emailAndPassword: { enabled: true },
    plugins: [...oauthPlugins({ baseUrl: base, pages: { signIn: "/enter", consent: "/allow" }, api: false })],
  };
  await (await getMigrations(options)).runMigrations();
  const auth = betterAuth(options);
  const ctx: McpContext = {
    auth,
    signIn: { baseUrl: base },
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

/** A signed access token of `person` through a client they allow. */
async function tokenOf(auth: Awaited<ReturnType<typeof open>>["auth"], aud: string, person = "u1", client = "c1") {
  const { adapter } = await auth.$context;
  if (!(await connections(auth, person)).length) {
    const data = { createdAt: new Date(), updatedAt: new Date() };
    await adapter.create({ model: "user", data: { id: person, email: `${person}@x.example`, name: "", emailVerified: true, ...data }, forceAllowId: true });
    await adapter.create({ model: "oauthClient", data: { clientId: client, redirectUris: [], ...data } as Record<string, unknown> });
    await adapter.create({ model: "oauthConsent", data: { userId: person, clientId: client, scopes: ["openid"], ...data } as Record<string, unknown> });
  }
  const now = Math.floor(Date.now() / 1000);
  const payload = { iss: `${base}/api/auth`, sub: person, azp: client, aud, iat: now, exp: now + 600 };
  return (await auth.api.signJWT({ body: { payload } })).token;
}
const withToken = (token: string) => new Request(`${base}/api/v1/x`, { headers: { authorization: `Bearer ${token}` } });

test("authenticateApi: only a token for /api/v1, of a person who still may, through a client they still allow", async () => {
  let gone = false;
  const { auth, ctx } = await open(async (id) => (gone ? null : { id, email: id }));
  const api = withToken(await tokenOf(auth, `${base}/api/v1`));
  expect(await authenticateApi(api, ctx)).toMatchObject({ person: "u1", clientId: "c1" });
  expect(await authenticateApi(withToken(await tokenOf(auth, `${base}/mcp`)), ctx)).toBeNull();
  expect(await authenticateApi(withToken("nope"), ctx)).toBeNull();
  expect(await authenticateApi(new Request(`${base}/api/v1/x`), ctx)).toBeNull();
  gone = true;
  expect(await authenticateApi(api, ctx)).toBeNull();
  gone = false;
  await endConnectionsBefore(auth, new Date(Date.now() - 1000));
  expect(await authenticateApi(api, ctx)).not.toBeNull();
  await endConnectionsBefore(auth, new Date(Date.now() + 1000));
  expect(await connections(auth, "u1")).toEqual([]);
  expect(await authenticateApi(api, ctx)).toBeNull();
});

test("dropUnreadableKeys: keys sealed with an earlier secret go, readable ones stay", async () => {
  const database = new BetterSqlite3(":memory:");
  const { auth, ctx } = await open(async (id) => ({ id, email: id }), "x".repeat(48), database);
  const old = withToken(await tokenOf(auth, `${base}/api/v1`));
  expect(await dropUnreadableKeys(auth)).toBe(false);
  expect(await authenticateApi(old, ctx)).not.toBeNull();
  const next = await open(async (id) => ({ id, email: id }), "y".repeat(48), database);
  expect(await dropUnreadableKeys(next.auth)).toBe(true);
  expect(await authenticateApi(old, next.ctx)).toBeNull();
  expect(await authenticateApi(withToken(await tokenOf(next.auth, `${base}/api/v1`)), next.ctx)).not.toBeNull();
});

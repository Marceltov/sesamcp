// The example server of the TypeScript library, as the conformance suite wants it (README.md). Build the library first: npm run build.
import { readFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { join } from "node:path";
import { createRequire } from "node:module";
import {
  connections,
  defineTool,
  mcpRoute,
  refuse,
  revokeConnection,
} from "../../typescript/dist/mcp/index.js";
import {
  apiResourceMetadataRoute,
  authServerMetadataRoute,
  openAuth,
  openIdConfigRoute,
} from "../../typescript/dist/signin/index.js";
import {
  createApiToken,
  listApiTokens,
  restCaller,
  revokeApiToken,
} from "../../typescript/dist/tokens/index.js";

import {
  createUploadTool,
  uploadOwner,
  Uploads,
} from "../../typescript/dist/uploads/index.js";

const z = createRequire(
  new URL("../../typescript/package.json", import.meta.url),
)("zod");
const base = process.env.PUBLIC_URL;
const data = process.env.DATA_DIR;
const log = (line) => console.log(line);

const uploads = new Uploads({
  dir: join(data, "uploads"),
  url: (token) => `${base}/uploads/${token}`,
  maxBytes: 1000,
  maxTotalBytes: 2500,
  perOwner: 4,
  ttlSeconds: Number(process.env.UPLOAD_TTL ?? 900),
});

const signIn = {
  prefix: "CONFORMANCE",
  appName: "Conformance",
  secret: "conformance-secret-".padEnd(48, "x"),
  baseUrl: base,
  file: join(data, "auth.sqlite"),
  jwksUrl: `http://127.0.0.1:${process.env.PORT}/api/auth/jwks`,
  allowed: ["ada@example.com", "anna@example.com"],
  providers: [],
  smtp: null,
  mailer: async (mail) =>
    writeFileSync(join(data, `${mail.to}.code`), mail.code),
  devUser: null,
  passkey: { rpName: "Conformance" },
  log,
};
const auth = await openAuth(signIn, {
  apiTokenPrefix: "cnf_",
  texts: { en: { subject: (code) => code, body: (code) => code } },
});

const token = {
  id: z.string(),
  name: z.string(),
  scope: z.string(),
  start: z.string(),
  created_at: z.string(),
  expires_at: z.string().nullable(),
  last_used_at: z.string().nullable(),
};
const outcome = (r) => (r.ok ? { guidance: [] } : refuse(r.error));
const tools = [
  createUploadTool(uploads),
  defineTool({
    name: "read_files",
    description: "Reads uploads; `keep` leaves them.",
    input: z.object({
      upload_ids: z.array(z.string()),
      keep: z.boolean().default(false),
    }),
    output: z.object({ files: z.array(z.record(z.string(), z.unknown())) }),
    handle: async ({ upload_ids, keep }, who) => {
      const taken = await uploads.take(uploadOwner(who), upload_ids);
      if ("error" in taken) return refuse(taken.error);
      const files = taken.files.map((f) => ({
        filename: f.filename,
        size: f.size,
        text: readFileSync(f.path, "utf8"),
      }));
      await taken.done(!keep);
      return { files, guidance: [] };
    },
  }),
  defineTool({
    name: "whoami",
    description: "Who this call acts for.",
    input: z.object({}),
    output: z.object({ actor: z.string(), person: z.string() }),
    annotations: { readOnlyHint: true },
    handle: async (_, who) => ({
      actor: who.actor,
      person: who.person,
      guidance: ["Tell the person who they are."],
    }),
  }),
  defineTool({
    name: "echo",
    description: "Says the text back.",
    input: z.object({ text: z.string() }),
    output: z.object({ text: z.string() }),
    handle: async ({ text }) =>
      text === "?"
        ? refuse("a question mark is no text", {
            guidance: ["Ask the user what to say."],
          })
        : text
          ? { text, guidance: [`Said "${text}".`] }
          : refuse("nothing to say"),
  }),
  defineTool({
    name: "boom",
    description: "Breaks.",
    input: z.object({}),
    output: z.object({}),
    handle: async () => {
      throw new Error("secret path /etc/boom");
    },
  }),
  defineTool({
    name: "create_api_token",
    description: "Makes an API token.",
    input: z.object({
      name: z.string(),
      scope: z.enum(["read", "read+write"]),
      expires_in_days: z.number().nullable().optional(),
    }),
    output: z.object({ ...token, token: z.string() }),
    handle: async ({ name, scope, expires_in_days }, who) => {
      const made = await createApiToken(auth, who.person, {
        name,
        scope,
        expiresInDays: expires_in_days,
      });
      return "error" in made
        ? refuse(made.error)
        : { ...made, guidance: ["Show it once."] };
    },
  }),
  defineTool({
    name: "list_api_tokens",
    description: "The person's API tokens.",
    input: z.object({}),
    output: z.object({ tokens: z.array(z.object(token)) }),
    annotations: { readOnlyHint: true },
    handle: async (_, who) => ({
      tokens: await listApiTokens(auth, who.person),
      guidance: [],
    }),
  }),
  defineTool({
    name: "revoke_api_token",
    description: "Revokes an API token.",
    input: z.object({ id: z.string() }),
    output: z.object({}),
    handle: async ({ id }, who) =>
      outcome(await revokeApiToken(auth, who.person, id)),
  }),
  defineTool({
    name: "list_connections",
    description: "The person's connections.",
    input: z.object({}),
    output: z.object({
      connections: z.array(z.record(z.string(), z.string())),
    }),
    annotations: { readOnlyHint: true },
    handle: async (_, who) => ({
      connections: await connections(auth, who.person),
      guidance: [],
    }),
  }),
  defineTool({
    name: "revoke_connection",
    description: "Revokes a connection.",
    input: z.object({ id: z.string() }),
    output: z.object({}),
    handle: async ({ id }, who) =>
      outcome(await revokeConnection(auth, who.person, id)),
  }),
];
const mcp = {
  auth,
  signIn,
  tools,
  serverInfo: { name: "conformance", version: "0" },
  instructions: "An example.",
  log,
};

async function route(req) {
  const path = new URL(req.url).pathname;
  if (path === "/health") return new Response("ok");
  if (path.startsWith("/uploads/"))
    return uploads.receive(req, path.slice("/uploads/".length));
  if (path === "/mcp")
    return req.method === "POST"
      ? mcpRoute(req, mcp)
      : new Response(null, { status: 405, headers: { allow: "POST" } });
  if (path.startsWith("/.well-known/oauth-authorization-server"))
    return authServerMetadataRoute(req, auth);
  if (path.startsWith("/.well-known/openid-configuration"))
    return openIdConfigRoute(req, auth);
  if (path === "/.well-known/oauth-protected-resource/api/v1")
    return apiResourceMetadataRoute(signIn);
  if (path === "/api/v1/whoami") {
    const caller = await restCaller(req, auth, signIn);
    return caller
      ? Response.json({
          actor: caller.actor,
          scope: caller.scope,
          kind: caller.kind,
        })
      : Response.json({ error: "sign in" }, { status: 401 });
  }
  return auth.handler(req);
}

createServer(async (req, res) => {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const headers = new Headers(
    Object.entries(req.headers).flatMap(([k, v]) =>
      [v].flat().map((x) => [k, x]),
    ),
  );
  const body =
    req.method === "GET" || req.method === "HEAD"
      ? undefined
      : Buffer.concat(chunks);
  const r = await route(
    new Request(new URL(req.url, base), { method: req.method, headers, body }),
  ).catch((e) => {
    log(String(e?.stack ?? e));
    return new Response("thrown", { status: 500 });
  });
  for (const [k, v] of r.headers) if (k !== "set-cookie") res.setHeader(k, v);
  if (r.headers.getSetCookie().length)
    res.setHeader("set-cookie", r.headers.getSetCookie());
  res.writeHead(r.status);
  res.end(Buffer.from(await r.arrayBuffer()));
}).listen(Number(process.env.PORT));

// A clean exit on the suite's SIGTERM, so that Node writes its coverage (NODE_V8_COVERAGE) for Teamscale.
process.on("SIGTERM", () => process.exit(0));

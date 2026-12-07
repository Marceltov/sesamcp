// The OAuth server of the service: SesaMCP's (oauthPlugins) on a Better Auth instance of its own in auth.sqlite, with one login page in
// front. Nobody has an account here: every accepted login makes a Better Auth user that is only a random id, whose one connection holds
// one grant (the person's credential for the app, sealed in store.ts). A session of that user answers the consent step here and is never
// sent to the browser.
import { oauthProviderAuthServerMetadata, verifyOAuthQueryParams } from "@better-auth/oauth-provider";
import Database from "better-sqlite3";
import { betterAuth, type BetterAuthOptions } from "better-auth";
import { makeSignature } from "better-auth/crypto";
import { getMigrations } from "better-auth/db/migration";
import { verifyAccessTokenRequest, requestToResourceInput } from "better-auth/oauth2";
import { decodeJwt } from "jose";
import { createHash, createHmac, randomBytes } from "node:crypto";
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { connected, endConnectionsBefore, revokeConnection } from "../mcp/connections.js";
import { DISABLED_PATHS, dropUnreadableKeys, oauthPlugins } from "../mcp/oauth.js";
import type { Config } from "./config.js";
import type { Grant, Hooks, Log } from "./login.js";
import { Store } from "./store.js";
import { AppClient, AppRefused, due, REFRESH } from "./app.js";
import { LoginRejected } from "./login.js";

const build = (base: string, db: NonNullable<BetterAuthOptions["database"]>, secret: string, log: Log) =>
  betterAuth({
    database: db,
    basePath: "/api/auth",
    baseURL: base,
    secret,
    advanced: { ipAddress: { disableIpTracking: true } }, // never who connected from where
    telemetry: { enabled: false },
    rateLimit: { enabled: false }, // without addresses there is only one bucket, for everyone
    disabledPaths: DISABLED_PATHS,
    onAPIError: { errorURL: `${base}/login` },
    logger: { level: "error" as const, log: (_level: string, message: string) => log(`oauth: ${message}`) },
    plugins: [
      ...oauthPlugins({
        baseUrl: base,
        pages: { signIn: "/login", consent: "/login" },
        api: false,
        provider: {
          scopes: ["openid", "offline_access"],
          // A client that registers loopback redirects without saying it is native (Cursor, older Claude Code) is treated as native.
          clientRegistrationDefaultApplicationType: "infer",
          // The page names the client before the sign-in, from the signed request (on the server; the route stays closed).
          allowPublicClientPrelogin: true,
          // A refresh token works once: no window in which a copied one gets a second answer.
          refreshTokenReuseInterval: 0,
        },
      }),
    ],
  });

/** Better Auth as this server's OAuth authorization server. */
export type Auth = ReturnType<typeof build>;
/** A person's grant as stored; `linked` when it holds a key they linked through the form, which their next sign-in keeps. */
export type Stored = { grant: Grant; linked: boolean };

/** Browser-based MCP clients call these from another origin. None of them reads a cookie, so any origin may. */
export const CORS = { "access-control-allow-origin": "*" };
// What the metadata names but isn't served: introspection needs a confidential client, which no MCP client is.
const UNSERVED = ["introspection_endpoint", "introspection_endpoint_auth_methods_supported", "introspection_endpoint_auth_signing_alg_values_supported"];
const OPEN = /^\/api\/auth\/(oauth2\/(authorize|token|register|revoke)|jwks)$/;
const DAY = 24 * 3600_000;

const preflight = (methods: string) =>
  new Response(null, {
    status: 204,
    headers: { ...CORS, "access-control-allow-methods": methods, "access-control-allow-headers": "authorization, content-type, mcp-protocol-version" },
  });
const refused = (status: number, error: string) => Response.json({ error }, { status, headers: CORS });

const printable = (s: string) => s.length <= 100 && !/[\p{Cc}\p{Cf}]/u.test(s);

// The name is shown on the login page: no control or format characters (a bidi override could disguise it). A registration is a row anyone
// can make, so it stays small.
function registrable(text: string): boolean {
  try {
    const { client_name: name, redirect_uris: uris } = JSON.parse(text) as Record<string, unknown>;
    const named = name === undefined || (typeof name === "string" && printable(name));
    return named && Array.isArray(uris) && uris.length > 0 && uris.length <= 5 && uris.every(u => typeof u === "string" && u.length <= 512);
  } catch {
    return false;
  }
}

/** Where a redirect really goes: host and port, never the userinfo, which can pose as a host (https://claude.ai@evil.example/). */
const sameGrant = (a: Grant, b: Grant): boolean =>
  Object.keys(a).length === Object.keys(b).length && Object.entries(a).every(([k, v]) => Object.hasOwn(b, k) && b[k] === v);

const hostOf = (uri: string): string => (URL.canParse(uri) ? new URL(uri).host || uri : uri);

/** The OAuth authorization server MCP clients sign in through, and the grants it keeps per person: issued, renewed, revoked. */
export class OAuth {
  /** login.app: where the app's credential is renewed. */
  private readonly app: AppClient | null;
  /** The renewals under way, by person: the app may rotate its refresh token, so two calls at once renew once. */
  private readonly renewing = new Map<string, Promise<Grant | null>>();
  /** The credentials being made again, by person (login.oidc.credential.renew): two calls refused at once make it once. */
  private readonly reissuing = new Map<string, Promise<Grant | null>>();

  private constructor(
    readonly auth: Auth,
    readonly store: Store,
    readonly base: string,
    private readonly hooks: Hooks,
    private readonly log: Log,
    config: Config,
  ) {
    this.app = config.service.login.app ? new AppClient(config.service.login.app) : null;
  }

  /** Opens auth.sqlite under `dir`: a changed MCP_OAUTH_SECRET signs everyone out, and expired logins are swept daily. */
  static async open(config: Config, dir: string, hooks: Hooks, log: Log): Promise<OAuth> {
    mkdirSync(dir, { recursive: true });
    const db = new Database(join(dir, "auth.sqlite"));
    db.pragma("journal_mode = WAL");
    db.pragma("foreign_keys = ON");
    // The label keeps this key apart from the store's, made from the same secret.
    const secret = createHmac("sha256", config.secret).update("sesamcp-better-auth").digest("base64url");
    const auth = build(config.baseUrl, db, secret, log);
    await (await getMigrations(auth.options)).runMigrations();
    // The secret changed: that ends every connection, not only the tokens its keys signed (it is the way to revoke everything).
    if (await dropUnreadableKeys(auth)) {
      await endConnectionsBefore(auth, new Date(8.64e15));
      log("MCP_OAUTH_SECRET changed: everyone signs in again");
    }
    const o = new OAuth(auth, new Store(db, config.secret), config.baseUrl, hooks, log, config);
    await o.sweep();
    setInterval(() => {
      o.sweep().catch((e: Error) => log(`sweep: ${e.message}`));
    }, DAY).unref();
    return o;
  }

  // -- the routes a client passes through ------------------------------------------------------

  /** The WWW-Authenticate header that sends a client without a valid token to the metadata. */
  readonly challenge = () => `Bearer resource_metadata="${this.base}/.well-known/oauth-protected-resource/mcp"`;

  /** RFC 9728, RFC 8414 and the OAuth endpoints; null for a path that is none of them. Better Auth's other routes stay closed. */
  async route(req: Request): Promise<Response | null> {
    const path = new URL(req.url).pathname;
    if (/^\/\.well-known\/oauth-(protected-resource(\/mcp)?|authorization-server(\/api\/auth)?)$/.test(path)) {
      if (req.method === "OPTIONS") {
        return preflight("GET");
      }
      if (req.method !== "GET") {
        return refused(405, "method not allowed");
      }
      return path.includes("protected") ? this.resource() : this.metadata(req);
    }
    if (!OPEN.test(path)) {
      return null;
    }
    const cross = !path.endsWith("/authorize");
    if (req.method === "OPTIONS") {
      return cross ? preflight("GET, POST") : refused(405, "method not allowed");
    }
    let pass = req;
    let text = "";
    if (req.method === "POST") {
      text = await req.text();
      if (path.endsWith("/register") && !registrable(text)) {
        return refused(400, "invalid_client_metadata");
      }
      pass = new Request(req.url, { method: "POST", headers: req.headers, body: text });
    }
    const res = path.endsWith("/revoke") ? await this.revoke(pass, text) : await this.auth.handler(pass);
    if (!cross) {
      return res;
    }
    const out = new Response(res.body, res);
    out.headers.set("access-control-allow-origin", "*");
    return out;
  }

  private resource(): Response {
    const body = { resource: `${this.base}/mcp`, authorization_servers: [`${this.base}/api/auth`], bearer_methods_supported: ["header"] };
    return Response.json({ ...body, scopes_supported: ["openid", "offline_access"] }, { headers: CORS });
  }

  private async metadata(req: Request): Promise<Response> {
    const res = await oauthProviderAuthServerMetadata(this.auth)(req);
    const body = (await res.json()) as Record<string, unknown>;
    for (const k of UNSERVED) {
      delete body[k];
    }
    return Response.json(body, { status: res.status, headers: CORS });
  }

  // -- tokens ----------------------------------------------------------------------------------

  /** Whom an access token for /mcp names, and through which client; null for anything else. */
  private async claims(token: string): Promise<{ person: string; client: string; issuedAt: number | undefined } | null> {
    try {
      const claims = await verifyAccessTokenRequest(
        requestToResourceInput(new Request(`${this.base}/mcp`, { method: "POST", headers: { authorization: `Bearer ${token}` } })),
        { verifyOptions: { issuer: `${this.base}/api/auth`, audience: `${this.base}/mcp` }, jwksFetch: () => this.auth.api.getJwks() },
      );
      const client = typeof claims.azp === "string" ? claims.azp : claims.client_id;
      return typeof claims.sub === "string" && typeof client === "string" ? { person: claims.sub, client, issuedAt: claims.iat } : null;
    } catch {
      return null;
    }
  }

  /** Who a request with one of our access tokens is; null for any other credential. Asked after `grantOf` let it through. */
  async signedIn(authorization: string | null): Promise<{ person: string; clientId: string } | null> {
    const c = await this.claims(authorization?.trim().replace(/^\S+\s+/, "") ?? "");
    return c && { person: c.person, clientId: c.client };
  }

  /**
   * The grant a request's Authorization header stands for: one of our access tokens, or (`static_tokens`) the app's own key, raw or as a
   * Bearer token. A token that says it is ours is never taken for the app's, valid or not.
   */
  async grantOf(authorization: string | null): Promise<Grant | null> {
    const value = authorization?.trim() ?? "";
    const [scheme, rest] = value.includes(" ") ? [value.slice(0, value.indexOf(" ")), value.slice(value.indexOf(" ")).trim()] : ["bearer", value];
    if (scheme.toLowerCase() !== "bearer" || !rest) {
      return null;
    }
    let issuer: unknown;
    try {
      issuer = decodeJwt(rest).iss;
    } catch {
      // No JWT: none of ours.
    }
    if (issuer !== `${this.base}/api/auth`) {
      return this.hooks.raw(rest);
    }
    const c = await this.claims(rest);
    if (!c || !(await connected(this.auth, c.person, c.client, c.issuedAt))) {
      return null;
    }
    const grant = this.store.get<Stored>("grants", c.person)?.grant ?? null;
    return grant && due(grant) ? this.renewed(c.person) : grant;
  }

  private renewed(person: string): Promise<Grant | null> {
    let under = this.renewing.get(person);
    if (!under) {
      under = this.renew(person).finally(() => this.renewing.delete(person));
      this.renewing.set(person, under);
    }
    return under;
  }

  /**
   * The grant with the app's credential renewed (login.app), or null. A refusal of the app ends the connection, so the person signs in
   * again; an app that could not be reached leaves it, and the next call tries again.
   */
  private async renew(person: string): Promise<Grant | null> {
    const stored = this.store.get<Stored>("grants", person);
    if (!stored || !due(stored.grant)) {
      return stored?.grant ?? null;
    }
    if (!this.app) {
      // login.oidc.credential.renew: made again before it ends; when it can't be, used as it is (the app decides, and a refusal makes it again)
      let grant: Grant | null = null;
      try {
        grant = await this.hooks.remint(stored.grant);
      } catch (e) {
        this.log(`the credential could not be made again: ${(e as Error).message}`);
      }
      if (!grant) {
        return stored.grant;
      }
      this.store.put("grants", person, { ...stored, grant });
      return grant;
    }
    const refresh = stored.grant[REFRESH];
    let grant: Grant | null = null;
    if (this.app && refresh) {
      try {
        grant = this.hooks.renew(stored.grant, await this.app.refresh(refresh));
      } catch (e) {
        this.log(`the app's credential could not be renewed: ${(e as Error).message}`);
        if (!(e instanceof AppRefused || e instanceof LoginRejected)) {
          return null;
        }
      }
    }
    if (!grant) {
      await this.end(person, false);
      return null;
    }
    this.store.put("grants", person, { ...stored, grant });
    return grant;
  }

  /**
   * The person's grant with its credential made again, after the app refused the one in `refused` (login.oidc.credential.renew); null when it
   * can't be, and then nothing changes: the call fails as it did, and the person signs in again.
   */
  reissue(person: string, refused: Grant): Promise<Grant | null> {
    let under = this.reissuing.get(person);
    if (!under) {
      under = this.remint(person, refused).finally(() => this.reissuing.delete(person));
      this.reissuing.set(person, under);
    }
    return under;
  }

  private async remint(person: string, refused: Grant): Promise<Grant | null> {
    const stored = this.store.get<Stored>("grants", person);
    if (!stored) {
      return null;
    }
    // another call made it again meanwhile
    if (!sameGrant(stored.grant, refused)) {
      return stored.grant;
    }
    let grant: Grant | null;
    try {
      grant = await this.hooks.remint(stored.grant);
    } catch (e) {
      this.log(`the credential could not be made again: ${(e as Error).message}`);
      return null;
    }
    if (grant) {
      this.store.put("grants", person, { ...stored, grant });
    }
    return grant;
  }

  /**
   * RFC 7009. Better Auth checks the client and refuses to revoke a signed access token; here either token ends the whole connection, and
   * the credential in it is revoked at the app. A token that isn't the caller's is left alone; the answer is 200 either way.
   */
  private async revoke(req: Request, text: string): Promise<Response> {
    const form = new URLSearchParams(text);
    const token = form.get("token") ?? "";
    const { adapter } = await this.auth.$context;
    /** A refresh token's row: whose it is, and for which client. */
    type Row = { userId: string; clientId: string };
    const hashed = createHash("sha256").update(token).digest("base64url");
    const row = token ? ((await adapter.findOne({ model: "oauthRefreshToken", where: [{ field: "token", value: hashed }] })) as Row | null) : null;
    let of: { person: string; client: string } | null = null;
    if (row) {
      of = { person: row.userId, client: row.clientId };
    } else if (token) {
      of = await this.claims(token);
    }

    const basic = /^basic (.*)$/i.exec(req.headers.get("authorization") ?? "")?.[1];
    const caller = basic ? decodeURIComponent(Buffer.from(basic, "base64").toString().split(":")[0]!) : form.get("client_id");
    const res = await this.auth.handler(req);
    const error = res.ok ? null : ((await res.clone().json().catch(() => null)) as { error?: string } | null)?.error; // prettier-ignore
    const checked = res.ok || error === "unsupported_token_type"; // the caller is the client it says it is
    const mine = of && of.client === caller && (!form.get("client_id") || form.get("client_id") === caller);
    if (checked && of && mine) {
      await this.end(of.person, true);
    }
    return checked ? new Response(null, { status: 200 }) : res;
  }

  private async end(person: string, atTheApp: boolean): Promise<void> {
    const { adapter } = await this.auth.$context;
    const rows = (await adapter.findMany({ model: "oauthConsent", where: [{ field: "userId", value: person }] })) as { id: string }[];
    for (const r of rows) {
      await revokeConnection(this.auth, person, String(r.id));
    }
    const stored = this.store.take<Stored>("grants", person);
    await adapter.deleteMany({ model: "session", where: [{ field: "userId", value: person }] });
    await adapter.deleteMany({ model: "user", where: [{ field: "id", value: person }] });
    // a linked key is the next sign-in's
    if (!atTheApp || !stored || stored.linked) {
      return;
    }
    // The connection is gone already; a failed clean-up only leaves a stray credential.
    await this.hooks.revoke(stored.grant).catch((e: Error) => this.log(`revoke at the app failed: ${e.name}`));
  }

  /** Forgets the connections whose last refresh token ran out, and logins whose code was never redeemed. */
  private async sweep(): Promise<void> {
    const { adapter } = await this.auth.$context;
    const old = new Date(Date.now() - DAY);
    const users = (await adapter.findMany({ model: "user", where: [{ field: "createdAt", value: old, operator: "lt" }], limit: 100_000 })) as { id: string }[];
    for (const { id } of users) {
      const tokens = (await adapter.findMany({ model: "oauthRefreshToken", where: [{ field: "userId", value: id }] })) as { expiresAt: Date }[];
      if (!tokens.some(t => new Date(t.expiresAt) > new Date())) {
        await this.end(id, false);
      }
    }
  }

  // -- the login page's side -------------------------------------------------------------------

  /** The authorize request the OAuth server signed for the page, or null when it isn't one, was changed or is too old. */
  async signed(params: URLSearchParams): Promise<string | null> {
    if (!params.has("sig")) {
      return null;
    }
    const query = params.toString();
    return (await verifyOAuthQueryParams(query, (await this.auth.$context).secret)) ? query : null;
  }

  /** Who a signed request is for. The client's name is its own claim: a label, not a proof of identity. */
  async client(query: string): Promise<{ name: string; redirectHost: string } | null> {
    const q = new URLSearchParams(query);
    const id = q.get("client_id") ?? "";
    const c = await this.auth.api.getOAuthClientPublicPrelogin({ body: { client_id: id, oauth_query: query } }).catch(() => null);
    const redirectHost = hostOf(q.get("redirect_uri") ?? "");
    const name = c?.client_name;
    if (!c) {
      return null;
    }
    return { name: typeof name === "string" && name && printable(name) ? name : redirectHost, redirectHost };
  }

  /** Where the browser takes a code to the client, after an accepted login; null when the request expired meanwhile. */
  async complete(query: string, stored: Stored): Promise<string | null> {
    const { adapter, internalAdapter, authCookies, secret } = await this.auth.$context;
    const id = randomBytes(24).toString("base64url");
    const now = new Date();
    const data = { id, email: `${id}@user.invalid`.toLowerCase(), name: "", emailVerified: false, createdAt: now, updatedAt: now };
    await adapter.create({ model: "user", data, forceAllowId: true });
    this.store.put("grants", id, stored);
    const session = await internalAdapter.createSession(id, false);
    const cookie = `${authCookies.sessionToken.name}=${session.token}.${await makeSignature(session.token, secret)}`;
    const r = await this.auth.api.oauth2Consent({ body: { accept: true, oauth_query: query }, headers: new Headers({ cookie }) }).catch(() => null);
    if (r?.url) {
      return r.url;
    }
    await this.end(id, false);
    return null;
  }
}

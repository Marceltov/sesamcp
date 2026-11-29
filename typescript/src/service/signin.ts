// /login: the one page a person sees, the way to the OpenID Connect provider and back, and linking a key once.
import { createHash, randomBytes } from "node:crypto";
import { setTimeout as sleep } from "node:timers/promises";
import type { Service } from "./config.js";
import { LoginRejected, type Grant, type Hooks, type Log } from "./login.js";
import type { OAuth, Stored } from "./oauth.js";
import { newRound, OidcClient, OidcError } from "./oidc.js";
import { deadEnd, loginPage, type Look } from "./pages.js";
import type { Vars } from "./credentials.js";

const TTL = 600;
const ATTEMPTS = 5;
const DELAY = 1000;

type Pending = { query: string; attempts: number; done?: boolean };
type Round = { pending: string; verifier: string; nonce: string; relink: boolean };
type Linking = { pending: string; key: string; user: string; attempts: number };

const id = () => randomBytes(32).toString("base64url");
const to = (url: string, status = 302) => new Response(null, { status, headers: { location: url, "cache-control": "no-store" } });

export class Login {
  private readonly look: Look;
  private readonly oidc: OidcClient | null;

  constructor(
    private readonly service: Service,
    private readonly oauth: OAuth,
    private readonly hooks: Hooks,
    private readonly log: Log,
  ) {
    this.look = { service: service.service_name, theme: service.theme };
    this.oidc = service.login.oidc ? new OidcClient(service.login.oidc) : null;
  }

  /** The answer to a request under /login, or null when there is nothing. */
  async route(req: Request): Promise<Response | null> {
    const { pathname, searchParams } = new URL(req.url);
    if (pathname === "/login" && req.method === "GET") return this.show(searchParams);
    if (pathname === "/login" && req.method === "POST") return this.submit(await fields(req));
    if (pathname === "/login/callback" && req.method === "GET" && this.oidc) return this.callback(searchParams);
    if (pathname === "/login/link" && req.method === "POST" && this.service.login.oidc?.link) return this.link(await fields(req));
    return null;
  }

  private dead(heading: string, what: string, status: number, interrupted = true): Response {
    return deadEnd(this.look, heading, what, status, interrupted);
  }
  private expired = () =>
    this.dead("Login link expired or already used", `Login links work once, for ${TTL / 60} minutes, and end after ${ATTEMPTS} failed attempts.`, 400);
  // A browser re-submitted a login that already succeeded (seen with claude.ai's connector flow).
  private already = () =>
    this.dead(
      "Login already completed",
      "Your login was accepted a moment ago and the browser sent the form a second time. If your app now shows the connector without tools, it dropped that finished login.",
      200,
    );

  private async page(pending: string, p: Pending, error = "", status = 200): Promise<Response> {
    const who = await this.oauth.client(p.query);
    if (!who) return this.expired();
    const { oidc } = this.service.login;
    return loginPage(this.look, {
      fields: this.service.fields,
      id: pending,
      clientName: who.name,
      redirectHost: who.redirectHost,
      error,
      status,
      oidcName: oidc?.name,
      relink: oidc?.link,
      action: "/login",
    });
  }

  private async show(params: URLSearchParams): Promise<Response> {
    const query = await this.oauth.signed(params);
    if (!query) return this.expired();
    const pending = id();
    const p: Pending = { query, attempts: 0 };
    this.oauth.store.put("pending", pending, p, TTL);
    return this.page(pending, p);
  }

  /** The login under way, or the page that says why there is none. */
  private pending(key: string): Pending | Response {
    const p = key ? this.oauth.store.get<Pending>("pending", key) : null;
    return p ? (p.done ? this.already() : p) : this.expired();
  }

  /** The form's values through `check`: the grant, or why not. Passwords and tokens are never logged. */
  private async check(form: Vars, query: string): Promise<{ grant: Grant } | { error: string; status: number; counts: boolean }> {
    try {
      return { grant: await this.hooks.form!(form, (await this.oauth.client(query))?.name ?? "") };
    } catch (e) {
      return this.why(e, 401);
    }
  }
  private why(e: unknown, status: number) {
    if (e instanceof LoginRejected) return { error: e.message, status, counts: true };
    this.log(`login check failed: ${(e as Error).name}`);
    return { error: `Could not reach ${this.service.service_name}.`, status: 502, counts: false };
  }

  /** Counts a failed attempt, after the delay that makes guessing slow. */
  private async failed<T extends { attempts: number }>(collection: string, key: string): Promise<void> {
    await sleep(DELAY);
    // read again: another attempt may have been counted meanwhile
    const now = this.oauth.store.take<T>(collection, key);
    if (now && now.attempts + 1 < ATTEMPTS) this.oauth.store.put(collection, key, { ...now, attempts: now.attempts + 1 }, TTL);
  }

  private async submit(form: Vars): Promise<Response> {
    const key = form.id ?? "";
    const p = this.pending(key);
    if (p instanceof Response) return p;
    if (this.oidc && (!this.service.fields.length || form.way === "oidc")) return this.toProvider(key, p, form.relink === "1");
    const r = await this.check(form, p.query);
    if ("grant" in r) return this.complete(key, { grant: r.grant, linked: false });
    if (r.counts) await this.failed<Pending>("pending", key);
    return this.page(key, p, r.error, r.status);
  }

  /** A login was accepted: one code for the client, and the pending login marked done, so a replayed form gets an honest answer. */
  private async complete(key: string, stored: Stored): Promise<Response> {
    const p = this.oauth.store.take<Pending>("pending", key);
    if (!p || p.done) {
      if (p) this.oauth.store.put("pending", key, p, TTL);
      return p ? this.already() : this.expired();
    }
    this.oauth.store.put("pending", key, { ...p, done: true }, TTL);
    const url = await this.oauth.complete(p.query, stored);
    return url ? to(url) : this.expired();
  }

  // -- at the provider -------------------------------------------------------------------------

  private callbackUrl = () => `${this.oauth.base}/login/callback`;

  /** Sends the browser to the provider. The state, PKCE verifier and nonce wait in the store, once. */
  private async toProvider(pending: string, p: Pending, relink: boolean): Promise<Response> {
    const round = newRound();
    let url: string;
    try {
      url = await this.oidc!.authorizeUrl(round, this.callbackUrl());
    } catch (e) {
      if (!(e instanceof OidcError)) throw e;
      return this.page(pending, p, e.message, 502);
    }
    this.oauth.store.put("oidc", round.state, { pending, verifier: round.verifier, nonce: round.nonce, relink } satisfies Round, TTL);
    return to(url, 303);
  }

  private async callback(q: URLSearchParams): Promise<Response> {
    const { oidc } = this.service.login;
    const name = oidc!.name;
    const state = q.get("state") ?? "";
    const round = state ? this.oauth.store.take<Round>("oidc", state) : null;
    if (!round) return this.expired();
    const p = this.pending(round.pending);
    if (p instanceof Response) return p;
    const error = q.get("error");
    if (error) return this.dead(`Sign-in at ${name} not completed`, `${name} answered "${error}". Go back to your app and start the login again.`, 400, false);
    let claims: Record<string, unknown>;
    try {
      const found = await this.oidc!.claims(q.get("code") ?? "", round.verifier, round.nonce, this.callbackUrl());
      claims = found.claims;
      if (oidc!.credential) claims = { ...claims, access_token: found.access };
    } catch (e) {
      if (!(e instanceof OidcError)) throw e;
      this.log(`sign-in at the provider failed: ${e.message}`);
      return this.dead(`Sign-in at ${name} failed`, `${e.message} Go back to your app and start the login again.`, 400, false);
    }
    let grant: Grant | null;
    try {
      grant = await this.hooks.identity(claims);
    } catch (e) {
      const r = this.why(e, 403);
      if (r.counts) await sleep(DELAY);
      return this.page(round.pending, p, r.error, r.status);
    }
    if (grant) return this.complete(round.pending, { grant, linked: false });
    return this.linkedOrAsk(round, claims, p);
  }

  // -- link once -------------------------------------------------------------------------------

  /** The provider knows who this is, the app has no credential for it: the key linked to this identity, or the form that links one. */
  private async linkedOrAsk(round: Round, claims: Record<string, unknown>, p: Pending): Promise<Response> {
    const sub = String(claims.sub); // verified: oidc.ts requires it
    const key = createHash("sha256").update(`${this.service.login.oidc!.issuer}\n${sub}`).digest("hex");
    const linked = round.relink ? null : this.oauth.store.get<Grant>("links", key);
    if (linked) return this.complete(round.pending, { grant: linked, linked: true });
    const linking = id();
    const user = [claims.preferred_username, claims.email].find((v) => typeof v === "string" && v) ?? sub;
    const l: Linking = { pending: round.pending, key, user: String(user), attempts: 0 };
    this.oauth.store.put("linking", linking, l, TTL);
    return this.linkPage(linking, l, p);
  }

  private async linkPage(linking: string, l: Linking, p: Pending, error = "", status = 200): Promise<Response> {
    const who = await this.oauth.client(p.query);
    if (!who) return this.expired();
    const { oidc, service_name } = { ...this.service.login, service_name: this.service.service_name };
    return loginPage(this.look, {
      fields: this.service.fields,
      id: linking,
      clientName: who.name,
      redirectHost: who.redirectHost,
      error,
      status,
      action: "/login/link",
      note: `Signed in at ${oidc!.name} as ${l.user}. Link your ${service_name} login once: from then on, signing in at ${oidc!.name} is enough.`,
    });
  }

  private async link(form: Vars): Promise<Response> {
    const linking = form.id ?? "";
    const l = linking ? this.oauth.store.get<Linking>("linking", linking) : null;
    if (!l) return this.expired();
    const p = this.pending(l.pending);
    if (p instanceof Response) return p;
    const r = await this.check(form, p.query);
    if ("grant" in r) {
      if (!this.oauth.store.take("linking", linking)) return this.already();
      this.oauth.store.put("links", l.key, r.grant);
      return this.complete(l.pending, { grant: r.grant, linked: true });
    }
    if (r.counts) await this.failed<Linking>("linking", linking);
    return this.linkPage(linking, l, p, r.error, r.status);
  }
}

/** A form's text fields: a file is dropped, a field that is missing is missing. */
async function fields(req: Request): Promise<Vars> {
  const out: Vars = {};
  const form = await req.formData().catch(() => new FormData());
  for (const [k, v] of form) if (typeof v === "string") out[k] = v;
  return out;
}

// /login: the one page a person sees, the way to the OpenID Connect provider and back, and linking a key once.
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { setTimeout as sleep } from "node:timers/promises";
import type { Service } from "./config.js";
import { LoginRejected, type Grant, type Hooks, type Log } from "./login.js";
import type { OAuth, Stored } from "./oauth.js";
import { address, Limit, PER_ACCOUNT, PER_ADDRESS } from "./limit.js";
import { newRound, OidcClient, OidcError } from "./oidc.js";
import { deadEnd, loginPage, type Look } from "./pages.js";
import type { Vars } from "./credentials.js";

const TTL = 600;
const ATTEMPTS = 5;
const DELAY = 1000;

// The cookie of a round at the provider, and the hash of its value: the round belongs to the browser that started it. Without that,
// whoever is handed the provider's address would sign in for the one who started it.
type Browser = { cookie: string; browser: string };
type Pending = { query: string; attempts: number; done?: boolean };
type Round = { pending: string; verifier: string; nonce: string; relink: boolean } & Browser;
type Linking = Browser & { pending: string; key: string; user: string; attempts: number };

const digest = (v: string) => createHash("sha256").update(v).digest("hex");
const id = () => randomBytes(32).toString("base64url");
const to = (url: string, status = 302) => new Response(null, { status, headers: { location: url, "cache-control": "no-store" } });

export class Login {
  private readonly look: Look;
  private readonly oidc: OidcClient | null;
  private readonly limit = new Limit();

  constructor(
    private readonly service: Service,
    private readonly oauth: OAuth,
    private readonly hooks: Hooks,
    private readonly log: Log,
    private readonly hops = 1,
  ) {
    this.look = { service: service.service_name, theme: service.theme };
    this.oidc = service.login.oidc ? new OidcClient(service.login.oidc) : null;
  }

  private elsewhere = () =>
    this.dead(
      "Sign-in started in another browser",
      "A sign-in can only be finished in the browser that started it. Go back to your app and start the login again.",
      400,
      false,
    );

  /** The answer to a form another site sent, or null. A browser says where a form comes from; what says nothing is no browser, and has no
   * person's cookies to misuse. */
  private foreign(req: Request): Response | null {
    const site = req.headers.get("sec-fetch-site");
    const origin = req.headers.get("origin");
    const own = site ? site === "same-origin" || site === "none" : origin === null || origin === new URL(this.oauth.base).origin;
    if (own) return null;
    return this.dead("Login not sent from this page", "Another site sent this login. Go back to your app and start the login again.", 403, false);
  }

  private sameBrowser(req: Request, b: Browser): boolean {
    const sent = (req.headers.get("cookie") ?? "").split(";").map((c) => c.trim());
    const value = sent.find((c) => c.startsWith(`${b.cookie}=`))?.slice(b.cookie.length + 1) ?? "";
    return timingSafeEqual(Buffer.from(digest(value)), Buffer.from(b.browser));
  }

  /** The answer to a request under /login, or null when there is nothing. */
  async route(req: Request): Promise<Response | null> {
    const { pathname, searchParams } = new URL(req.url);
    if (pathname === "/login" && req.method === "GET") return this.show(searchParams);
    if (pathname === "/login" && req.method === "POST") return this.foreign(req) ?? this.submit(req, await fields(req));
    if (pathname === "/login/callback" && req.method === "GET" && this.oidc) return this.callback(req, searchParams);
    if (pathname === "/login/link" && req.method === "POST" && this.service.login.oidc?.link) return this.foreign(req) ?? this.link(req, await fields(req));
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
    if (p?.done) return this.already();
    return p && p.attempts < ATTEMPTS ? p : this.expired();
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

  /** Whom a try counts against: the address it came from, and the account it names. */
  private keys(req: Request, form: Vars): Map<string, number> {
    const keys = new Map<string, number>();
    const who = address(req, this.hops);
    if (who) keys.set(`address ${who}`, PER_ADDRESS);
    const named = this.service.fields.filter((f) => f.type !== "password").map((f) => (form[f.name] ?? "").trim().toLowerCase());
    if (named.some(Boolean)) keys.set(`account ${digest(named.join("\0"))}`, PER_ACCOUNT);
    return keys;
  }

  /** One try of a form: counted, then checked. */
  private async try(
    req: Request,
    form: Vars,
    collection: string,
    key: string,
    query: string,
    page: (error: string, status: number) => Promise<Response>,
  ): Promise<{ grant: Grant } | Response> {
    const keys = this.keys(req, form);
    const tried = this.limit.reserve(keys);
    if ("wait" in tried) {
      const minutes = Math.ceil(tried.wait / 60);
      const answer = await page(`Too many failed logins. Try again in ${minutes} minute${minutes > 1 ? "s" : ""}.`, 429);
      answer.headers.set("retry-after", String(tried.wait));
      return answer;
    }
    if (!this.attempt(collection, key)) {
      this.limit.giveBack(keys, tried.at);
      return this.expired();
    }
    const r = await this.check(form, query);
    if ("grant" in r || !r.counts) this.limit.giveBack(keys, tried.at);
    if ("grant" in r) return r;
    if (r.counts) await sleep(DELAY);
    else this.uncount(collection, key);
    return page(r.error, r.status);
  }

  /** Counts an attempt before it is checked, so that attempts sent at once can't exceed the limit: there is no await in between. */
  private attempt(collection: string, key: string): boolean {
    const now = this.oauth.store.get<{ attempts: number; done?: boolean }>(collection, key);
    if (!now || now.done || now.attempts >= ATTEMPTS) return false;
    this.oauth.store.put(collection, key, { ...now, attempts: now.attempts + 1 }, TTL);
    return true;
  }

  /** The app could not be asked: that was no attempt. */
  private uncount(collection: string, key: string): void {
    const now = this.oauth.store.get<{ attempts: number; done?: boolean }>(collection, key);
    if (now && !now.done) this.oauth.store.put(collection, key, { ...now, attempts: Math.max(0, now.attempts - 1) }, TTL);
  }

  private async submit(req: Request, form: Vars): Promise<Response> {
    const key = form.id ?? "";
    const p = this.pending(key);
    if (p instanceof Response) return p;
    if (this.oidc && (!this.service.fields.length || form.way === "oidc")) return this.toProvider(key, p, form.relink === "1");
    const r = await this.try(req, form, "pending", key, p.query, (error, status) => this.page(key, p, error, status));
    return r instanceof Response ? r : this.complete(key, { grant: r.grant, linked: false });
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
    const https = this.oauth.base.startsWith("https:");
    const cookie = `${https ? "__Host-" : ""}sesamcp-${digest(round.state).slice(0, 16)}`;
    const value = id();
    const kept: Round = { pending, verifier: round.verifier, nonce: round.nonce, relink, cookie, browser: digest(value) };
    this.oauth.store.put("oidc", round.state, kept, TTL);
    const answer = to(url, 303);
    answer.headers.append("set-cookie", `${cookie}=${value}; Max-Age=${TTL}; Path=/; HttpOnly; SameSite=Lax${https ? "; Secure" : ""}`);
    return answer;
  }

  private async callback(req: Request, q: URLSearchParams): Promise<Response> {
    const { oidc } = this.service.login;
    const name = oidc!.name;
    const state = q.get("state") ?? "";
    const waiting = state ? this.oauth.store.get<Round>("oidc", state) : null;
    // before the state is used up: the browser that started it may still come
    if (waiting && !this.sameBrowser(req, waiting)) return this.elsewhere();
    const round = waiting && this.oauth.store.take<Round>("oidc", state);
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
    const l: Linking = { pending: round.pending, key, user: String(user), attempts: 0, cookie: round.cookie, browser: round.browser };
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

  private async link(req: Request, form: Vars): Promise<Response> {
    const linking = form.id ?? "";
    const l = linking ? this.oauth.store.get<Linking>("linking", linking) : null;
    if (!l) return this.expired();
    if (!this.sameBrowser(req, l)) return this.elsewhere();
    const p = this.pending(l.pending);
    if (p instanceof Response) return p;
    const r = await this.try(req, form, "linking", linking, p.query, (error, status) => this.linkPage(linking, l, p, error, status));
    if (r instanceof Response) return r;
    if (!this.oauth.store.take("linking", linking)) return this.already();
    this.oauth.store.put("links", l.key, r.grant);
    return this.complete(l.pending, { grant: r.grant, linked: true });
  }
}

/** A form's text fields: a file is dropped, a field that is missing is missing. */
async function fields(req: Request): Promise<Vars> {
  const out: Vars = {};
  const form = await req.formData().catch(() => new FormData());
  for (const [k, v] of form) if (typeof v === "string") out[k] = v;
  return out;
}

// How a login is checked, from the config. The form (at most one check, or verify and exchange side by side):
// - users: against a fixed list of argon2id hashes; the grant is the user's name.
// - upstream: the form's values, rendered into the upstream headers, are tried with one initialize request.
// - exchange: the form is sent to a login URL, and fields of the JSON answers become variables.
// - verify: the form's values fill one request (e.g. GET /api/me with the key); a 2xx accepts them.
// And, beside it or alone, oidc: an OpenID Connect provider says who it is (oidc.ts), and the person gets in when their name or one of their
// groups is allowed. With `credential` the provider's access token buys the upstream's credential; with `link` the person links their key
// through the form, once; with `credential.renew` (a request without the access token) the credential is made again when the app refuses
// it. Or app: the person signs in on the app's own page (app.ts), and `take` names where the app's token answer holds
// who it is and the credential every call carries; an answer without the credential refuses the login, and a refresh token with
// `expires_in` keeps the credential fresh. Passwords and tokens from the form are never logged.
import { createHmac, randomBytes } from "node:crypto";
import { parseUsers, type HttpRequest, type Service, type Way } from "./config.js";
import { formKind, formWays, grantNames } from "./ways.js";
import { Ambiguous, computeVars, headersFor, isObject, pick, placeholders, render, renderJson, take, type Vars } from "./credentials.js";
import { hashPassword, passwordMatches } from "./password.js";
import { EXPIRES, REFRESH } from "./app.js";

/** The app says no; the message is shown on the login page. */
export class LoginRejected extends Error {}

/** What a sign-in gives: the variables every call to the app is made with. */
export type Grant = Vars;
/** Where the service's log lines go. */
export type Log = (line: string) => void;

const MAX_CLIENT_NAME = 64; // a client names itself; apps limit what a key may be called
const TIMEOUT = 30_000;

const INITIALIZE = {
  jsonrpc: "2.0",
  id: 0,
  method: "initialize",
  params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "sesamcp", version: "login-check" } },
};

type Answer = { status: number; ok: boolean; json: unknown };

async function ask(url: string, init: RequestInit): Promise<Answer> {
  try {
    new Headers(init.headers);
  } catch {
    throw new LoginRejected("This login holds characters that cannot be sent."); // no key the app could know
  }
  const r = await fetch(url, { ...init, redirect: "manual", signal: AbortSignal.timeout(TIMEOUT) });
  const text = await r.text();
  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch {
    // No JSON: there is nothing to take from it.
  }
  return { status: r.status, ok: r.ok, json };
}

function send(request: HttpRequest, vars: Vars): Promise<Answer> {
  const headers: Record<string, string> = {};
  const init: RequestInit & { headers: Record<string, string> } = { method: request.method, headers };
  if (request.json) {
    headers["content-type"] = "application/json";
    init.body = JSON.stringify(renderJson(request.json, vars));
  }
  Object.assign(headers, Object.fromEntries(Object.entries(request.headers).map(([k, v]) => [k, render(v, vars)])));
  return ask(render(request.url, vars), init);
}

/** What a grant keeps: only the names the upstream headers, vars and revoke use (plus the user name). */
function kept(s: Service): Set<string> {
  const used = new Set([...placeholders(s.upstream_headers), ...placeholders(s.vars), ...(s.revoke ? placeholders(s.revoke) : [])]);
  const form = formKind(s.login);
  const names = new Set([...grantNames(s), ...(form ? formWays(s).flatMap(w => [...w]) : [])]);
  return new Set([...[...names].filter(n => used.has(n)), ...(form === "users" || s.login.oidc || s.login.app ? ["user"] : [])]);
}

/** The app's own words for a refusal. */
function said(s: Service, json: unknown, paths: string[]): string | null {
  for (const path of paths) {
    const found = pick(json, path);
    const text = Array.isArray(found) && found.every(t => typeof t === "string") ? found.join(" ") : found;
    if (typeof text === "string" && text.trim()) {
      return `${s.service_name}: ${text.trim().slice(0, 300)}`;
    }
  }
  return null;
}

function refusal(s: Service, r: Answer, way: Way): string {
  const code = way.error ? pick(r.json, way.error) : undefined;
  for (const key of [code, r.status]) {
    if ((typeof key === "string" || typeof key === "number") && Object.hasOwn(s.messages, String(key))) {
      return s.messages[String(key)]!;
    }
  }
  return said(s, r.json, way.reason) ?? `The login was refused (HTTP ${r.status}).`;
}

/** The grant's key for the person's account hash; no placeholder can have this name. */
export const ACCOUNT = "@account"; // no placeholder's name

/** Who signed in, where each sign-in gets a key of its own: a hash only this deployment can make, so their sign-ins count as one person's. */
function account(key: string, names: string[]): Vars {
  const plain = names.map(n => n.trim().toLowerCase());
  if (!plain.some(Boolean)) {
    return {};
  }
  return {
    [ACCOUNT]: createHmac("sha256", key)
      .update(["account", ...plain].join("\0"))
      .digest("hex"),
  };
}

const today = (): string => {
  const d = new Date();
  return [d.getFullYear(), d.getMonth() + 1, d.getDate()].map(n => String(n).padStart(2, "0")).join("-");
};

/** How the config checks a login, and keeps the grant it gives usable. */
export type Hooks = {
  /** The form's check; null when the provider is the only way in. */
  form: ((values: Vars, clientName: string) => Promise<Grant>) | null;
  /** The provider's claims; a null grant means: allowed, and the key comes from the link. */
  identity: (claims: Record<string, unknown>) => Promise<Grant | null>;
  revoke: (grant: Grant) => Promise<void>;
  /** The grant of a raw token in the Authorization header; null when the config takes none. */
  raw: (token: string) => Grant | null;
  /** login.app: the grant with the credential from the app's refresh answer. */
  renew: (grant: Grant, answer: Record<string, unknown>) => Grant;
  /**
   * login.oidc.credential.renew: the grant with its credential made again; null for a grant it can't renew (one another way in made, whose
   * user name the provider never vouched for), or without renew.
   */
  remint: (grant: Grant) => Promise<Grant | null>;
};

/** Marks a grant whose credential login.oidc.credential made with renew on. No placeholder's name: it never reaches the app. */
export const RENEWABLE = "@renew";

/** Whether the credential request needs the provider's access token, which is then asked for at the sign-in. */
export const usesAccessToken = (s: Service): boolean => !!s.login.oidc?.credential && placeholders(s.login.oidc.credential.request).has("access_token");

/** The login hooks of the service's config; `secret` keys the account hash. */
export function loginHooks(s: Service, log: Log, secret: string): Hooks {
  return new ConfiguredLogin(s, log, secret);
}

/** The hooks of one service's login config; `secret` keys the account hash. */
class ConfiguredLogin implements Hooks {
  /** The form's check; null when the provider is the only way in. Text fields are trimmed (a pasted code), passwords never are. */
  readonly form: Hooks["form"] = null;
  private readonly keep: Set<string>;
  private readonly labels: Map<string, string>;
  private readonly users: Map<string, string>;
  // Checked for an unknown user name, so it takes as long as a wrong password and doesn't reveal names.
  private readonly dummy: Promise<string> | null;
  private readonly needed: string[];

  constructor(
    private readonly s: Service,
    private readonly log: Log,
    private readonly secret: string,
  ) {
    this.keep = kept(s);
    this.labels = new Map(s.fields.map(f => [f.name, f.label]));
    this.users = new Map(formKind(s.login) === "users" ? parseUsers(s.login.users ?? "") : []);
    this.dummy = this.users.size ? hashPassword(randomBytes(16).toString("hex")) : null;
    this.needed = s.revoke ? [...placeholders(s.revoke)].filter(n => !Object.hasOwn(s.vars, n)) : [];
    const checks: Record<string, (values: Vars, clientName: string) => Promise<Grant>> = {
      users: values => this.byUsers(values),
      upstream: values => this.byUpstream(values),
      key: (values, clientName) => this.byKeyOrExchange(values, clientName),
    };
    const kind = formKind(s.login);
    const check = kind && (checks[kind] ?? checks.key)!;
    if (check) {
      this.form = (sent, clientName) => {
        const values = s.fields.map(f => [f.name, (f.trim ?? f.type !== "password") ? (sent[f.name] ?? "").trim() : (sent[f.name] ?? "")]);
        return check(Object.fromEntries(values) as Vars, clientName);
      };
    }
  }

  private trimmed(values: Vars): Vars {
    return Object.fromEntries(Object.entries(values).filter(([k]) => this.keep.has(k)));
  }

  private named(names: string[]): string {
    return names.map(n => this.labels.get(n)).join(", ");
  }

  private async reach(call: () => Promise<Answer>, what: string): Promise<Answer> {
    try {
      return await call();
    } catch (e) {
      if (e instanceof LoginRejected) {
        throw e;
      }
      this.log(`login check: ${what} is unreachable: ${(e as Error).name}`);
      throw new LoginRejected("The service is unreachable, try again later.");
    }
  }

  private async step(request: HttpRequest, vars: Vars, way: Way): Promise<Answer> {
    const r = await this.reach(() => send(request, vars), "the login URL");
    if (!r.ok) {
      throw new LoginRejected(refusal(this.s, r, way));
    }
    return r;
  }

  /** login.app: what `take` names in the app's answer, every one there and not empty. */
  private took(answer: unknown, paths: Record<string, string>, what: string): Vars {
    const out: Vars = {};
    for (const [name, path] of Object.entries(paths)) {
      const value = pick(answer, path);
      if ((typeof value !== "string" && typeof value !== "number") || String(value).trim() === "") {
        throw new LoginRejected(`${this.s.login.app!.name} gave no ${what} ('${path}'), so ${this.s.service_name} cannot call it as this person.`);
      }
      out[name] = name === "user" ? String(value).trim() : String(value);
    }
    return out;
  }

  private credential(): Record<string, string> {
    return Object.fromEntries(Object.entries(this.s.login.app!.take).filter(([n]) => n !== "user"));
  }

  /** The app's refresh token (a new one, or the one it keeps) and when the credential ends. */
  private lifetime(answer: Record<string, unknown>, refresh?: string): Vars {
    const out: Vars = {};
    const token = typeof answer.refresh_token === "string" && answer.refresh_token ? answer.refresh_token : refresh;
    if (token) {
      out[REFRESH] = token;
    }
    const expires = answer.expires_in;
    if (typeof expires === "number" && expires > 0) {
      out[EXPIRES] = String(Math.floor(Date.now() / 1000 + expires));
    }
    return out;
  }

  private byApp(answer: Record<string, unknown>): Grant {
    const app = this.s.login.app!;
    const { user } = this.took(answer, { user: app.take.user! }, "user name") as { user: string };
    const found = app.groups ? pick(answer, app.groups) : undefined;
    const groups = Array.isArray(found) ? found : [];
    if (!app.allowed_users.includes(user) && !app.allowed_groups.some(g => groups.includes(g))) {
      throw new LoginRejected(`${user} may not use ${this.s.service_name}.`);
    }
    return { user, ...this.took(answer, this.credential(), "credential"), ...account(this.secret, [user]), ...this.lifetime(answer) };
  }

  private async byKey(values: Vars): Promise<Grant> {
    const verify = this.s.login.verify!;
    await this.step(verify.request, values, verify);
    return this.trimmed(values);
  }

  private async byExchange(values: Vars, clientName: string): Promise<Grant> {
    const exchange = this.s.login.exchange!;
    const vars: Vars = { ...values, client_name: clientName.slice(0, MAX_CLIENT_NAME), date: today(), random: randomBytes(2).toString("hex") };
    for (const { request, take } of exchange.steps) {
      const r = await this.step(request, vars, exchange);
      Object.assign(vars, taken(r.json, take));
    }
    const names = this.s.fields.filter(f => exchange.fields.includes(f.name) && f.type !== "password").map(f => values[f.name] ?? "");
    return { ...this.trimmed(vars), ...account(this.secret, names) };
  }

  private missing(values: Vars, names: string[]): void {
    const empty = names.filter(n => !values[n]?.trim());
    if (empty.length) {
      throw new LoginRejected(`Also fill in: ${this.named(empty)}.`);
    }
  }

  /**
   * The upstream's credential, from one request with {user} (and at the sign-in {access_token}); with renew, and `expires_in` in the answer,
   * when it ends, so it is made again shortly before.
   */
  private async mint(inputs: Vars): Promise<Vars> {
    const credential = this.s.login.oidc!.credential!;
    const r = await this.reach(() => send(credential.request, inputs), "the credential URL");
    if (!r.ok) {
      throw new LoginRejected(`${this.s.service_name} refused to create a login for ${inputs.user} (HTTP ${r.status}).`);
    }
    const token = isObject(r.json) ? r.json[credential.token] : undefined;
    if (typeof token !== "string" || !token) {
      throw new LoginRejected(`The answer holds no '${credential.token}'.`);
    }
    const expires = isObject(r.json) ? r.json.expires_in : undefined;
    const out: Vars = { [credential.variable]: token };
    if (credential.renew && typeof expires === "number" && expires > 0) {
      out[EXPIRES] = String(Math.floor(Date.now() / 1000 + expires));
    }
    return out;
  }

  private async byUsers(values: Vars): Promise<Grant> {
    const name = (values.user ?? "").trim();
    const hash = this.users.get(name);
    const ok = await passwordMatches(hash ?? (await this.dummy)!, values.password ?? "");
    if (!ok || !hash) {
      throw new LoginRejected("Wrong user name or password.");
    }
    return { user: name };
  }

  private async byUpstream(values: Vars): Promise<Grant> {
    const s = this.s;
    const headers = { accept: "application/json, text/event-stream", "content-type": "application/json", ...headersFor(s, values) };
    const r = await this.reach(() => ask(s.upstream!, { method: "POST", headers, body: JSON.stringify(INITIALIZE) }), "the upstream");
    if (!r.ok) {
      throw new LoginRejected(`The service refused these credentials (HTTP ${r.status}).`);
    }
    return this.trimmed(values);
  }

  private async byKeyOrExchange(values: Vars, clientName: string): Promise<Grant> {
    const { verify, exchange } = this.s.login;
    if (!(verify && exchange)) {
      return verify ? this.byKey(values) : this.byExchange(values, clientName);
    }
    const [key, password] = [verify, exchange].map(way => way.fields.some(n => values[n]?.trim()));
    if (key === password) {
      throw new LoginRejected(`Fill in either ${this.named(verify.fields)}, or ${this.named(exchange.fields)}.`);
    }
    if (key) {
      this.missing(values, verify.fields);
      // only this way's values: the other way's empty fields are no part of the grant
      return this.byKey(only(values, verify.fields));
    }
    this.missing(
      values,
      exchange.fields.filter(n => !exchange.optional.includes(n)),
    );
    return this.byExchange(only(values, exchange.fields), clientName);
  }

  /** The provider's claims; a null grant means: allowed, and the key comes from the link. */
  async identity(claims: Record<string, unknown>): Promise<Grant | null> {
    const { oidc, app } = this.s.login;
    if (app) {
      return this.byApp(claims);
    }
    const claim = claims[oidc!.user_claim];
    const user = typeof claim === "string" ? claim.trim() : "";
    const groups = Array.isArray(claims.groups) ? claims.groups : [];
    if (!user) {
      throw new LoginRejected(`${oidc!.name} sent no ${oidc!.user_claim} for this account.`);
    }
    if (!oidc!.allowed_users.includes(user) && !oidc!.allowed_groups.some(g => groups.includes(g))) {
      throw new LoginRejected(`${user} may not use ${this.s.service_name}.`);
    }
    if (oidc!.link) {
      return null;
    }
    const { credential } = oidc!;
    if (!credential) {
      return { user };
    }
    const inputs: Vars = { user };
    if (usesAccessToken(this.s)) {
      const access = claims.access_token;
      if (typeof access !== "string" || !access) {
        throw new LoginRejected(`${oidc!.name} sent no access token to create the ${this.s.service_name} login.`);
      }
      inputs.access_token = access;
    }
    return { user, ...(await this.mint(inputs)), ...account(this.secret, [user]), ...(credential.renew ? { [RENEWABLE]: "1" } : {}) };
  }

  /** login.oidc.credential.renew: the grant with its credential made again; null when it can't be. */
  async remint(grant: Grant): Promise<Grant | null> {
    const credential = this.s.login.oidc?.credential;
    const user = grant.user;
    if (!credential?.renew || grant[RENEWABLE] !== "1" || !user) {
      return null;
    }
    const kept = Object.fromEntries(Object.entries(grant).filter(([k]) => k !== EXPIRES));
    return { ...kept, ...(await this.mint({ user })) };
  }

  /** Revokes the grant's credential with the config's `revoke` request, when the grant holds what that request needs. */
  async revoke(grant: Grant): Promise<void> {
    const s = this.s;
    // a pasted key has no id to revoke: it stays the person's
    if (s.revoke && this.needed.every(n => Object.hasOwn(grant, n))) {
      await send(s.revoke, computeVars(s.vars, grant));
    }
  }

  /** The grant of a raw token in the Authorization header; null when the config takes none. */
  raw(token: string): Grant | null {
    // the app decides whether it's valid
    return this.s.static_tokens && token ? { [this.s.static_tokens]: token } : null;
  }

  /** login.app: the grant with the credential from the app's refresh answer. */
  renew(grant: Grant, answer: Record<string, unknown>): Grant {
    const kept = Object.fromEntries(Object.entries(grant).filter(([k]) => k !== REFRESH && k !== EXPIRES));
    return { ...kept, ...this.took(answer, this.credential(), "credential"), ...this.lifetime(answer, grant[REFRESH]) };
  }
}

/** login.exchange: the variables one step's `take` names in its answer, every one there and not empty. */
function taken(json: unknown, paths: Record<string, string>): Vars {
  const out: Vars = {};
  for (const [name, path] of Object.entries(paths)) {
    let value: unknown;
    try {
      value = take(json, path);
    } catch (e) {
      if (e instanceof Ambiguous) {
        throw new LoginRejected(`The login answer holds more than one entry for '${path}'.`);
      }
      value = undefined;
    }
    if ((typeof value !== "string" && typeof value !== "number") || value === "") {
      throw new LoginRejected(`The login answer holds no '${path}'.`);
    }
    out[name] = String(value);
  }
  return out;
}

const only = (values: Vars, names: string[]): Vars => Object.fromEntries(names.map(n => [n, values[n] ?? ""]));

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
import { formKind, formWays, grantNames, parseUsers, type HttpRequest, type Service, type Way } from "./config.js";
import { computeVars, headersFor, isObject, pick, placeholders, render, renderJson, type Vars } from "./credentials.js";
import { hashPassword, passwordMatches } from "./password.js";
import { EXPIRES, REFRESH } from "./app.js";

/** The app says no; the message is shown on the login page. */
export class LoginRejected extends Error {}

export type Grant = Vars;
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

const send = (request: HttpRequest, vars: Vars): Promise<Answer> =>
  ask(render(request.url, vars), {
    method: request.method,
    headers: {
      ...(request.json ? { "content-type": "application/json" } : {}),
      ...Object.fromEntries(Object.entries(request.headers).map(([k, v]) => [k, render(v, vars)])),
    },
    ...(request.json ? { body: JSON.stringify(renderJson(request.json, vars)) } : {}),
  });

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

export function loginHooks(s: Service, log: Log, secret: string): Hooks {
  const keep = kept(s);
  const trimmed = (values: Vars): Vars => Object.fromEntries(Object.entries(values).filter(([k]) => keep.has(k)));
  const labels = new Map(s.fields.map(f => [f.name, f.label]));
  const named = (names: string[]) => names.map(n => labels.get(n)).join(", ");

  const reach = async (call: () => Promise<Answer>, what: string): Promise<Answer> => {
    try {
      return await call();
    } catch (e) {
      if (e instanceof LoginRejected) {
        throw e;
      }
      log(`login check: ${what} is unreachable: ${(e as Error).name}`);
      throw new LoginRejected("The service is unreachable, try again later.");
    }
  };
  const step = async (request: HttpRequest, vars: Vars, way: Way): Promise<Answer> => {
    const r = await reach(() => send(request, vars), "the login URL");
    if (!r.ok) {
      throw new LoginRejected(refusal(s, r, way));
    }
    return r;
  };

  const { verify, exchange, oidc, app } = s.login;

  // login.app: what `take` names in the app's answer, every one there and not empty.
  const took = (answer: unknown, paths: Record<string, string>, what: string): Vars => {
    const out: Vars = {};
    for (const [name, path] of Object.entries(paths)) {
      const value = pick(answer, path);
      if ((typeof value !== "string" && typeof value !== "number") || String(value).trim() === "") {
        throw new LoginRejected(`${app!.name} gave no ${what} ('${path}'), so ${s.service_name} cannot call it as this person.`);
      }
      out[name] = name === "user" ? String(value).trim() : String(value);
    }
    return out;
  };
  const credential = (): Record<string, string> => Object.fromEntries(Object.entries(app!.take).filter(([n]) => n !== "user"));
  /** The app's refresh token (a new one, or the one it keeps) and when the credential ends. */
  const lifetime = (answer: Record<string, unknown>, refresh?: string): Vars => {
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
  };
  const byApp = (answer: Record<string, unknown>): Grant => {
    const { user } = took(answer, { user: app!.take.user! }, "user name") as { user: string };
    const found = app!.groups ? pick(answer, app!.groups) : undefined;
    const groups = Array.isArray(found) ? found : [];
    if (!app!.allowed_users.includes(user) && !app!.allowed_groups.some(g => groups.includes(g))) {
      throw new LoginRejected(`${user} may not use ${s.service_name}.`);
    }
    return { user, ...took(answer, credential(), "credential"), ...account(secret, [user]), ...lifetime(answer) };
  };
  const byKey = async (values: Vars): Promise<Grant> => {
    await step(verify!.request, values, verify!);
    return trimmed(values);
  };
  const byExchange = async (values: Vars, clientName: string): Promise<Grant> => {
    const vars: Vars = { ...values, client_name: clientName.slice(0, MAX_CLIENT_NAME), date: today(), random: randomBytes(2).toString("hex") };
    for (const { request, take } of exchange!.steps) {
      const r = await step(request, vars, exchange!);
      for (const [name, path] of Object.entries(take)) {
        const value = pick(r.json, path);
        if ((typeof value !== "string" && typeof value !== "number") || value === "") {
          throw new LoginRejected(`The login answer holds no '${path}'.`);
        }
        vars[name] = String(value);
      }
    }
    const names = s.fields.filter(f => exchange!.fields.includes(f.name) && f.type !== "password").map(f => values[f.name] ?? "");
    return { ...trimmed(vars), ...account(secret, names) };
  };
  const only = (values: Vars, names: string[]): Vars => Object.fromEntries(names.map(n => [n, values[n] ?? ""]));
  const missing = (values: Vars, names: string[]) => {
    const empty = names.filter(n => !values[n]?.trim());
    if (empty.length) {
      throw new LoginRejected(`Also fill in: ${named(empty)}.`);
    }
  };

  /**
   * The upstream's credential, from one request with {user} (and at the sign-in {access_token}); with renew, and `expires_in` in the answer,
   * when it ends, so it is made again shortly before.
   */
  const mint = async (inputs: Vars): Promise<Vars> => {
    const credential = oidc!.credential!;
    const r = await reach(() => send(credential.request, inputs), "the credential URL");
    if (!r.ok) {
      throw new LoginRejected(`${s.service_name} refused to create a login for ${inputs.user} (HTTP ${r.status}).`);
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
  };

  const users = new Map(formKind(s.login) === "users" ? parseUsers(s.login.users ?? "") : []);
  // Checked for an unknown user name, so it takes as long as a wrong password and doesn't reveal names.
  const dummy = users.size ? hashPassword(randomBytes(16).toString("hex")) : null;

  const checks: Record<string, (values: Vars, clientName: string) => Promise<Grant>> = {
    users: async values => {
      const name = (values.user ?? "").trim();
      const hash = users.get(name);
      const ok = await passwordMatches(hash ?? (await dummy)!, values.password ?? "");
      if (!ok || !hash) {
        throw new LoginRejected("Wrong user name or password.");
      }
      return { user: name };
    },
    upstream: async values => {
      const headers = { accept: "application/json, text/event-stream", "content-type": "application/json", ...headersFor(s, values) };
      const r = await reach(() => ask(s.upstream!, { method: "POST", headers, body: JSON.stringify(INITIALIZE) }), "the upstream");
      if (!r.ok) {
        throw new LoginRejected(`The service refused these credentials (HTTP ${r.status}).`);
      }
      return trimmed(values);
    },
    key: async (values, clientName) => {
      if (!(verify && exchange)) {
        return verify ? byKey(values) : byExchange(values, clientName);
      }
      const [key, password] = [verify, exchange].map(way => way.fields.some(n => values[n]?.trim()));
      if (key === password) {
        throw new LoginRejected(`Fill in either ${named(verify.fields)}, or ${named(exchange.fields)}.`);
      }
      if (key) {
        missing(values, verify.fields);
        // only this way's values: the other way's empty fields are no part of the grant
        return byKey(only(values, verify.fields));
      }
      missing(
        values,
        exchange.fields.filter(n => !exchange.optional.includes(n)),
      );
      return byExchange(only(values, exchange.fields), clientName);
    },
  };
  const kind = formKind(s.login);
  const check = kind && (checks[kind] ?? checks.key)!;

  const needed = s.revoke ? [...placeholders(s.revoke)].filter(n => !Object.hasOwn(s.vars, n)) : [];

  // text fields are trimmed (a pasted code), passwords never are
  let form: Hooks["form"] = null;
  if (check) {
    form = (sent, clientName) => {
      const values = s.fields.map(f => [f.name, (f.trim ?? f.type !== "password") ? (sent[f.name] ?? "").trim() : (sent[f.name] ?? "")]);
      return check(Object.fromEntries(values) as Vars, clientName);
    };
  }
  return {
    form,
    async identity(claims) {
      if (app) {
        return byApp(claims);
      }
      const claim = claims[oidc!.user_claim];
      const user = typeof claim === "string" ? claim.trim() : "";
      const groups = Array.isArray(claims.groups) ? claims.groups : [];
      if (!user) {
        throw new LoginRejected(`${oidc!.name} sent no ${oidc!.user_claim} for this account.`);
      }
      if (!oidc!.allowed_users.includes(user) && !oidc!.allowed_groups.some(g => groups.includes(g))) {
        throw new LoginRejected(`${user} may not use ${s.service_name}.`);
      }
      if (oidc!.link) {
        return null;
      }
      const { credential } = oidc!;
      if (!credential) {
        return { user };
      }
      const inputs: Vars = { user };
      if (usesAccessToken(s)) {
        const access = claims.access_token;
        if (typeof access !== "string" || !access) {
          throw new LoginRejected(`${oidc!.name} sent no access token to create the ${s.service_name} login.`);
        }
        inputs.access_token = access;
      }
      return { user, ...(await mint(inputs)), ...account(secret, [user]), ...(credential.renew ? { [RENEWABLE]: "1" } : {}) };
    },
    async remint(grant) {
      const credential = oidc?.credential;
      const user = grant.user;
      if (!credential?.renew || grant[RENEWABLE] !== "1" || !user) {
        return null;
      }
      const kept = Object.fromEntries(Object.entries(grant).filter(([k]) => k !== EXPIRES));
      return { ...kept, ...(await mint({ user })) };
    },
    async revoke(grant) {
      // a pasted key has no id to revoke: it stays the person's
      if (s.revoke && needed.every(n => Object.hasOwn(grant, n))) {
        await send(s.revoke, computeVars(s.vars, grant));
      }
    },
    raw: token => (s.static_tokens && token ? { [s.static_tokens]: token } : null), // the app decides whether it's valid
    renew(grant, answer) {
      const kept = Object.fromEntries(Object.entries(grant).filter(([k]) => k !== REFRESH && k !== EXPIRES));
      return { ...kept, ...took(answer, credential(), "credential"), ...lifetime(answer, grant[REFRESH]) };
    },
  };
}

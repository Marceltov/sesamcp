// Configuration of the service: a few environment variables, and one YAML file for everything else (SESAMCP_CONFIG, default
// /config/sesamcp.yaml). The same file runs in both languages; docs/configuration.md describes it. `${NAME}` in it is replaced from the
// environment when it's loaded, so secrets stay out of the file.
import { readFileSync } from "node:fs";
import { dirname, extname, resolve } from "node:path";
import { parse as parseYaml } from "yaml";
import { z } from "zod";
import { has, isObject, placeholders, VAR_FUNCTIONS, type Json } from "./credentials.js";
import { yamlWhere } from "./urls.js";
import { IMAGE_TYPES, THEME_VARIABLES } from "./style.js";
import { allowedEntry, goodFrom, parseSmtp } from "./email.js";

export class ConfigError extends Error {}

export type Env = Record<string, string | undefined>;

const STRINGS = z.record(z.string(), z.string());
const LIST = z.array(z.string()).default([]);
const optional = <T extends z.ZodType>(t: T) => t.nullish().transform(v => v ?? undefined);

const FORM_FIELD = z
  .strictObject({
    name: z.string(),
    label: z.string(),
    type: z.enum(["text", "password", "email"]).default("text"),
    required: z.boolean().default(false),
    autocomplete: optional(z.string()),
    hint: optional(z.string()),
    icon: optional(z.enum(["key", "lock", "user", "mail"])),
    link: optional(z.strictObject({ text: z.string(), url: z.string() })),
    path: LIST,
    bullets: optional(z.strictObject({ label: z.string(), items: z.array(z.string()) })),
    inputmode: optional(z.string()),
    group: optional(z.string()),
    trim: optional(z.boolean()),
  })
  .refine(f => !f.link || /^https?:/i.test(f.link.url), "link must be an http(s) URL");
export type FormField = z.infer<typeof FORM_FIELD>;

// Colours, lengths and font lists; no ";", braces or angle brackets that could end the rule, and no url().
const SAFE_VALUE = /^[A-Za-z0-9#\s.,%()"'+\-/]+$/;
const SCHEME = STRINGS.default({}).superRefine((vars, ctx) => {
  for (const [name, value] of Object.entries(vars)) {
    if (!THEME_VARIABLES.includes(name)) {
      ctx.addIssue({ code: "custom", message: `unknown variable '${name}'; known: ${THEME_VARIABLES.join(", ")}` });
    } else if (!SAFE_VALUE.test(value) || /url\(/i.test(value)) {
      ctx.addIssue({ code: "custom", message: `value of '${name}' is not a plain CSS value: '${value}'` });
    }
  }
});

/** The upstream's design on the login pages. `logo` is the path of an image file, read once at startup and inlined. */
const THEME = z
  .strictObject({
    light: SCHEME,
    dark: SCHEME,
    logo: optional(z.string()),
    logo_ratio: optional(z.number()),
    logo_tint: z.boolean().default(true),
    logo_name: z.boolean().default(false),
  })
  .transform((t, ctx) => {
    if (!t.logo) {
      return { ...t, data: undefined as string | undefined };
    }
    const kind = IMAGE_TYPES[extname(t.logo).toLowerCase()];
    const bad = (message: string) => {
      ctx.addIssue({ code: "custom", message });
      return z.NEVER;
    };
    if (!kind) {
      return bad(`logo ${t.logo} is not an image file (.svg, .png, …)`);
    }
    if (!t.logo_ratio || t.logo_ratio <= 0) {
      return bad("a logo needs logo_ratio (its width divided by its height)");
    }
    try {
      return { ...t, data: `data:${kind};base64,${readFileSync(t.logo).toString("base64")}` as string | undefined };
    } catch (e) {
      return bad(`can't read the logo ${t.logo}: ${(e as NodeJS.ErrnoException).code}`);
    }
  });
export type Theme = z.infer<typeof THEME>;

const HTTP_REQUEST = z.strictObject({
  method: z.string().default("POST"),
  url: z.string(),
  headers: STRINGS.default({}),
  json: optional(z.record(z.string(), z.custom<Json>())),
});
export type HttpRequest = z.infer<typeof HTTP_REQUEST>;

/** The form's values are traded for a credential in one or more requests; each step's variables are there for the next one. */
const EXCHANGE = z.strictObject({
  steps: z.array(z.strictObject({ request: HTTP_REQUEST, take: STRINGS })).min(1),
  fields: LIST,
  optional: LIST,
  error: optional(z.string()),
  reason: LIST,
});
/** A pasted credential is checked with one request: a 2xx accepts it, and the form's values become the grant. */
const VERIFY = z.strictObject({
  // checking a key reads (GET /api/me); exchange's POST default would be wrong here
  request: z.preprocess(r => (isObject(r) && !has(r, "method") ? { ...r, method: "GET" } : r), HTTP_REQUEST),
  fields: LIST,
  error: optional(z.string()),
  reason: LIST,
});
export type Way = { error?: string | undefined; reason: string[] };

/** One request with the provider's access token and the user name, whose JSON answer holds the upstream's credential. */
const CREDENTIAL = z.strictObject({ request: HTTP_REQUEST, token: z.string(), variable: z.string().default("token"), renew: z.boolean().default(false) });
const OIDC = z.strictObject({
  issuer: z.string(),
  client_id: z.string(),
  client_secret: optional(z.string()),
  name: z.string().default("single sign-on"),
  scopes: z.array(z.string()).default(["openid", "profile", "email"]),
  user_claim: z.string().default("preferred_username"),
  allowed_groups: LIST,
  allowed_users: LIST,
  verify_tls: z.boolean().default(true),
  credential: optional(CREDENTIAL),
  link: z.boolean().default(false),
});
export type Oidc = z.infer<typeof OIDC>;

/**
 * The app is its own authorization server: the person signs in on the app's own page (authorization code with PKCE), and the app's answer
 * at its token endpoint holds a credential, which every call carries. `take`: variable -> dotted path; `user` is who it is, the rest the
 * credential.
 */
const APP = z.strictObject({
  authorize_url: z.string(),
  token: z.strictObject({ url: z.string(), style: z.enum(["json", "form"]).default("form") }),
  client_id: z.string(),
  client_secret: optional(z.string()),
  name: z.string().default("the app"),
  scopes: LIST,
  take: z.record(z.string(), z.string()).superRefine((take, ctx) => {
    const add = (message: string) => ctx.addIssue({ code: "custom", message });
    if (!has(take, "user")) {
      add("take needs user: who signed in");
    } else if (Object.keys(take).length < 2) {
      add("take needs the credential besides user, e.g. {token: access_token}");
    }
    const bad = Object.keys(take)
      .filter(n => !/^[A-Za-z_][A-Za-z0-9_]*$/.test(n))
      .sort();
    if (bad.length) {
      add(`take: ${bad.join(", ")} is no variable name`);
    }
  }),
  groups: optional(z.string()),
  allowed_groups: LIST,
  allowed_users: LIST,
  verify_tls: z.boolean().default(true),
});
export type App = z.infer<typeof APP>;

/** A code by email, typed into the browser that asked for it. */
const EMAIL = z
  .strictObject({
    // `${ALLOWED}` is a comma-separated text
    allowed: z.preprocess(v => (v === null || typeof v === "string" ? (v ?? "").split(",").filter(a => a.trim()) : v), z.array(z.string())),
    from: z.string(),
    smtp: z.string(),
    link: z.boolean().default(false),
  })
  .superRefine((e, ctx) => {
    const add = (message: string) => ctx.addIssue({ code: "custom", message });
    if (!e.allowed.length) {
      add("allowed is empty: nobody could sign in");
    }
    for (const a of e.allowed) {
      if (!allowedEntry(a)) {
        add(`allowed: '${a}' is no address and no @domain`);
      }
    }
    if (!goodFrom(e.from)) {
      add('from is an address, e.g. "Pets <login@example.com>"');
    }
    try {
      parseSmtp(e.smtp);
    } catch (why) {
      add((why as Error).message);
    }
  });

export const FORM_KINDS = ["users", "upstream", "exchange", "verify"] as const;
export type FormKind = (typeof FORM_KINDS)[number];

const LOGIN = z
  .strictObject({
    // `users: ${USERS}` with an empty variable is YAML null; it's an empty list, not a missing key.
    users: z.preprocess(v => (v === null ? "" : v), z.string().optional()),
    upstream: optional(z.record(z.string(), z.unknown())),
    exchange: optional(EXCHANGE),
    verify: optional(VERIFY),
    oidc: optional(OIDC),
    app: optional(APP),
    email: optional(EMAIL),
  })
  .superRefine((l, ctx) => {
    const forms = FORM_KINDS.filter(k => l[k] !== undefined);
    const add = (message: string) => ctx.addIssue({ code: "custom", message });
    if (forms.length > 1 && forms.join() !== "exchange,verify") {
      add("login takes at most one of users, upstream, exchange or verify (plus oidc); only verify and exchange go together");
    } else if (forms.length === 2 && !(l.verify?.fields.length && l.exchange?.fields.length)) {
      add("verify and exchange share the form: each needs its fields");
    } else if (!forms.length && !l.oidc && !l.app && !l.email) {
      add("login needs one of users, upstream, exchange, verify, oidc, app or email");
    }
    if ([l.oidc, l.app, l.email].filter(x => x !== undefined).length > 1) {
      add("login takes one of oidc, app or email, not two");
    }
  });
export const formKind = (l: z.infer<typeof LOGIN>): FormKind | undefined => FORM_KINDS.find(k => l[k] !== undefined);

const SPEC_SOURCE = z
  .strictObject({
    url: optional(z.string()),
    file: optional(z.string()),
    version_url: optional(z.string()),
    version_field: z.string().default("version"),
    version_header: optional(z.string()),
    template: optional(z.string()),
    bundled: optional(z.string()),
    wait: z.number().default(60),
  })
  .superRefine((s, ctx) => {
    if (!(s.url || s.file || (s.version_url && s.template) || s.bundled)) {
      ctx.addIssue({ code: "custom", message: "spec needs url, file, version_url with template, or bundled" });
    }
    if (!s.version_url !== !s.template) {
      ctx.addIssue({ code: "custom", message: "spec.version_url and spec.template go together" });
    }
  });
export type SpecSource = z.infer<typeof SPEC_SOURCE>;

function groups(pattern: string): number | undefined {
  try {
    return new RegExp(`${pattern}|`).exec("")!.length - 1;
  } catch {
    return undefined;
  }
}
/** A header with part of a spec value: the group `match` captures replaces each `{spec.…}`. */
const SPEC_HEADER = z.strictObject({ value: z.string(), match: z.string() }).superRefine((h, ctx) => {
  const n = groups(h.match);
  if (n !== 1) {
    ctx.addIssue({ code: "custom", message: n === undefined ? "match is not a regular expression" : "match needs exactly one group" });
  }
});

/** How much of a masked text stays readable: its first and last characters. */
const MASK = z.strictObject({ first: z.int().nonnegative().default(0), last: z.int().nonnegative().default(0) });
/** Field names taken out of the app's JSON answers, at any depth: removed, or masked but for a few characters. */
const REDACT = z.strictObject({ remove: LIST, mask: z.record(z.string(), MASK).default({}) }).superRefine((r, ctx) => {
  const both = r.remove.filter(k => Object.hasOwn(r.mask, k)).sort();
  if (both.length) {
    ctx.addIssue({ code: "custom", message: `${both.join(", ")} is both to remove and to mask` });
  }
});
export type Redact = z.infer<typeof REDACT>;

const OPEN_API = z
  .strictObject({
    spec: SPEC_SOURCE,
    api_url: z.string(),
    name: optional(z.string()),
    toolsets: optional(z.array(z.string())),
    toolset_prefix: z.string().default(""),
    never_exposed: LIST,
    guides: STRINGS.default({}),
    overlays: LIST,
    headers: z.record(z.string(), z.union([z.string(), SPEC_HEADER])).default({}),
    max_file_bytes: z
      .int()
      .positive()
      .default(10 * 1024 * 1024),
    max_upload_bytes: z
      .int()
      .positive()
      .default(50 * 1024 * 1024),
    // `${HOSTS:-}` is a comma-separated text
    fetch_hosts: z.preprocess(
      v => (v === null || v === undefined || typeof v === "string" ? (v ?? "").split(",") : v),
      z.array(z.string()).transform(hosts => hosts.map(h => h.trim().toLowerCase()).filter(Boolean)),
    ),
    fetch_private: z.boolean().default(false),
    read_only: LIST,
    destructive: LIST,
    not_destructive: LIST,
    open_world: LIST,
    // list a few tools that find and call the operations, instead of every operation (ADR 0008)
    discovery: z.boolean().default(false),
    // with discovery: operations also listed as tools of their own
    direct: LIST,
    redact: REDACT.default({ remove: [], mask: {} }),
  })
  .superRefine((o, ctx) => {
    if (o.direct.length && !o.discovery) {
      ctx.addIssue({ code: "custom", path: ["direct"], message: "openapi.direct needs openapi.discovery: without it every operation is a tool of its own" });
    }
    const clash = o.direct.filter(n => ["search_tools", "call_read", "call_write", "call_destructive"].includes(n)).sort();
    if (clash.length) {
      ctx.addIssue({ code: "custom", path: ["direct"], message: `openapi.direct names ${clash.join(", ")}, which is the name of a discovery tool` });
    }
  });
export type OpenApi = z.infer<typeof OPEN_API>;

const WEB_URL = z.url({ protocol: /^https?$/ });
const SERVICE = z
  .strictObject({
    service_name: z.string(),
    upstream: optional(z.string()),
    openapi: optional(OPEN_API),
    instructions: optional(z.string()),
    fields: z.array(FORM_FIELD).default([]),
    theme: optional(THEME),
    favicon: optional(WEB_URL),
    icons: z.array(z.strictObject({ src: WEB_URL, mime_type: optional(z.string()), sizes: optional(z.array(z.string())) })).default([]),
    permission_hint: optional(z.string()),
    login: LOGIN,
    messages: STRINGS.default({}),
    revoke: optional(HTTP_REQUEST),
    static_tokens: optional(z.string()),
    vars: z.record(z.string(), STRINGS).default({}),
    upstream_headers: STRINGS.default({}),
    health: optional(z.string()),
  })
  .superRefine((s, ctx) => {
    if ((s.upstream === undefined) === (s.openapi === undefined)) {
      ctx.addIssue({ code: "custom", message: "the config needs exactly one of upstream or openapi" });
    } else if (s.upstream !== undefined && (s.icons.length || s.permission_hint)) {
      ctx.addIssue({ code: "custom", message: "icons and permission_hint need openapi: a proxied server answers for itself" });
    }
  });
export type Service = z.infer<typeof SERVICE>;

export type Config = {
  service: Service;
  /** MCP_BASE_URL: the public URL. */
  baseUrl: string;
  /** MCP_OAUTH_SECRET: what the stored logins are sealed with. */
  secret: string;
  port: number;
  proxyHops: number;
};

/** `name:hash` entries separated by whitespace (argon2 hashes contain commas, never spaces). */
export function parseUsers(raw: string): Map<string, string> {
  const users = new Map<string, string>();
  for (const entry of raw.split(/\s+/).filter(Boolean)) {
    const at = entry.indexOf(":");
    if (at < 1 || at === entry.length - 1) {
      throw new ConfigError(`login.users: '${entry.slice(0, 12)}'… is not name:hash`);
    }
    users.set(entry.slice(0, at), entry.slice(at + 1));
  }
  return users;
}

/** How a character changes the depth of `${…}` braces. */
const BRACE_DEPTH: Record<string, number> = { "{": 1, "}": -1 };

/**
 * `${NAME}` and, as in a shell, `${NAME:-default}` (for unset or empty; the default may hold another reference). A value from the
 * environment is inserted as it is, never expanded again.
 */
function substitute(text: string, env: Env): string {
  const ref = /\$\{([A-Za-z_][A-Za-z0-9_]*)(\}|:-)/g;
  let out = "";
  let at = 0;
  for (let m = ref.exec(text); m; m = ref.exec(text)) {
    out += text.slice(at, m.index);
    const name = m[1]!;
    at = ref.lastIndex;
    if (m[2] === "}") {
      const value = env[name];
      if (value === undefined) {
        throw new ConfigError(`the config file references \${${name}}, which is not set`);
      }
      out += value;
      continue;
    }
    let end = at;
    let depth = 1;
    while (depth) {
      if (end >= text.length) {
        throw new ConfigError(`the config file's \${${name}:-… has no closing brace`);
      }
      depth += BRACE_DEPTH[text[end]!] ?? 0;
      end++;
    }
    out += env[name] || substitute(text.slice(at, end - 1), env);
    ref.lastIndex = at = end;
  }
  return out + text.slice(at);
}

/** The variables each way through the form gives. */
export function formWays(s: Service): Set<string>[] {
  const every = s.fields.map(f => f.name);
  const ways: Set<string>[] = [];
  const { verify, exchange } = s.login;
  const of = (fields: string[]) => (fields.length ? fields : every);
  if (verify) {
    ways.push(new Set(of(verify.fields)));
  }
  if (exchange) {
    ways.push(new Set([...of(exchange.fields), ...exchange.steps.flatMap(step => Object.keys(step.take))]));
  }
  return ways.length ? ways : [new Set(every)];
}

const inAll = (ways: Set<string>[]): Set<string> => ways.reduce((a, b) => new Set([...a].filter(n => b.has(n))));

// What a login through the form produces; never a password of `users`: the upstream doesn't need it.
const formGrantNames = (s: Service): Set<string> => (formKind(s.login) === "users" ? new Set(["user"]) : inAll(formWays(s)));

/** The variables every grant holds, before `vars` are derived: with two ways in, only what both give. */
export function grantNames(s: Service): Set<string> {
  const ways: Set<string>[] = [];
  const { oidc, app, email } = s.login;
  if (formKind(s.login)) {
    ways.push(formGrantNames(s));
  }
  // a raw token is all such a request brings
  if (s.static_tokens) {
    ways.push(new Set([s.static_tokens]));
  }
  if (oidc) {
    let linked: Iterable<string> = [];
    if (oidc.link) {
      linked = formGrantNames(s);
    } else if (oidc.credential) {
      linked = [oidc.credential.variable];
    }
    ways.push(new Set(["user", ...linked]));
  }
  if (app) {
    ways.push(new Set(Object.keys(app.take)));
  }
  if (email) {
    ways.push(email.link ? formGrantNames(s) : new Set(["email"]));
  }
  return inAll(ways);
}

// What every exchange may use besides the form: the connecting app's name, today, four random hex digits.
const LOGIN_INPUTS = ["client_name", "date", "random"];

function known(where: string, value: unknown, names: Set<string>): void {
  let used: Set<string>;
  try {
    used = placeholders(value);
  } catch (e) {
    throw new ConfigError(`${where}: ${(e as Error).message}`);
  }
  const unknown = [...used].filter(n => !names.has(n)).sort();
  if (unknown.length) {
    throw new ConfigError(
      `${where} uses ${unknown.map(n => `{${n}}`).join(", ")}, which is not defined here (known: ${[...names].sort().join(", ") || "none"})`,
    );
  }
}

function check(s: Service): void {
  const { login } = s;
  const form = formKind(login);
  const fail = (message: string): never => {
    throw new ConfigError(message);
  };
  const { oidc, app, email, verify, exchange } = login;
  if (app && !app.allowed_groups.length && !app.allowed_users.length) {
    fail("login.app needs allowed_groups or allowed_users: otherwise everyone with an account at the app would get in");
  }
  if (app?.allowed_groups.length && !app.groups) {
    fail("login.app.allowed_groups needs groups: where the answer names the person's groups");
  }
  if (oidc) {
    if (!oidc.allowed_groups.length && !oidc.allowed_users.length) {
      fail("login.oidc needs allowed_groups or allowed_users: otherwise everyone with an account at the provider would get in");
    }
    if (oidc.link && !form) {
      fail("login.oidc.link needs a form check (verify, exchange or users): the form is how a key is linked once");
    }
    if (oidc.link && oidc.credential) {
      fail("login.oidc: link and credential exclude each other (the credential comes from the provider, or is linked once)");
    }
  }
  if (email) {
    if (email.link && !form) {
      fail("login.email.link needs a form check (verify, exchange or users): the form is how a key is linked once");
    }
    if (!email.link && s.fields.some(f => f.name === "email")) {
      fail("with login.email no field may be called email: what somebody typed there would reach the app as the address they proved");
    }
  }
  if (!form) {
    let [way, who, asks] = ["email", "someone with a code", "the code says"];
    if (oidc) {
      [way, who, asks] = ["oidc", "someone the provider signed in", "the provider asks"];
    } else if (app) {
      [way, who, asks] = ["app", "someone the app signed in", "the app asks"];
    }
    if (s.fields.length) {
      fail(`fields can't be used with login.${way} alone: ${asks} who you are`);
    }
    if (s.static_tokens) {
      fail(`static_tokens can't be used with login.${way} alone: only ${who} may get through`);
    }
  } else if (!s.fields.length) {
    fail("fields is empty: the login form needs at least one field");
  }
  if (s.openapi && form === "upstream") {
    fail("login.upstream checks a login with the upstream MCP server; with openapi use login.verify");
  }
  if (form === "users") {
    if (s.static_tokens) {
      fail("static_tokens can't be used with login.users: the upstream has no login of its own, so a raw token would let anyone in");
    }
    const users = parseUsers(login.users ?? "");
    if (!users.size) {
      fail("login.users holds no users");
    }
    for (const [name, hash] of users) {
      if (!hash.startsWith("$argon2id$")) {
        fail(`login.users: the hash for '${name}' is not argon2id (make one with \`sesamcp hash\`)`);
      }
    }
  }
  const every = new Set(s.fields.map(f => f.name));
  for (const [way, names] of [
    ["verify", verify?.fields ?? []],
    ["exchange", exchange?.fields ?? []],
  ] as const) {
    const unknown = names.filter(n => !every.has(n)).sort();
    if (unknown.length) {
      fail(`login.${way}.fields names ${unknown.join(", ")}, which is no field of the form`);
    }
  }
  if (verify && exchange) {
    const shared = verify.fields.filter(n => exchange.fields.includes(n)).sort();
    if (shared.length) {
      fail(`login.verify and login.exchange both use ${shared.join(", ")}: which one the person meant must show in the fields they filled`);
    }
  }
  if (s.openapi) {
    const ours = new Set([...Object.keys(s.upstream_headers).map(h => h.toLowerCase()), "authorization"]);
    const clash = Object.keys(s.openapi.headers)
      .map(h => h.toLowerCase())
      .filter(h => ours.has(h));
    if (clash.length) {
      fail(`openapi.headers sets ${clash.sort().join(", ")}, which carries the person's credential`);
    }
  }
  const names = grantNames(s);
  for (const [name, definition] of Object.entries(s.vars)) {
    const fns = Object.keys(definition);
    if (fns.length !== 1 || !has(VAR_FUNCTIONS, fns[0]!)) {
      fail(`vars.${name}: one of ${Object.keys(VAR_FUNCTIONS).join(", ")} expected, e.g. {base64: "{user}:{token}"}`);
    }
    known(`vars.${name}`, definition, names);
    names.add(name);
  }
  known("upstream_headers", s.upstream_headers, names);
  const ways = formWays(s);
  if (s.revoke) {
    // what only an exchange gave may be used too: a login without it is not revoked (login.ts)
    known("revoke", s.revoke, new Set([...names, ...ways.flatMap(w => [...w])]));
    if (verify) {
      const minted = exchange ? exchange.steps.flatMap(step => Object.keys(step.take)).filter(n => !ways[0]!.has(n)) : [];
      const used = placeholders(s.revoke);
      if (!minted.some(n => used.has(n))) {
        fail("revoke would also revoke a key the person pasted: use a variable only login.exchange takes, e.g. the new key's id");
      }
    }
  }
  if (oidc?.credential) {
    known("login.oidc.credential.request", oidc.credential.request, new Set(["access_token", "user"]));
    if (oidc.credential.renew && placeholders(oidc.credential.request).has("access_token")) {
      fail(
        "login.oidc.credential.renew: the request uses {access_token}, and the provider's access token is never kept, so the credential can only be made at the sign-in; renew needs a request with only {user}, the environment and literals",
      );
    }
  }
  if (exchange) {
    const have = new Set([...(exchange.fields.length ? exchange.fields : every), ...LOGIN_INPUTS]);
    exchange.steps.forEach((step, n) => {
      known(`login.exchange.steps.${n}.request`, step.request, have);
      for (const name of Object.keys(step.take)) {
        have.add(name);
      }
    });
  }
  if (verify) {
    known("login.verify.request", verify.request, verify.fields.length ? new Set(verify.fields) : every);
  }
}

// Files the config names are relative to it, wherever the process was started.
function resolvePaths(data: unknown, base: string): void {
  const at = (...keys: string[]): unknown => keys.reduce<unknown>((node, k) => (isObject(node) ? node[k] : undefined), data);
  const fix = (node: unknown, key: string) => {
    if (isObject(node) && typeof node[key] === "string") {
      node[key] = resolve(base, node[key]);
    }
  };
  fix(at("theme"), "logo");
  fix(at("openapi", "spec"), "file");
  fix(at("openapi", "spec"), "bundled");
  const openapi = at("openapi");
  if (isObject(openapi) && Array.isArray(openapi.overlays)) {
    openapi.overlays = openapi.overlays.map(p => resolve(base, String(p)));
  }
}

function problems(issues: z.core.$ZodIssue[], at: PropertyKey[] = []): string[] {
  return issues.flatMap(i => {
    const path = [...at, ...i.path];
    if (i.code === "unrecognized_keys") {
      return i.keys.map(k => `${[...path, k].join(".")}: not a key of the config`);
    }
    // a text or an object: the object's problems say more
    if (i.code === "invalid_union") {
      return problems(i.errors.at(-1) ?? [], path);
    }
    return [`${path.join(".") || "file"}: ${i.message}`];
  });
}

const reason = (e: unknown): string => (e as NodeJS.ErrnoException).code ?? (e as Error).message;

export function loadServiceConfig(path: string, env: Env): Service {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch (e) {
    throw new ConfigError(`can't read the config file ${path} (SESAMCP_CONFIG): ${reason(e)}`);
  }
  let data: unknown;
  const filled = substitute(text, env);
  try {
    data = parseYaml(filled, { version: "1.1" });
  } catch (e) {
    // Where, without the line itself: the values from the environment stand in it.
    throw new ConfigError(`${path} is not valid YAML${yamlWhere(e)}`);
  }
  resolvePaths(data, dirname(resolve(path)));
  const parsed = SERVICE.safeParse(data ?? {});
  if (!parsed.success) {
    throw new ConfigError(`${path}: ${problems(parsed.error.issues).join("; ")}`);
  }
  check(parsed.data);
  return parsed.data;
}

function required(env: Env, name: string, why: string): string {
  const value = env[name]?.trim();
  if (!value) {
    throw new ConfigError(`${name} is not set: ${why}`);
  }
  return value;
}

const LOOPBACK = ["localhost", "127.0.0.1", "[::1]"];

export function loadConfig(env: Env): Config {
  const why = "the service's public URL, which is also the OAuth issuer, e.g. https://mcp.example.com";
  const baseUrl = required(env, "MCP_BASE_URL", why).replace(/\/+$/, "");
  const u = URL.canParse(baseUrl) ? new URL(baseUrl) : null;
  const safe = u && (u.protocol === "https:" || (u.protocol === "http:" && LOOPBACK.includes(u.hostname)));
  // Better Auth, the pages and the metadata are served at the root of the address.
  if (!safe || u.search || u.hash || u.pathname !== "/" || u.username) {
    throw new ConfigError(`MCP_BASE_URL='${baseUrl}' is not a valid OAuth issuer (https, no path, query or fragment; plain http only for localhost)`);
  }
  const secret = required(env, "MCP_OAUTH_SECRET", "it seals the stored logins; generate one with `openssl rand -hex 32`");
  const raw = env.MCP_PORT?.trim() || "8081";
  if (!/^\d{1,5}$/.test(raw)) {
    throw new ConfigError(`MCP_PORT must be an integer, got '${raw}'`);
  }
  const hops = env.MCP_PROXY_HOPS?.trim() || "1"; // how many proxies stand before the service: whose entry in X-Forwarded-For is the client
  if (!/^[1-9]$/.test(hops)) {
    throw new ConfigError(`MCP_PROXY_HOPS must be a number from 1 to 9, got '${hops}'`);
  }
  return {
    service: loadServiceConfig(env.SESAMCP_CONFIG?.trim() || "/config/sesamcp.yaml", env),
    baseUrl: u.origin,
    secret,
    port: Number(raw),
    proxyHops: Number(hops),
  };
}

export const allowedHosts = (env: Env): string[] =>
  (env.MCP_ALLOWED_HOSTS ?? "")
    .split(",")
    .map(h => h.trim().toLowerCase())
    .filter(Boolean);

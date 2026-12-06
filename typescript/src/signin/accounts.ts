// Sign-in: Better Auth, as the Better Auth and Sign-in conventions set it up, with its tables in their own file, auth.sqlite next to the
// app's database, so a backup or export of the app's data holds no sessions or tokens. The app passes its
// env prefix, name, API-token prefix, sign-in pages and mail texts.
//   - People sign in with a code mailed to them (with a link to sign in by in the same mail, outside an MCP or script sign-in), with a
//     passkey they added while signed in, or through the providers <PREFIX>_OIDC_<NAME>_* names (GitHub, Google and Apple built in, any
//     other OIDC provider through genericOAuth). Only a verified email on <PREFIX>_ALLOWED_EMAILS gets in; an empty list lets nobody in.
//     An address taken off the list loses its sessions and OAuth grants at the next start.
//   - A person is one account, named by its verified email address. Nothing a provider claims about a username counts, so no two
//     providers can name one person differently.
//   - MCP clients sign in through OAuth (@better-auth/mcp), with access tokens bound to /mcp; scripts likewise, with tokens bound to
//     /api/v1, or with an API token (@better-auth/api-key) that works on /api/v1 only (sesamcp/tokens).
// Where this differs from Better Auth's defaults: codes and links are stored hashed; no bearer or device-authorization plugin; telemetry
// off; a provider's refusal is logged with the provider's name.
import { AsyncLocalStorage } from "node:async_hooks";
import { randomBytes } from "node:crypto";
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { apiKey } from "@better-auth/api-key";
import { defineRequestState, getCurrentAdapter } from "@better-auth/core/context";
import type { DBFieldAttribute } from "@better-auth/core/db";
import { passkey } from "@better-auth/passkey";
import BetterSqlite3 from "better-sqlite3";
import { betterAuth, type BetterAuthOptions } from "better-auth";
import { APIError, createAuthMiddleware } from "better-auth/api";
import { getMigrations } from "better-auth/db/migration";
import { emailOTP } from "better-auth/plugins/email-otp";
import { genericOAuth } from "better-auth/plugins/generic-oauth";
import { magicLink } from "better-auth/plugins/magic-link";
import { ACCESS_TOKEN_SECONDS, DISABLED_PATHS, oauthPlugins } from "../mcp/oauth.js";
import { emailAllowed } from "./allow.js";
import { mailLanguage, smtpMailer, type MailTexts, type Mailer, type Smtp } from "./mail.js";

/** A provider from <PREFIX>_OIDC_<NAME>_*: `issuer` is null for GitHub, Google and Apple, which Better Auth knows itself. */
export type Provider = { id: string; label: string; clientId: string; clientSecret: string; issuer: string | null };

/** The sign-in settings, as signInFromEnv reads them from the environment. */
export type SignInSettings = {
  prefix: string; // the app's env prefix, without the underscore: MYAPP, …
  appName: string;
  secret: string;
  baseUrl: string; // PUBLIC_URL, without a trailing slash
  file: string; // auth.sqlite, in DATA_DIR
  jwksUrl: string; // where /mcp fetches the keys its tokens are checked with: this process itself, not through the proxy
  allowed: string[]; // addresses and @domain entries, lowercase
  providers: Provider[];
  smtp: Smtp | null;
  mailer?: Mailer; // tests catch the mail here; else SMTP
  devUser: string | null; // <PREFIX>_DEV_USER: everyone is this person without signing in (development only)
  passkey: { rpName: string }; // the name a passkey prompt shows
  log: (line: string) => void;
};

/**
 * A field the app adds to the user (Better Auth's `user.additionalFields`), such as a person's chosen time zone. Every such field is
 * optional: accounts made before it existed have none, and no way of signing in asks for it. `input` says whether the person may set it
 * themselves through Better Auth's update-user endpoint (`/api/auth/update-user`); it defaults to `false`, where only the app's server
 * side (`auth.$context`'s adapter) writes it.
 */
export type UserField = Omit<DBFieldAttribute, "required" | "input"> & { input?: boolean };

/** The app's fields on the user, by name. */
export type UserFields = Record<string, UserField>;

/** No fields of the app's own: the user is Better Auth's alone. */
export type NoUserFields = Record<never, UserField>;

/** The fields as Better Auth gets them: optional, and settable by the person only where the app said `input: true`. */
export type BetterAuthUserFields<F extends UserFields> = {
  [K in keyof F]: Omit<F[K], "input"> & { type: F[K]["type"]; required: false; input: F[K] extends { input: true } ? true : false };
};

/** The user's own fields in Better Auth's schema and those of Sesamcp's plugins: an app's field may not take one of these names. */
const TAKEN_USER_FIELDS = new Set(["id", "name", "email", "emailVerified", "image", "createdAt", "updatedAt"]);

function betterAuthUserFields<F extends UserFields>(fields: F | undefined): BetterAuthUserFields<F> {
  const out: Record<string, DBFieldAttribute> = {};
  for (const [name, field] of Object.entries(fields ?? {})) {
    if (TAKEN_USER_FIELDS.has(name)) {
      throw new Error(`userFields: "${name}" is one of Better Auth's own user fields`);
    }
    if (!/^[A-Za-z][A-Za-z0-9]*$/.test(name)) {
      throw new Error(`userFields: "${name}" must be a camelCase name of letters and digits`);
    }
    if ("required" in field) {
      throw new Error(`userFields.${name}: every user field is optional, so "required" is not taken`);
    }
    out[name] = { ...field, required: false, input: field.input === true };
  }
  return out as BetterAuthUserFields<F>;
}

/** What an app adds to the settings: its API token prefix, its mail texts, its pages, and its own user fields. */
export type OpenAuthOptions<F extends UserFields = NoUserFields> = {
  /** API tokens start with this (`app_`, `nbx_`), so a bearer is told apart from an OAuth access token at a glance, and by a scanner. */
  apiTokenPrefix: string;
  /** The sign-in mail in each language the app speaks; the first is the fallback. */
  texts: Record<string, MailTexts>;
  /** The app's sign-in and consent pages. */
  pages?: { signIn?: string; consent?: string };
  /**
   * The language of the sign-in mail, from the headers of the request that asked for the code: one of the keys of `texts` (anything else
   * gets the first). Default: the reader's Accept-Language (`mailLanguage`). An app with a language switch passes the same pick its pages
   * use, so the mail speaks the language the page did.
   */
  languageOf?: (headers: Headers) => string;
  /**
   * Fields the app adds to the user, such as `{ timeZone: { type: "string", input: true } }`: a column of the user table in auth.sqlite,
   * added at start to an existing one, and part of the user that sessions and `auth.api` return. Optional, and not settable by the person
   * unless `input: true` (see UserField).
   */
  userFields?: F;
};

export { ACCESS_TOKEN_SECONDS };

/** Days an API token lives unless its maker chooses otherwise, and the most they may choose. */
export const API_TOKEN_DAYS = { default: 90, max: 365 };

/** The resource an API token's permissions name: `{ api: ["read"] }` or `{ api: ["read", "write"] }`. */
export const API_TOKEN_RESOURCE = "api";

/**
 * Only a path of this instance: never another host (two slashes, or a slash and a backslash, before a name), so a link can't lead off
 * the app. Control characters are refused too: browsers strip a tab or newline, so a slash, a tab and a slash would become two slashes.
 */
export function safeNext(next: unknown): string {
  if (typeof next !== "string" || /\p{Cc}/u.test(next)) {
    return "/";
  }
  return next.startsWith("/") && !next.startsWith("//") && !next.startsWith("/\\") ? next : "/";
}

// Whether this request comes from a sign-in page an MCP client sent the browser to: its signed query comes along (the browser client
// adds it to every request from that page). The body the endpoints see has it stripped, so a hook notes it.
const OAUTH_SIGN_IN = defineRequestState(() => false);

/**
 * Why Sesamcp refused a sign-in, in place of Better Auth's "unable to create user": the sign-in page tells the person (and whoever sets
 * up the provider) what is wrong. `email_not_verified` is the one that is hard to find otherwise: a provider that doesn't send
 * `email_verified: true` signs nobody in.
 */
export type Refusal = "email_not_verified" | "email_not_allowed";
const REFUSAL = defineRequestState((): Refusal | null => null);

/**
 * Whether the sign-in mail of this request went out. Better Auth awaits the mail but swallows its failure and answers `{success: true}`,
 * so the page said "code sent" when nothing was: the send notes the failure here, and the after hook answers the request with an error
 * instead (502 `MAIL_NOT_SENT`; 400 `EMAIL_SIGN_IN_OFF` when this instance mails nothing). Until a mail goes out again, an address not on the
 * list is answered MAIL_NOT_SENT too; one whose mailer can check its server (`Mailer.verify`) is answered by that check.
 */
const MAIL_PROBLEM = defineRequestState((): "failed" | "off" | null => null);

/** What a sign-in page is told when its code was not mailed: `code` is what it tells the cases apart by. */
export const MAIL_NOT_SENT = { status: 502, code: "MAIL_NOT_SENT", message: "The sign-in mail could not be sent" } as const;

async function refuse(s: SignInSettings, why: Refusal, what: string): Promise<false> {
  await REFUSAL.set(why).catch(() => {});
  let reason = `the address is not on ${s.prefix}_ALLOWED_EMAILS`;
  if (why === "email_not_verified") {
    reason = "the provider did not send email_verified: true for the address (in Authentik: the email scope mapping)";
  }
  s.log(`sign-in: refused ${what}: ${reason}`);
  return false;
}

/** A request state's value, or `fallback` outside a request (a server-side call, such as an e2e setup's). */
async function stateOr<T>(state: { get(): Promise<T> }, fallback: T): Promise<T> {
  try {
    return await state.get();
  } catch {
    return fallback;
  }
}

// A sign-in link is made only while a code mail is being written, and goes into that mail: the link plugin's own endpoint, called from
// anywhere else, mails nothing.
const LINK_FOR = new AsyncLocalStorage<{ url?: string }>();

const UNTRACKED = { ipAddress: "", userAgent: "" };

/** An OAuth error code as the sign-in page may show it and the log may hold it: anything else in a query is anyone's to write. */
export const OAUTH_CODE = /^[a-z][a-z0-9_.-]{0,63}$/i;

type Lookup = { findOne(q: { model: string; where: { field: string; value: string }[] }): Promise<Record<string, unknown> | null> };

/**
 * The adapter of the transaction a hook runs in, if any: Better Auth creates a user, its account and its session in one transaction on
 * the one SQLite connection, so a query through the plain adapter would wait for it forever.
 */
async function adapterIn(ctx: unknown): Promise<Lookup | null> {
  const plain = (ctx as { context?: { adapter?: unknown } } | null | undefined)?.context?.adapter;
  return plain ? ((await getCurrentAdapter(plain as Parameters<typeof getCurrentAdapter>[0])) as unknown as Lookup) : null;
}

/** Who may sign in, checked again whenever a user or a session is made: Better Auth's database hooks. */
function databaseHooks(s: SignInSettings, database: BetterSqlite3.Database) {
  return {
    user: {
      create: {
        // Who may sign in: a verified address on the list, whichever way it arrives (a provider that doesn't say the address is
        // verified is refused). `false` refuses: Better Auth then sends a provider sign-in back to the sign-in page with an error
        // code, where a thrown error would end on a bare JSON answer.
        before: async (user: { email: string; emailVerified: boolean }) => {
          if (!emailAllowed(s.allowed, user.email)) {
            return refuse(s, "email_not_allowed", "a new account");
          }
          if (!user.emailVerified) {
            return refuse(s, "email_not_verified", "a new account");
          }
          return { data: user };
        },
      },
    },
    session: {
      create: {
        // The allowlist and the verified address hold at every sign-in, not only the first: an address taken off the list can't sign
        // in again, by code, link, provider or passkey. Better Auth writes the client's address and browser into every session;
        // nothing reads them, so neither is stored.
        // Outside a request (a server-side call, with no hook context) there is no transaction adapter; the connection itself is asked
        // then, which sees what any open transaction on it wrote. The check never skips itself.
        before: async (session: Record<string, unknown>, ctx: unknown) => {
          const adapter = await adapterIn(ctx);
          const id = String(session.userId);
          let user: Record<string, unknown> | null;
          if (adapter) {
            user = await adapter.findOne({ model: "user", where: [{ field: "id", value: id }] });
          } else {
            user = (database.prepare(`select "email", "emailVerified" from "user" where "id" = ?`).get(id) as Record<string, unknown> | undefined) ?? null;
          }
          if (!user || !emailAllowed(s.allowed, String(user.email))) {
            return refuse(s, "email_not_allowed", "a session");
          }
          if (!user.emailVerified) {
            return refuse(s, "email_not_verified", "a session");
          }
          return { data: { ...session, ...UNTRACKED } };
        },
      },
      update: { before: async (session: Record<string, unknown>) => ({ data: { ...session, ...UNTRACKED } }) },
    },
  };
}

/** What a request may reach before Better Auth answers it, and what the log learns of a provider's refusal. */
function beforeHook(s: SignInSettings) {
  return createAuthMiddleware(async ctx => {
    // API tokens are made, listed and revoked only through Sesamcp (sesamcp/tokens), with its checks of name, scope and lifetime:
    // the plugin's own endpoints answer server-side calls only, never a request from outside.
    if (ctx.path.startsWith("/api-key/") && ctx.request) {
      throw new APIError("NOT_FOUND");
    }
    if ((ctx.body as { oauth_query?: unknown } | undefined)?.oauth_query) {
      await OAUTH_SIGN_IN.set(true);
    }
    // A provider that refused the sign-in says so at the callback; Better Auth sends that on to the sign-in page as `?error=`, and the
    // log gets one line naming the provider, so a misconfigured provider shows here, not only in the provider's own logs. Only the
    // code is logged, never its free-text description. A POST callback (Apple's) is turned into this GET first.
    if (ctx.path === "/callback/:id" && ctx.method === "GET") {
      const error = (ctx.query as { error?: unknown } | undefined)?.error;
      if (typeof error === "string" && error) {
        const id = String((ctx.params as { id?: unknown } | undefined)?.id ?? "");
        const code = OAUTH_CODE.test(error) ? error : "unknown_error";
        s.log(`sign-in: refused by provider ${providerName(s, id)}: ${code}`);
      }
    }
  });
}

/** The answers Better Auth gives, changed where a sign-in mail failed, a session's address is no longer listed, or a hook refused. */
function afterHook(s: SignInSettings) {
  return createAuthMiddleware(async ctx => {
    if (ctx.path === "/email-otp/send-verification-otp") {
      const problem = await stateOr(MAIL_PROBLEM, null);
      if (problem === "failed") {
        throw new APIError("BAD_GATEWAY", { message: MAIL_NOT_SENT.message, code: MAIL_NOT_SENT.code });
      }
      if (problem === "off") {
        throw new APIError("BAD_REQUEST", { message: "Sign-in by email is off on this instance", code: "EMAIL_SIGN_IN_OFF" });
      }
    }
    // A session whose address is no longer on the list is no session: it is deleted when it shows up. (The list is read at start,
    // and openAuth sweeps such sessions then; this catches any that slipped past.)
    if (ctx.path === "/get-session") {
      const found = ctx.context.returned as { session?: { token?: string }; user?: { email?: string } } | null | undefined;
      const unlisted = !!found?.user?.email && !emailAllowed(s.allowed, found.user.email);
      const token = found?.session?.token;
      if (unlisted && token) {
        await ctx.context.internalAdapter.deleteSession(token);
      }
      if (unlisted) {
        return ctx.json(null);
      }
    }
    // A provider's callback that a hook below refused goes back to the sign-in page with the reason as its error code.
    const why = await stateOr(REFUSAL, null);
    if (!why) {
      return undefined;
    }
    const returned = ctx.context.returned as { headers?: Headers } | undefined;
    const location = returned?.headers?.get("location") ?? ctx.context.responseHeaders?.get("location");
    if (!location) {
      return undefined;
    }
    const to = new URL(location, s.baseUrl);
    if (!to.searchParams.has("error")) {
      return undefined;
    }
    to.searchParams.set("error", why);
    throw ctx.redirect(to.origin === new URL(s.baseUrl).origin ? to.pathname + to.search : to.toString());
  });
}

/**
 * Sends the sign-in codes, and remembers whether the last sign-in mail failed. While it did, every request for a code or link is answered
 * MAIL_NOT_SENT, an address on the list or not: answering only the listed ones with the failure would tell a stranger who may sign in. The
 * next mail that goes out clears it.
 */
class CodeMail {
  private failing = false;

  constructor(
    private readonly s: SignInSettings,
    private readonly mail: Mailer | null,
    private readonly link: (email: string, headers: Headers | undefined) => Promise<string | undefined>,
    private readonly languageOf: (headers: Headers | undefined) => string,
  ) {}

  /** Better Auth's sendVerificationOTP: mails a sign-in code, and to an address that may not sign in only seems to. */
  async send({ email, otp, type }: { email: string; otp: string; type: string }, ctx?: { request?: Request }): Promise<void> {
    if (type !== "sign-in") {
      return;
    }
    if (!this.mail) {
      await MAIL_PROBLEM.set("off").catch(() => {});
      return;
    }
    // No mail to an address that may not sign in: nobody can use the app to send mail to strangers. Its answer is the one a listed
    // address would get now: a mailer that can check its server is asked (which also takes about as long as a send), so the answer
    // follows the server, not the last listed send; one that can't falls back to that send's result.
    if (!emailAllowed(this.s.allowed, email)) {
      if (this.mail.verify) {
        try {
          await this.mail.verify();
          this.failing = false;
        } catch (e) {
          this.failing = true;
          this.s.log(`error: sign-in mail server not reachable (${(e as NodeJS.ErrnoException).code ?? "unknown"})`);
        }
      }
      if (this.failing) {
        await MAIL_PROBLEM.set("failed").catch(() => {});
      }
      return;
    }
    const headers = ctx?.request?.headers;
    // During an MCP or script sign-in (the sign-in page's signed query came along) the mail holds only the code: a link would sign
    // in whichever browser opens it, not the one the authorization waits in.
    const link = (await stateOr(OAUTH_SIGN_IN, false)) ? undefined : await this.link(email, headers);
    try {
      await this.mail({ to: email, code: otp, link, language: this.languageOf(headers) });
      this.failing = false;
    } catch (e) {
      this.failing = true;
      // The error may name the address: only its code is logged.
      this.s.log(`error: sign-in mail could not be sent (${(e as NodeJS.ErrnoException).code ?? "unknown"})`);
      await MAIL_PROBLEM.set("failed").catch(() => {});
    }
  }
}

/** The language of a sign-in mail: the app's choice, or the browser's among the ones there are texts for; the first one otherwise. */
function languagePicker<F extends UserFields>(o: OpenAuthOptions<F>): (headers: Headers | undefined) => string {
  const languages = Object.keys(o.texts);
  if (languages.length === 0) {
    throw new Error("openAuth needs the sign-in mail texts of at least one language");
  }
  return headers => {
    const h = headers ?? new Headers();
    const picked = o.languageOf ? o.languageOf(h) : mailLanguage(h.get("accept-language"), languages);
    return languages.includes(picked) ? picked : languages[0]!;
  };
}

/** The provider with this id as the log names it: its label and id, or "unknown". */
function providerName(s: SignInSettings, id: string): string {
  const known = s.providers.find(p => p.id === id);
  if (!known) {
    return "unknown";
  }
  return `${known.label} (${known.id})`;
}

/** GitHub, Google and Apple, where the settings name them without an issuer. */
function socialProviders(s: SignInSettings) {
  const builtIn = (id: string) => s.providers.find(p => p.id === id && p.issuer === null);
  const social: Partial<Record<"github" | "google" | "apple", { clientId: string; clientSecret: string }>> = {};
  for (const id of ["github", "google", "apple"] as const) {
    const p = builtIn(id);
    if (p) {
      social[id] = { clientId: p.clientId, clientSecret: p.clientSecret };
    }
  }
  return social;
}

/** A sign-in link for `email`, to the page the sign-in page was asked for (its `next`, read off the Referer). */
function linkSender<F extends UserFields>(self: () => Auth<F>, signInPage: string) {
  return async (email: string, headers: Headers | undefined): Promise<string | undefined> => {
    let next = "/";
    try {
      next = safeNext(new URL(headers?.get("referer") ?? "").searchParams.get("next"));
    } catch {
      // No Referer, or not a URL: the link opens the app's start page.
    }
    const slot: { url?: string } = {};
    await LINK_FOR.run(slot, () =>
      self().api.signInMagicLink({
        body: { email, callbackURL: next, errorCallbackURL: `${signInPage}?${new URLSearchParams({ next })}` },
        headers: headers ?? new Headers(),
      }),
    );
    return slot.url;
  };
}

/** The plugins: OAuth for MCP clients, API tokens, codes and links by mail, passkeys, and the providers with an issuer. */
function plugins<F extends UserFields>(s: SignInSettings, o: OpenAuthOptions<F>, signInPage: string, codes: CodeMail) {
  return [
    ...oauthPlugins({ baseUrl: s.baseUrl, pages: { signIn: signInPage, consent: o.pages?.consent ?? "/consent" } }),
    // API tokens: stored hashed, with a name, a scope (`api: read` or `api: read, write`) and an expiry. A key never stands for a session
    // (enableSessionForAPIKeys stays off), and only /api/v1 reads it, from the Authorization header.
    apiKey({
      defaultPrefix: o.apiTokenPrefix,
      requireName: true,
      // sesamcp/tokens always passes the lifetime itself (90 days unless chosen); null there must mean none, which the plugin only
      // honours when its own default is none.
      keyExpiration: { defaultExpiresIn: null, maxExpiresIn: API_TOKEN_DAYS.max },
      // Its default is ten requests a day per key; the app's own limits apply instead.
      rateLimit: { enabled: false },
      permissions: { defaultPermissions: { [API_TOKEN_RESOURCE]: ["read"] } },
    }),
    // Codes and links are stored hashed: auth.sqlite holds no usable code or link.
    emailOTP({
      storeOTP: "hashed",
      sendVerificationOTP: (data: { email: string; otp: string; type: string }, ctx?: { request?: Request }) => codes.send(data, ctx),
    }),
    magicLink({
      storeToken: "hashed",
      sendMagicLink: ({ url }: { url: string }) => {
        const slot = LINK_FOR.getStore();
        if (slot) {
          slot.url = url;
        }
      },
    }),
    // Passkeys are added while signed in (Better Auth's default: registration needs a fresh session) and sign in like any other way:
    // the session hook above still checks the list.
    passkey({ rpID: new URL(s.baseUrl).hostname, rpName: s.passkey.rpName }),
    genericOAuth({
      config: s.providers
        .filter(p => p.issuer !== null)
        .map(p => ({
          providerId: p.id,
          discoveryUrl: `${p.issuer}/.well-known/openid-configuration`,
          clientId: p.clientId,
          clientSecret: p.clientSecret || undefined,
          scopes: ["openid", "email", "profile"],
          pkce: true,
        })),
    }),
  ];
}

function options<F extends UserFields>(s: SignInSettings, o: OpenAuthOptions<F>, database: BetterSqlite3.Database, self: () => Auth<F>) {
  const mail = s.mailer ?? (s.smtp ? smtpMailer(s.smtp, { texts: o.texts }) : null);
  const languageOf = languagePicker(o);
  const signInPage = o.pages?.signIn ?? "/login";
  const codes: CodeMail = new CodeMail(s, mail, linkSender(self, signInPage), languageOf);
  const apple = s.providers.find(p => p.id === "apple" && p.issuer === null);

  return {
    appName: s.appName,
    baseURL: s.baseUrl,
    basePath: "/api/auth",
    secret: s.secret,
    // Typed as Better Auth takes it, so the declaration of Auth needs no name from better-sqlite3.
    database: database as BetterAuthOptions["database"],
    // Nothing turns telemetry on: no `telemetry` option and no BETTER_AUTH_TELEMETRY.
    emailAndPassword: { enabled: false },
    user: { additionalFields: betterAuthUserFields(o.userFields) },
    disabledPaths: DISABLED_PATHS,
    // Apple posts its answer to the callback from its own origin.
    trustedOrigins: apple ? ["https://appleid.apple.com"] : [],
    // Better Auth's lines go to the app's log. On SQLite it stores its list fields as JSON text and then reports each as "a different
    // type in the database" at every start; that one is dropped, everything else is kept.
    logger: {
      log: (level: string, message: string) => {
        if (!/has a different type in the database/.test(message)) {
          s.log(`better-auth ${level}: ${message}`);
        }
      },
    },
    // A second sign-in joins an account only when its provider says the address is verified. A provider listed in trustedProviders
    // would join even without that, so none is listed.
    account: { accountLinking: { enabled: true, trustedProviders: [] as string[] } },
    socialProviders: socialProviders(s),
    hooks: { before: beforeHook(s), after: afterHook(s) },
    databaseHooks: databaseHooks(s, database),
    plugins: plugins(s, o, signInPage, codes),
  };
}

/**
 * Better Auth as openAuth starts it; `F` are the app's user fields (OpenAuthOptions.userFields), on the user it returns. Plain `Auth` is
 * any of them, whatever its fields: what a function that serves every app's instance takes (personOf, sesamcp/tokens, …).
 */
// eslint-disable-next-line @typescript-eslint/no-explicit-any -- any fields: an Auth with fields is not assignable to one with others
export type Auth<F extends UserFields = any> = ReturnType<typeof betterAuth<ReturnType<typeof options<F>>>>;

/**
 * Ends everything an address no longer on the list still holds: its sessions, and its MCP clients' and scripts' OAuth tokens (an access
 * token already handed out lives on for at most ACCESS_TOKEN_SECONDS). The account and its passkeys stay, for when it is put back.
 */
function sweepRemoved(s: SignInSettings, database: BetterSqlite3.Database): void {
  const users = database.prepare(`select id, email from "user"`).all() as { id: string; email: string }[];
  const gone = users.filter(u => !emailAllowed(s.allowed, u.email)).map(u => u.id);
  if (gone.length === 0) {
    return;
  }
  const tables = new Set((database.prepare("select name from sqlite_master where type = 'table'").all() as { name: string }[]).map(t => t.name));
  const marks = gone.map(() => "?").join(", ");
  let ended = 0;
  database.transaction(() => {
    for (const table of ["session", "oauthRefreshToken", "oauthAccessToken", "oauthConsent"]) {
      if (tables.has(table)) {
        ended += database.prepare(`delete from "${table}" where "userId" in (${marks})`).run(...gone).changes;
      }
    }
  })();
  if (ended > 0) {
    s.log(`sign-in: ended ${ended} sessions and grants of ${gone.length} accounts no longer on ${s.prefix}_ALLOWED_EMAILS`);
  }
}

const OPENED = new WeakMap<object, { apiTokenPrefix: string; settings: SignInSettings }>();

function openedBy(auth: Auth) {
  const found = OPENED.get(auth);
  if (!found) {
    throw new Error("this Auth was not made by openAuth");
  }
  return found;
}

/** The prefix this instance's API tokens start with (OpenAuthOptions.apiTokenPrefix), for sesamcp/tokens to tell a key from a JWT. */
export const apiTokenPrefixOf = (auth: Auth): string => openedBy(auth).apiTokenPrefix;

/** The settings this instance was opened with, for what serves it from an Auth alone (sesamcp/next, sesamcp/testing). */
export const signInSettingsOf = (auth: Auth): SignInSettings => openedBy(auth).settings;

/**
 * Opens auth.sqlite, creates or extends Better Auth's own tables as its version, its plugins and the app's user fields need (a missing
 * column is added, nothing is dropped or rewritten), and starts it.
 */
export async function openAuth<const F extends UserFields = NoUserFields>(s: SignInSettings, o: OpenAuthOptions<F>): Promise<Auth<F>> {
  // Every JWT starts with "ey" (base64 of `{"`): a key with that prefix, or with none, could not be told from an access token at a glance.
  if (!o.apiTokenPrefix || o.apiTokenPrefix.startsWith("ey")) {
    throw new Error(`apiTokenPrefix "${o.apiTokenPrefix}" must be non-empty and not start with "ey"`);
  }
  if (s.file !== ":memory:") {
    mkdirSync(dirname(s.file), { recursive: true });
  }
  const database = new BetterSqlite3(s.file, { timeout: 5000 });
  try {
    database.pragma("journal_mode = wal");
    // Migrated before Better Auth starts, which would otherwise report the tables it is about to get as missing.
    const started: { auth?: Auth<F> } = {};
    const opts = options(s, o, database, () => started.auth!);
    const { runMigrations } = await getMigrations(opts);
    await runMigrations();
    sweepRemoved(s, database);
    started.auth = betterAuth(opts);
    OPENED.set(started.auth, { apiTokenPrefix: o.apiTokenPrefix, settings: s });
    return started.auth;
  } catch (e) {
    database.close();
    throw e;
  }
}

type Env = Record<string, string | undefined>;

const BUILT_IN: Record<string, string> = { GITHUB: "GitHub", GOOGLE: "Google", APPLE: "Apple" };

/** The providers <PREFIX>_OIDC_<NAME>_CLIENT_ID and the rest name, in the order of their names. */
function providersFromEnv(env: Env, prefix: string): Provider[] {
  const providers: Provider[] = [];
  const pattern = new RegExp(`^${prefix}_OIDC_([A-Z0-9_]+?)_CLIENT_ID$`);
  for (const key of Object.keys(env).sort()) {
    const m = pattern.exec(key);
    if (!m) {
      continue;
    }
    const name = m[1]!;
    const at = `${prefix}_OIDC_${name}`;
    const builtIn = name in BUILT_IN;
    const issuer = env[`${at}_ISSUER`]?.replace(/\/$/, "") || null;
    if (!builtIn && !issuer) {
      throw new Error(`${at}_ISSUER is needed: the OIDC discovery base of the provider`);
    }
    const clientSecret = env[`${at}_CLIENT_SECRET`] ?? "";
    if (builtIn && !clientSecret) {
      throw new Error(`${at}_CLIENT_SECRET is needed`);
    }
    const id = name.toLowerCase().replace(/_/g, "-");
    const label = env[`${at}_LABEL`] || BUILT_IN[name] || name.charAt(0) + name.slice(1).toLowerCase();
    providers.push({ id, label, clientId: env[key]!, clientSecret, issuer: builtIn ? null : issuer });
  }
  return providers;
}

/**
 * The sign-in settings from the environment, all under the app's prefix (plus PUBLIC_URL and PORT), checked at start: a provider needs
 * its client id and secret (and an issuer, unless it is GITHUB, GOOGLE or APPLE); some way in must exist; <PREFIX>_DEV_USER never runs in
 * production.
 */
export function signInFromEnv(env: Env, opts: { prefix: string; file: string; appName: string; log: (line: string) => void }): SignInSettings {
  const { prefix, file, appName, log } = opts;
  const dev = env[`${prefix}_DEV_USER`] || null;
  if (dev && env.NODE_ENV === "production") {
    throw new Error(`${prefix}_DEV_USER signs everyone in without a password: it is refused when NODE_ENV=production`);
  }
  const providers = providersFromEnv(env, prefix);
  const smtpUrl = env[`${prefix}_SMTP_URL`];
  const smtp = smtpUrl ? { url: smtpUrl, from: env[`${prefix}_SMTP_FROM`] || `${appName} <noreply@localhost>` } : null;
  if (!dev && !smtp && providers.length === 0) {
    throw new Error(`there is no way to sign in: set ${prefix}_SMTP_URL for sign-in by email, or a provider (${prefix}_OIDC_<NAME>_CLIENT_ID and the rest)`);
  }
  let secret = env[`${prefix}_SECRET`] ?? "";
  if (secret.length < 32) {
    if (!dev) {
      throw new Error(`${prefix}_SECRET must be set, with at least 32 characters (openssl rand -base64 48)`);
    }
    // Development without a secret: a new one at every start, so sessions don't outlive the process.
    secret = randomBytes(32).toString("hex");
  }
  const baseUrl = env.PUBLIC_URL?.replace(/\/$/, "") || (dev ? `http://localhost:${env.PORT || 3000}` : "");
  if (!baseUrl) {
    throw new Error("PUBLIC_URL must be set: the public URL of the app, which sign-in links and MCP tokens name");
  }
  const allowed = (env[`${prefix}_ALLOWED_EMAILS`] ?? "")
    .split(",")
    .map(e => e.trim().toLowerCase())
    .filter(Boolean);
  if (allowed.length === 0 && !dev) {
    log(`warning: ${prefix}_ALLOWED_EMAILS is empty, so nobody can sign in`);
  }
  // Not the address itself: logs hold no email address.
  if (dev) {
    log(`warning: ${prefix}_DEV_USER is set, so everyone reaching the app is signed in as that person without a password`);
  }
  return {
    prefix,
    appName,
    secret,
    baseUrl,
    file,
    // The app's own JWKS, over loopback: PORT must be the port the app listens on, or every /mcp call and every REST call with an OAuth
    // token is refused (401) because the keys can't be fetched.
    jwksUrl: `http://127.0.0.1:${env.PORT || 3000}/api/auth/jwks`,
    allowed,
    providers,
    smtp,
    devUser: dev,
    passkey: { rpName: appName },
    log,
  };
}

/** What the sign-in page offers: email (when mail can be sent), passkeys, and a button per provider. */
export function signInMethods(s: SignInSettings): { email: boolean; passkey: boolean; providers: { id: string; label: string; builtIn: boolean }[] } {
  return {
    email: s.smtp !== null || s.mailer !== undefined,
    passkey: true,
    providers: s.providers.map(p => ({ id: p.id, label: p.label, builtIn: p.issuer === null })),
  };
}

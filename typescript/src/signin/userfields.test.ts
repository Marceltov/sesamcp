// The app's own fields on the user (OpenAuthOptions.userFields): a column in auth.sqlite, added to a database that already has accounts,
// typed on the user Better Auth returns, and set by the person only where the app allows it.
import BetterSqlite3 from "better-sqlite3";
import { afterAll, beforeAll, expect, expectTypeOf, test } from "vitest";
import { openAuth, type Auth } from "./accounts.js";
import { personOf } from "./person.js";
import { API_TOKEN_PREFIX, TEXTS, cookieOf, signIn, startHarness, type Harness } from "./testing.js";

let h: Harness;

beforeAll(async () => {
  h = await startHarness(["ada@example.com", "grace@example.com"]);
});

afterAll(async () => {
  await h.close();
});

const columns = (file: string): string[] => {
  const db = new BetterSqlite3(file, { readonly: true });
  try {
    return (db.prepare(`pragma table_info("user")`).all() as { name: string }[]).map((c) => c.name);
  } finally {
    db.close();
  }
};

const FIELDS = { timeZone: { type: "string", input: true }, plan: { type: "string", defaultValue: "free" } } as const;

/** The same auth.sqlite, opened again as the app does after an update that adds its fields. */
const reopened = () => openAuth(h.settings, { apiTokenPrefix: API_TOKEN_PREFIX, texts: TEXTS, userFields: FIELDS });

const updateUser = (auth: { handler(r: Request): Promise<Response> }, cookie: string, body: unknown) =>
  auth.handler(
    new Request(`${h.base}/api/auth/update-user`, {
      method: "POST",
      headers: { "content-type": "application/json", origin: h.base, cookie },
      body: JSON.stringify(body),
    }),
  );

test("withoutUserFieldsTheUserTableIsBetterAuthsOwn", async () => {
  const cookie = cookieOf(await signIn(h, "ada@example.com"));
  expect(columns(h.settings.file)).not.toContain("timeZone");
  // A field nobody declared is not stored: Better Auth answers without it, and the table has no column for it.
  await updateUser(h.auth, cookie, { timeZone: "Europe/Berlin" });
  const session = await h.auth.api.getSession({ headers: new Headers({ cookie }) });
  expect(session?.user).not.toHaveProperty("timeZone");
});

test("existingDatabaseGainsTheColumnAndKeepsItsAccounts", async () => {
  const cookie = cookieOf(await signIn(h, "grace@example.com"));
  const before = (await personOf(new Headers({ cookie }), h.auth))!;
  const auth = await reopened();
  expect(columns(h.settings.file)).toEqual(expect.arrayContaining(["timeZone", "plan"]));
  // The account and its session made before the column existed are still there; the new field is empty for them.
  const session = await auth.api.getSession({ headers: new Headers({ cookie }) });
  expect(session?.user.id).toBe(before.id);
  expect(session?.user.email).toBe("grace@example.com");
  expect(session?.user.timeZone ?? null).toBeNull();
  // Opening it once more changes nothing.
  await reopened();
  expect(columns(h.settings.file).filter((c) => c === "timeZone")).toHaveLength(1);
});

test("userFieldRoundTripsThroughUpdateUser", async () => {
  const auth = await reopened();
  const cookie = cookieOf(await signIn(h, "ada@example.com"));
  const r = await updateUser(auth, cookie, { timeZone: "Europe/Berlin" });
  expect(r.status).toBe(200);
  const session = await auth.api.getSession({ headers: new Headers({ cookie }) });
  expect(session?.user.timeZone).toBe("Europe/Berlin");
  // Typed on the user it returns, and an Auth with fields serves wherever an Auth does.
  expectTypeOf(session!.user.timeZone).toEqualTypeOf<string | null | undefined>();
  const typed: Auth = auth;
  expect((await personOf(new Headers({ cookie }), typed))?.email).toBe("ada@example.com");
  // Cleared again.
  expect((await updateUser(auth, cookie, { timeZone: null })).status).toBe(200);
  expect((await auth.api.getSession({ headers: new Headers({ cookie }) }))?.user.timeZone ?? null).toBeNull();
});

test("userFieldIsNotTheCallersUnlessInputTrue", async () => {
  const auth = await reopened();
  const cookie = cookieOf(await signIn(h, "ada@example.com"));
  const { adapter } = await auth.$context;
  const me = (await personOf(new Headers({ cookie }), auth))!;
  await adapter.update({ model: "user", where: [{ field: "id", value: me.id }], update: { plan: "team" } });
  // The person can't set `plan` (no `input: true`); the app's server side can, and it comes back on the session.
  const r = await updateUser(auth, cookie, { plan: "enterprise" });
  expect(r.status).toBe(400);
  expect((await auth.api.getSession({ headers: new Headers({ cookie }) }))?.user.plan).toBe("team");
});

test("userFieldsRefusedThatWouldBreakSignIn", async () => {
  const open = (userFields: Record<string, unknown>) =>
    openAuth({ ...h.settings, file: ":memory:" }, { apiTokenPrefix: API_TOKEN_PREFIX, texts: TEXTS, userFields: userFields as never });
  await expect(open({ email: { type: "string" } })).rejects.toThrow(/Better Auth's own/);
  await expect(open({ "time-zone": { type: "string" } })).rejects.toThrow(/camelCase/);
  await expect(open({ timeZone: { type: "string", required: true } })).rejects.toThrow(/optional/);
});

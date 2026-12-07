// The command run in this process: cli.ts runs main() when it is imported and leaves with process.exit, so each run imports it afresh
// with its own arguments, a stand-in for the terminal (the lines typed, one per prompt) and process.exit caught.
import { PassThrough } from "node:stream";
import { join } from "node:path";
import { afterEach, expect, test, vi } from "vitest";
import { freshDir } from "./signin/testing.js";

type Run = { code: number | undefined; out: string; err: string };

async function run(args: string[], typed: string[] = [], piped = false): Promise<Run> {
  vi.resetModules();
  const argv = process.argv;
  process.argv = ["node", "cli.js", ...args];
  const stdin = new PassThrough();
  const realStdin = Object.getOwnPropertyDescriptor(process, "stdin")!;
  Object.defineProperty(process, "stdin", { configurable: true, get: () => stdin });
  const lines = [...typed];
  if (piped) {
    stdin.write(
      lines
        .splice(0)
        .map(line => `${line}\n`)
        .join(""),
    );
  }
  const typeNext = () => {
    const line = lines.shift();
    if (line !== undefined) {
      setImmediate(() => stdin.write(`${line}\n`));
    }
  };
  let out = "";
  let err = "";
  vi.spyOn(process.stdout, "write").mockImplementation(chunk => ((out += String(chunk)), true));
  vi.spyOn(process.stderr, "write").mockImplementation(chunk => {
    err += String(chunk);
    if (/: $/.test(String(chunk))) {
      typeNext();
    }
    return true;
  });
  vi.spyOn(console, "error").mockImplementation((...parts: unknown[]) => void (err += `${parts.join(" ")}\n`));
  let code: number | undefined;
  vi.spyOn(process, "exit").mockImplementation((c?: string | number | null) => ((code = Number(c)), undefined as never));
  try {
    await import("./cli.js");
  } finally {
    process.argv = argv;
    Object.defineProperty(process, "stdin", realStdin);
    stdin.end();
  }
  return { code, out, err };
}

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

test("hash refuses an empty password without asking again", async () => {
  const r = await run(["hash"], [""]);
  expect(r.code).toBe(1);
  expect(r.out).toBe("");
  expect(r.err).toContain("sesamcp: the password is empty");
  expect(r.err).not.toContain("Again: ");
});

test.each([
  ["typed at each prompt", false],
  ["piped in at once", true],
])("hash prints the argon2id hash of a password %s", async (_how, piped) => {
  const r = await run(["hash"], ["correct horse", "correct horse"], piped);
  expect(r.code).toBe(0);
  expect(r.out).toMatch(/^\$argon2id\$\S+\n$/);
  expect(r.err).toContain("Again: ");
});

test("hash refuses two different passwords", async () => {
  const r = await run(["hash"], ["correct horse", "battery staple"]);
  expect(r.code).toBe(1);
  expect(r.out).toBe("");
  expect(r.err).toContain("sesamcp: the passwords differ");
});

const TOKEN_ARGS = ["--prefix", "MYAPP", "--token-prefix", "app_", "--email", " Ada@Example.org ", "--name", "site build", "--scope", "read"];

function appEnv() {
  vi.stubEnv("MYAPP_SECRET", "s".repeat(40));
  vi.stubEnv("PUBLIC_URL", "https://app.example");
  vi.stubEnv("MYAPP_ALLOWED_EMAILS", "ada@example.org");
  vi.stubEnv("MYAPP_SMTP_URL", "smtp://mail.example");
}

test("token without all its arguments prints its usage", async () => {
  for (const args of [[], ["--prefix", "MYAPP"], [...TOKEN_ARGS.slice(0, -1), "admin"]]) {
    const r = await run(["token", ...args]);
    expect(r.code).toBe(2);
    expect(r.out).toBe("");
    expect(r.err).toContain("usage: sesamcp token --prefix");
  }
});

test.each([
  ["without --days, for the default 90 days", [], 90],
  ["with --days 7, for 7 days", ["--days", "7"], 7],
  ["with --days none, for no expiry", ["--days", "none"], null],
])("token %s prints a token for an address on the list", async (_when, days, expected) => {
  appEnv();
  const file = join(freshDir("cli"), "auth.sqlite");
  const r = await run(["token", ...TOKEN_ARGS, "--file", file, ...days]);
  expect(r.code).toBe(0);
  expect(r.out).toMatch(/^app_\S+\n$/);
  expect(r.err).toContain(`made "site build" (read) for ada@example.org, expires `);
  const expires = /expires (\S+)/.exec(r.err)![1]!;
  if (expected === null) {
    expect(expires).toBe("never");
  } else {
    const inDays = (Date.parse(expires) - Date.now()) / 86_400_000;
    expect(inDays).toBeGreaterThan(expected - 1);
    expect(inDays).toBeLessThanOrEqual(expected);
  }
});

test("token refuses an address that is not on the list", async () => {
  appEnv();
  vi.stubEnv("DATA_DIR", freshDir("cli"));
  const r = await run(["token", ...TOKEN_ARGS.map(a => (a.includes("Ada") ? "eve@example.org" : a))]);
  expect(r.code).toBe(1);
  expect(r.out).toBe("");
  expect(r.err).toContain("error: eve@example.org may not sign in here");
});

test("an unknown command prints the usage", async () => {
  const r = await run(["nonsense"]);
  expect(r.code).toBe(2);
  expect(r.err).toContain("usage: sesamcp [check <config.yaml> | hash | token …]");
});

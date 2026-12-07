#!/usr/bin/env node
// sesamcp's command:
//
//   sesamcp                 serves the config file's service (docs/configuration.md)
//   sesamcp check <file>    loads a config the way the service does, with this environment
//   sesamcp hash            reads a password twice without echo and prints its argon2id hash, for login.users
//   sesamcp token --prefix MYAPP --token-prefix app_ --email ada@example.org --name "site build" --scope read [--days 365|none]
//
// The last one is for an app's server built on the library: it makes an API token for a person on the allowed list (also one who never
// signed in) in the app's own auth.sqlite, from the app's own settings (<PREFIX>_*, PUBLIC_URL and DATA_DIR in the environment, as the
// app reads them), and prints it once on stdout; everything else goes to stderr. In a container:
// docker exec -u <the app's user> <container> node node_modules/sesamcp/dist/cli.js token …
import { join } from "node:path";
import { createInterface } from "node:readline";
import { Writable } from "node:stream";
import { parseArgs } from "node:util";
import { ConfigError, loadConfig, loadServiceConfig } from "./service/config.js";
import { FORM_KINDS } from "./service/ways.js";
import { hashPassword } from "./service/password.js";
import { openAuth, signInFromEnv } from "./signin/accounts.js";
import { tokenForAddress } from "./tokens/address.js";

const TOKEN_USAGE =
  "usage: sesamcp token --prefix <ENV PREFIX> --token-prefix <e.g. app_> --email <address> --name <name> --scope read|read+write [--days <1-365>|none] [--file <auth.sqlite>]";

const USAGE = "usage: sesamcp [check <config.yaml> | hash | token …]";

/** A line on stdout: what the command was asked for. */
const print = (line: string) => process.stdout.write(`${line}\n`);

/** --days: a number of days, "none" for no expiry, or undefined for the default. */
function daysOf(days: string | undefined): number | null | undefined {
  if (days === undefined) {
    return undefined;
  }
  return days === "none" ? null : Number(days);
}

async function token(rest: string[]): Promise<number> {
  const { values: a } = parseArgs({
    args: rest,
    options: {
      prefix: { type: "string" },
      "token-prefix": { type: "string" },
      email: { type: "string" },
      name: { type: "string" },
      scope: { type: "string" },
      days: { type: "string" },
      file: { type: "string" },
    },
  });
  if (!a.prefix || !a["token-prefix"] || !a.email || !a.name || (a.scope !== "read" && a.scope !== "read+write")) {
    console.error(TOKEN_USAGE);
    return 2;
  }
  const days = daysOf(a.days);
  const file = a.file ?? join(process.env.DATA_DIR ?? ".", "auth.sqlite");
  const log = (line: string) => console.error(line);
  const settings = signInFromEnv(process.env, { prefix: a.prefix, file, appName: a.prefix.toLowerCase(), log });
  // The sign-in mail's words are not needed to make a token; openAuth wants some.
  const auth = await openAuth(settings, {
    apiTokenPrefix: a["token-prefix"],
    texts: { en: { subject: code => code, body: code => code } },
  });
  const made = await tokenForAddress(auth, settings, { email: a.email, name: a.name, scope: a.scope, expiresInDays: days });
  if ("error" in made) {
    console.error(`error: ${made.error}`);
    return 1;
  }
  console.error(`made "${made.name}" (${made.scope}) for ${a.email.trim().toLowerCase()}, expires ${made.expires_at ?? "never"}`);
  print(made.token);
  return 0;
}

function check(path: string): number {
  const service = loadServiceConfig(path, process.env);
  const ways = [...FORM_KINDS, "oidc" as const, "app" as const, "email" as const].filter(k => service.login[k] !== undefined);
  print(`${path}: ok (${service.openapi ? "openapi" : "proxy"} mode, ${service.service_name}, sign-in: ${ways.join(" + ")})`);
  return 0;
}

/** Lines from the terminal, without showing them: one reader for every prompt, so piped lines are not lost between them. */
class Secrets {
  private readonly lines;
  private readonly read: string[] = [];
  private readonly waiting: ((line: string) => void)[] = [];
  private ended = false;

  constructor() {
    const { stdin } = process;
    // on a terminal nothing typed is echoed
    let output: Writable | undefined;
    if (stdin.isTTY) {
      output = new Writable({
        write: (_c, _e, done) => done(),
      });
    }
    this.lines = createInterface({ input: stdin, output, terminal: stdin.isTTY });
    this.lines.on("line", line => this.take(line));
    this.lines.once("close", () => this.end());
  }

  /** The next line, after the prompt; empty once the input has ended. */
  ask(prompt: string): Promise<string> {
    process.stderr.write(prompt);
    const line = this.read.shift();
    if (line !== undefined) {
      process.stderr.write("\n");
      return Promise.resolve(line);
    }
    if (this.ended) {
      return Promise.resolve("");
    }
    return new Promise(done => this.waiting.push(done));
  }

  /** Lets the process end: stdin is read no further. */
  close(): void {
    this.lines.close();
  }

  private take(line: string): void {
    const waiter = this.waiting.shift();
    if (waiter) {
      process.stderr.write("\n");
      waiter(line);
    } else {
      this.read.push(line);
    }
  }

  private end(): void {
    this.ended = true;
    for (const waiter of this.waiting.splice(0)) {
      waiter("");
    }
  }
}

async function hash(): Promise<number> {
  const secrets = new Secrets();
  try {
    const password = await secrets.ask("Password: ");
    let problem = "";
    if (!password) {
      problem = "the password is empty";
    } else if ((await secrets.ask("Again: ")) !== password) {
      problem = "the passwords differ";
    }
    if (problem) {
      console.error(`sesamcp: ${problem}`);
      return 1;
    }
    print(await hashPassword(password));
    return 0;
  } finally {
    secrets.close();
  }
}

/** The exit code, or null while the service runs. */
async function main([command, ...rest]: string[]): Promise<number | null> {
  try {
    if (command === undefined) {
      const { serve } = await import("./service/index.js");
      await serve(loadConfig(process.env), process.env, line => console.error(line));
      return null;
    }
    if (command === "check" && rest.length === 1) {
      return check(rest[0]!);
    }
    if (command === "hash" && !rest.length) {
      return await hash();
    }
    if (command === "token") {
      return await token(rest);
    }
    console.error(USAGE);
    return 2;
  } catch (e) {
    const known = e instanceof ConfigError || (command === undefined && "code" in (e as Error));
    console.error(known ? `sesamcp: ${(e as Error).message}` : e);
    return 1;
  }
}

// The database stays open in openAuth: leave once the token is out.
const EXIT_CODE = await main(process.argv.slice(2));
if (EXIT_CODE !== null) {
  process.exit(EXIT_CODE);
}

// Sign-in with a code sent by email. The code is typed into the browser that asked for it (signin.ts); the mail holds a code and never a
// link, so reading it finishes nothing.
import { createHash, randomInt } from "node:crypto";
import type { Log } from "./login.js";

/** How long a code by email holds, in seconds. */
export const CODE_TTL = 600;
/** Codes one address gets in the limiter's window. */
export const PER_INBOX = 20; // higher than one sender's, so that no one sender can keep a person from their code
/** Codes one sender may ask for in the limiter's window. */
export const PER_SENDER = 10;
const TIMEOUTS = { connectionTimeout: 10_000, greetingTimeout: 10_000, socketTimeout: 20_000 };
const AT_ONCE = 4;

const LOCAL = "[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*";
const DOMAIN = "[A-Za-z0-9-]+(?:\\.[A-Za-z0-9-]+)+";
const ADDRESS = new RegExp(`^${LOCAL}@${DOMAIN}$`);
const AT_DOMAIN = new RegExp(`^@${DOMAIN}$`);

/** The one address this is, in lower case; null for anything else. ASCII only: another script's letter can look like one of these. */
export function mailAddress(text: string): string | null {
  const t = text.replace(/^[ \t]+|[ \t]+$/g, "");
  return t.length <= 254 && ADDRESS.test(t) ? t.toLowerCase() : null;
}

/** An address, or `@domain` for everyone at it. */
export function allowedEntry(text: string): string | null {
  const t = text.trim();
  return AT_DOMAIN.test(t) ? t.toLowerCase() : mailAddress(t);
}

/** The mail server, from the smtp URL. */
export type Smtp = { host: string; port: number; tls: "implicit" | "starttls" | "off"; user?: string; password: string };

/** smtp:// is STARTTLS, smtps:// TLS from the start. An error never repeats the URL: it holds a password. */
export function parseSmtp(url: string): Smtp {
  const wrong = (why: string): never => {
    throw new Error(why);
  };
  if (!URL.canParse(url)) {
    return wrong("smtp is not a valid URL, e.g. smtps://user:password@mail.example.com");
  }
  const u = new URL(url);
  if (!["smtp:", "smtps:"].includes(u.protocol) || !u.hostname || u.pathname.replace(/\//g, "") || u.hash) {
    return wrong("smtp is smtp://[user:password@]host[:port] or smtps://…");
  }
  const off = u.search === "?tls=off" && u.protocol === "smtp:";
  if (u.search && !off) {
    wrong("smtp takes no option but ?tls=off (on smtp://)");
  }
  if (off && u.username) {
    wrong("smtp with ?tls=off would send the password unencrypted: leave out the user, or use TLS");
  }
  if (!u.username !== !u.password) {
    wrong("smtp needs a user and a password, or neither");
  }
  const implicit = u.protocol === "smtps:";
  let tls: Smtp["tls"] = implicit ? "implicit" : "starttls";
  if (off) {
    tls = "off";
  }
  const port = implicit ? 465 : 587;
  const smtp: Smtp = { host: u.hostname.replace(/^\[|\]$/g, ""), port: Number(u.port) || port, tls, password: decodeURIComponent(u.password) };
  if (u.username) {
    smtp.user = decodeURIComponent(u.username);
  }
  return smtp;
}

/** The address in `Name <address>`, or the text itself. */
const inFrom = (text: string) => /^[^<>]*<([^<>]+)>\s*$/.exec(text)?.[1] ?? text;
/** Whether `from` is one address, alone or as `Name <address>`, with nothing that would start another header. */
export const goodFrom = (text: string): boolean => !/[\r\n]/.test(text) && mailAddress(inFrom(text)) !== null;

/** Eight random digits. */
export const newCode = (): string => String(randomInt(10 ** 8)).padStart(8, "0");
/** What is stored of a code: its hash, bound to the round it was sent in. */
export const codeHash = (round: string, code: string): string => createHash("sha256").update(`${round}\n${code}`).digest("hex");
/** A code as typed, without the spaces and dashes that make it readable. */
export const typedCode = (text: string): string => text.replace(/[\s-]/g, "");

/** What a client calls itself, without anything a mail program would make a link of. Anyone can register a client. */
const plain = (name: string) =>
  name
    .replace(/[^A-Za-z0-9 -]/g, "")
    .split(/ +/)
    .filter(Boolean)
    .join(" ")
    .slice(0, 40)
    .trim();

function compose(serviceName: string, clientName: string, code: string): { subject: string; text: string } {
  const service = serviceName.split(/\s+/).filter(Boolean).join(" ");
  const client = plain(clientName);
  const shown = `${code.slice(0, 4)} ${code.slice(4)}`;
  return {
    subject: `${shown} is your sign-in code for ${service}`,
    text:
      `Your code: ${shown}\n\n` +
      `${client ? `An app that calls itself "${client}"` : "An app"} wants access to your ${service}. If you started this, type the code into the ` +
      "page you started it on. It works there only, once, for at most ten minutes.\n\n" +
      "Never give this code to anyone. If you didn't start this, ignore this mail: without the code nobody gets in.\n",
  };
}

type Config = { allowed: string[]; from: string; smtp: string; link: boolean };

/** Sign-in by a code mailed to the person: who may get one, and sending it. */
export class EmailLogin {
  /** login.email.link: after the code, the person links their key through the form once. */
  readonly link: boolean;
  private readonly allowed: Set<string>;
  private readonly smtp: Smtp;
  private sending = 0;
  private readonly waiting: (() => void)[] = [];

  constructor(
    private readonly config: Config,
    private readonly service: string,
    private readonly log: Log,
  ) {
    this.allowed = new Set(config.allowed.map(a => allowedEntry(a)!));
    this.smtp = parseSmtp(config.smtp);
    this.link = config.link;
  }

  /** Whether the address is on the list, itself or by its domain (`@example.com`). */
  allows = (address: string): boolean => this.allowed.has(address) || this.allowed.has(address.slice(address.lastIndexOf("@")));

  /** Sends in the background: how long it takes, or that it failed, would tell who is allowed. */
  post(address: string, code: string, client: string): void {
    this.send(address, code, client).catch((e: { code?: unknown; responseCode?: unknown }) => {
      // its text can hold the address
      this.log(`a sign-in mail could not be sent: ${String(e.code ?? "Error")}${e.responseCode ? ` (${String(e.responseCode)})` : ""}`);
    });
  }

  private async send(address: string, code: string, client: string): Promise<void> {
    if (this.sending >= AT_ONCE) {
      await new Promise<void>(go => this.waiting.push(go));
    } else {
      this.sending++;
    }
    try {
      const { createTransport } = await import("nodemailer");
      const { host, port, tls, user, password } = this.smtp;
      const transport = createTransport({
        host,
        port,
        secure: tls === "implicit",
        requireTLS: tls === "starttls", // never unencrypted
        ignoreTLS: tls === "off",
        ...(user !== undefined ? { auth: { user, pass: password } } : {}),
        ...TIMEOUTS,
      });
      const headers = { "Auto-Submitted": "auto-generated" };
      await transport.sendMail({ from: this.config.from, to: address, headers, ...compose(this.service, client, code) });
    } finally {
      const next = this.waiting.shift();
      if (next) {
        next();
      } else {
        this.sending--;
      }
    }
  }
}

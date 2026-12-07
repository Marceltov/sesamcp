// Sign-in mail: a code, and a link to sign in with when there may be one (accounts.ts decides: never during an MCP or script sign-in),
// through the app's <PREFIX>_SMTP_URL. The words are the app's (`texts`, one set per language it speaks); Sesamcp holds no copy of its own,
// and the language is the one the request that asked for the code prefers: its Accept-Language, or the app's own pick (openAuth's
// `languageOf`, for an app with a language switch). Logs neither the address nor the code nor the
// link (conventions: stacks/nextjs, logs). Tests pass a Mailer of their own instead of SMTP.

/** The app's mail server and the sender. */
export type Smtp = { url: string; from: string };

/** One language's sign-in mail. `link` is undefined when the mail must hold only the code (an MCP or script sign-in). */
export type MailTexts = {
  subject: (code: string) => string;
  body: (code: string, link: string | undefined) => string;
};

/** A sign-in mail to send: `language` is one of the keys of the app's texts. */
export type SignInMail = { to: string; code: string; link: string | undefined; language: string };

/**
 * Sends one sign-in mail. `verify`, when there, checks that mail can go out without sending any (for SMTP: connect and log in). Sesamcp
 * calls it when an address that may not sign in asks for a code, so that answer follows the mail server's state, not the last listed
 * address's send: without it, the first ask after an outage or a recovery would tell a stranger who is on the list.
 */
export type Mailer = ((mail: SignInMail) => Promise<void>) & { verify?: () => Promise<void> };

// An SMTP server that never answers (a blocked port) fails the sign-in within these, logged, instead of hanging it.
const TIMEOUTS = { connectionTimeout: 10_000, greetingTimeout: 10_000, socketTimeout: 20_000 };

/** The language of `available` the reader prefers most, by their Accept-Language; the app's first language when none matches. */
export function mailLanguage(acceptLanguage: string | null | undefined, available: string[]): string {
  const wanted = (acceptLanguage ?? "")
    .split(",")
    .map((part, i) => {
      const [tag, ...params] = part.trim().split(";");
      const q = Number(
        params
          .find(p => p.trim().startsWith("q="))
          ?.trim()
          .slice(2) ?? "1",
      );
      return { tag: (tag ?? "").trim().toLowerCase(), q: Number.isFinite(q) ? q : 0, i };
    })
    .filter(w => w.tag && w.tag !== "*" && w.q > 0)
    .sort((a, b) => b.q - a.q || a.i - b.i);
  for (const w of wanted) {
    const found = available.find(a => a.toLowerCase() === w.tag) ?? available.find(a => a.toLowerCase() === w.tag.split("-")[0]);
    if (found) {
      return found;
    }
  }
  return available[0]!;
}

/** The subject and text of a sign-in mail, in its language, or the app's first when it has no texts in that one. */
export function renderMail(texts: Record<string, MailTexts>, mail: SignInMail): { subject: string; text: string } {
  const t = texts[mail.language] ?? Object.values(texts)[0];
  if (!t) {
    throw new Error("no sign-in mail texts: the app passes them to openAuth");
  }
  return { subject: t.subject(mail.code), text: t.body(mail.code, mail.link) };
}

/** Sends through SMTP. A failed send throws and logs nothing: openAuth logs it, once, without the address. */
export function smtpMailer(smtp: Smtp, opts: { texts: Record<string, MailTexts> }): Mailer {
  const send: Mailer = async mail => {
    const { subject, text } = renderMail(opts.texts, mail);
    const { createTransport } = await import("nodemailer");
    await createTransport({ url: smtp.url, ...TIMEOUTS }).sendMail({ from: smtp.from, to: mail.to, subject, text });
  };
  send.verify = async () => {
    const { createTransport } = await import("nodemailer");
    const transport = createTransport({ url: smtp.url, ...TIMEOUTS });
    try {
      await transport.verify();
    } finally {
      transport.close();
    }
  };
  return send;
}

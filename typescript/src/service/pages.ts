// The pages a person sees during login: the form, and the dead ends that explain a broken flow.
import type { FormField, Theme } from "./config.js";
import { icon, STYLE } from "./style.js";

/** `s` as HTML text or an attribute's value. */
export const escapeHtml = (s: string): string => s.replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#x27;" })[c]!);

const css = (vars: Record<string, string>) =>
  Object.entries(vars)
    .map(([k, v]) => `--${k}:${v}`)
    .join(";");

function themed(t: Theme): string {
  let out = "";
  if (Object.keys(t.light).length) {
    out += `:root{${css(t.light)}}`;
  }
  if (Object.keys(t.dark).length) {
    out += `@media (prefers-color-scheme:dark){:root{${css(t.dark)}}}`;
  }
  if (t.data) {
    const mask = `url("${t.data}") left center/contain no-repeat`;
    out += `.logo{aspect-ratio:${t.logo_ratio!.toFixed(4)}${t.logo_tint ? `;-webkit-mask:${mask};mask:${mask}` : ""}}`;
  }
  return out;
}

/** How the pages look: the service's name and the config's theme. */
export type Look = { service: string; theme?: Theme | undefined };

// Framing is denied so the form can't be clickjacked; nothing is cached, the page carries a login.
const HEADERS = {
  "content-type": "text/html; charset=utf-8",
  "x-frame-options": "DENY",
  "cache-control": "no-store",
  "referrer-policy": "same-origin", // no-referrer would make a browser send `Origin: null` with the page's own form
  "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'; base-uri 'none'",
};

function page({ service, theme }: Look, eyebrow: string, inner: string, status: number): Response {
  const name = escapeHtml(service);
  let heading = name;
  if (theme?.data) {
    const logo = theme.logo_tint ? '<span class="logo" aria-hidden="true"></span>' : `<img class="logo" src="${theme.data}" alt="">`;
    heading = theme.logo_name ? `<span class="brand">${logo}<span>${name}</span></span>` : `${logo}<span class="sr">${name}</span>`;
  }
  const body =
    '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">' +
    `<title>${name} login</title><style>${STYLE}${theme ? themed(theme) : ""}</style></head><body>` +
    `<main class="card"><p class="eyebrow">${escapeHtml(eyebrow)}</p><h1>${heading}</h1>${inner}</main></body></html>`;
  return new Response(body, { status, headers: HEADERS });
}

function input(f: FormField, first: boolean): string {
  const id = escapeHtml(`f-${f.name}`);
  const about = [
    f.hint && `<p class="hint" id="${id}-hint">${escapeHtml(f.hint)}</p>`,
    f.path.length &&
      `<p class="path" id="${id}-path">${icon("mouse-pointer-click")}${f.path.map(s => `<span>${escapeHtml(s)}</span>`).join(icon("chevron-right"))}</p>`,
    f.bullets &&
      `<div class="bullets" id="${id}-bullets"><p>${icon("shield-check")}${escapeHtml(f.bullets.label)}</p><ul>${f.bullets.items.map(i => `<li>${escapeHtml(i)}</li>`).join("")}</ul></div>`,
  ].filter(Boolean);
  const described = [f.hint && "hint", f.path.length && "path", f.bullets && "bullets"].filter(Boolean).map(p => `${id}-${p}`);
  const attrs = [
    `id="${id}"`,
    `name="${escapeHtml(f.name)}"`,
    `type="${f.type}"`,
    f.required && "required",
    f.autocomplete && `autocomplete="${escapeHtml(f.autocomplete)}"`,
    f.inputmode && `inputmode="${escapeHtml(f.inputmode)}"`,
    described.length && `aria-describedby="${described.join(" ")}"`,
    first && "autofocus",
  ].filter(Boolean);
  let link = "";
  if (f.link) {
    link = `<a href="${escapeHtml(f.link.url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(f.link.text)}${icon("arrow-up-right")}</a>`;
  }
  const label = `<label for="${id}">${f.icon ? icon(f.icon) : ""}${escapeHtml(f.label)}</label>`;
  return `<div class="field"><div class="head">${label}${link}</div>${about.join("")}<input ${attrs.join(" ")}></div>`;
}

/**
 * Ungrouped fields in order, then one collapsed section per group, in order of first appearance. The first ungrouped field gets the focus;
 * a field inside a closed section can't take it.
 */
function inputs(fields: FormField[]): string {
  const groups = Map.groupBy(
    fields.filter(f => f.group),
    f => f.group!,
  );
  const plain = fields.filter(f => !f.group).map((f, i) => input(f, i === 0));
  const folded = [...groups].map(
    ([title, members]) => `<details><summary>${escapeHtml(title)}</summary>${members.map(f => input(f, false)).join("")}</details>`,
  );
  return [...plain, ...folded].join("");
}

const FIELD = { required: true, path: [] } as const;
const EMAIL_FIELD = { ...FIELD, name: "email", label: "Email address", type: "email", autocomplete: "email", icon: "mail" } as unknown as FormField;
const CODE_FIELD = {
  ...FIELD,
  name: "code",
  label: "Code from the mail",
  type: "text",
  autocomplete: "one-time-code",
  inputmode: "numeric",
  icon: "key",
} as unknown as FormField;

/** What the login page shows: the client asking, where it sends the person, the ways in, and an error. */
export type LoginPage = {
  fields: FormField[];
  id: string;
  clientName: string;
  redirectHost: string;
  error?: string;
  status?: number;
  /** The provider's name: a button continues there, and the form folds under it. */
  oidcName?: string | undefined;
  /** Offers "Link a different key" before the provider's button. */
  relink?: boolean | undefined;
  /** The page leads with a field for the address a code is sent to. */
  email?: boolean;
  action: string;
  /** A sentence above the form. */
  note?: string;
};

const RELINK = '<label class="relink"><input type="checkbox" name="relink" value="1"> Link a different key</label>';

/** Who is asking, where the code goes, and the ways in. Each button names its way, so the server takes exactly the one pressed. */
export function loginPage(look: Look, p: LoginPage): Response {
  const hidden = `<input type="hidden" name="id" value="${escapeHtml(p.id)}">`;
  const open = `<form method="post" action="${escapeHtml(p.action)}">${hidden}`;
  const button = (way: string, text: string) => `<button name="way" value="${way}">${icon("log-in")}${escapeHtml(text)}</button></form>`;
  const relink = p.relink ? RELINK : "";
  let ways = "";
  if (p.oidcName) {
    ways = `${open}${relink}${button("oidc", `Continue with ${p.oidcName}`)}`;
  }
  if (p.email) {
    ways += `${open}${input(EMAIL_FIELD, true)}${relink}<button name="way" value="email">${icon("mail")}Send me a code</button></form>`;
  }
  if (p.fields.length) {
    const form = `${open}${inputs(p.fields)}${button("form", "Authorize")}`;
    if (p.oidcName || p.email) {
      const opened = p.error ? " open" : "";
      ways += `<details${opened}><summary>Use an API key or password instead</summary>${form}</details>`;
    } else {
      ways += form;
    }
  }
  const error = p.error ? `<p class="error" role="alert">${escapeHtml(p.error)}</p>` : "";
  const note = p.note ? `<p class="consent">${escapeHtml(p.note)}</p>` : "";
  const inner =
    error +
    `<p class="consent"><b>${escapeHtml(p.clientName)}</b> wants access to your ${escapeHtml(look.service)}. ` +
    `After login you will be sent to <b class="host">${escapeHtml(p.redirectHost)}</b>. ` +
    '<span class="warn">Only continue if you started this.</span></p>' +
    note +
    ways;
  return page(look, "Sign in", inner, p.status ?? 200);
}

/** Where the code from the mail is typed in. It looks the same for an address that got none. */
export function codePage(look: Look, p: { id: string; address: string; clientName: string; redirectHost: string; error?: string; status?: number }): Response {
  const start = `<form method="post" action="/login/code"><input type="hidden" name="id" value="${escapeHtml(p.id)}">`;
  const error = p.error ? `<p class="error" role="alert">${escapeHtml(p.error)}</p>` : "";
  const inner =
    error +
    `<p class="consent">If <b>${escapeHtml(p.address)}</b> may sign in, a code is on its way there. Type it in here, in this browser; you can read the mail on any device.</p>` +
    `<p class="consent">It lets <b>${escapeHtml(p.clientName)}</b> use your ${escapeHtml(look.service)} and sends you to <b class="host">${escapeHtml(p.redirectHost)}</b>. ` +
    '<span class="warn">Only continue if you started this.</span></p>' +
    `${start}${input(CODE_FIELD, true)}<button name="way" value="code">${icon("log-in")}Authorize</button></form>` +
    `${start}<button class="quiet" name="way" value="again">Send a new code</button></form>`;
  return page(look, "Sign in", inner, p.status ?? 200);
}

/**
 * A login that can't continue from here. The usual cause is the MCP client interrupting its own flow, so say that it isn't the server's
 * fault and give the fix. With `interrupted: false` (the sign-in at a provider failed) only `what` is shown, which names the next step.
 */
export function deadEnd(look: Look, heading: string, what: string, status: number, interrupted = true): Response {
  const steps =
    '<div class="steps"><p><b>Why</b>Your app most likely interrupted its own login, for example by asking you to log in to the app itself ' +
    "partway through, and then lost track of this one. Nothing is wrong with this server.</p><p><b>Fix</b>Go back to your app and use its " +
    "Reconnect button, or remove the connector and add it again. Being logged in to the app first avoids the interruption.</p></div>";
  return page(look, "Login can't continue", `<h2>${escapeHtml(heading)}</h2><p class="consent">${escapeHtml(what)}</p>${interrupted ? steps : ""}`, status);
}

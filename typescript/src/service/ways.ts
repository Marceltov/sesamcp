// The ways into a service its config sets up, and what each puts into a grant: the variables the requests may use.
import type { Service } from "./config.js";

/** The checks a login form can have, at most one of them (or verify and exchange side by side). */
export const FORM_KINDS = ["users", "upstream", "exchange", "verify"] as const;
/** One of the form's checks. */
export type FormKind = (typeof FORM_KINDS)[number];

/** The form's check, if there is a form. */
export const formKind = (l: Service["login"]): FormKind | undefined => FORM_KINDS.find(k => l[k] !== undefined);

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

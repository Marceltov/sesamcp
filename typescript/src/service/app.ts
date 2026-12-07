// Signing in at the app itself, when the app is its own OAuth authorization server (`login.app`): the authorization code flow with PKCE
// S256 and `state` at the app's own page, and the code redeemed at its token endpoint with the client secret. There is no ID token: the
// token endpoint's JSON answer says who it is and holds the credential. The round trip is the same as at an OpenID Connect provider
// (oidc.ts), so the login page drives both with one path. Nothing of the answer is logged.
import type { App } from "./config.js";
import { isObject } from "./credentials.js";
import { call, OidcError } from "./oidc.js";

/** What a grant of an app login keeps beside the credential: the app's refresh token, and when the credential ends (seconds since the
 * epoch). Neither is a placeholder's name, so neither reaches the app. */
export const REFRESH = "@refresh";
/** When the credential ends, in seconds since the epoch. */
export const EXPIRES = "@expires";
const EARLY = 30; // seconds before its end a credential is renewed

/** Whether the app's credential in a grant ends (or ended) now. */
export const due = (grant: Record<string, string>): boolean => {
  if (!Object.hasOwn(grant, EXPIRES)) {
    return false;
  }
  const at = Number(grant[EXPIRES]);
  return !Number.isFinite(at) || at - EARLY <= Date.now() / 1000;
};

/** The app answered, and said no: its refresh token is dead, the person has to sign in again. */
export class AppRefused extends OidcError {}

/** A sign-in on the app's own page (login.app): the authorization URL, and the token answers for a code and for a refresh. */
export class AppClient {
  constructor(private readonly login: App) {}

  /** The app's page; there is no nonce, which belongs to OpenID Connect. */
  async authorizeUrl(round: { state: string; challenge: string }, redirectUri: string): Promise<string> {
    const u = new URL(this.login.authorize_url);
    const query: Record<string, string> = {
      response_type: "code",
      client_id: this.login.client_id,
      redirect_uri: redirectUri,
      state: round.state,
      code_challenge: round.challenge,
      code_challenge_method: "S256",
    };
    if (this.login.scopes.length) {
      query.scope = this.login.scopes.join(" ");
    }
    for (const [k, v] of Object.entries(query)) {
      u.searchParams.set(k, v);
    }
    return u.toString();
  }

  /** Trades the code; the answer is all the app says, so it is the claims. */
  async claims(code: string, verifier: string, _nonce: string, redirectUri: string): Promise<{ claims: Record<string, unknown>; access: string | null }> {
    const claims = await this.token({ grant_type: "authorization_code", code, redirect_uri: redirectUri, code_verifier: verifier }, "refused the sign-in");
    return { claims, access: null };
  }

  /** The app's token answer for a refresh token. */
  refresh(refreshToken: string): Promise<Record<string, unknown>> {
    return this.token({ grant_type: "refresh_token", refresh_token: refreshToken }, "refused the refresh");
  }

  private async token(data: Record<string, string>, refused: string): Promise<Record<string, unknown>> {
    const { name, client_id, client_secret, token } = this.login;
    const sent: Record<string, string> = { ...data, client_id, ...(client_secret ? { client_secret } : {}) };
    const json = token.style === "json";
    const headers = { accept: "application/json", "content-type": json ? "application/json" : "application/x-www-form-urlencoded" };
    let r: Response;
    try {
      r = await call(token.url, { method: "POST", headers, body: json ? JSON.stringify(sent) : new URLSearchParams(sent).toString() }, this.login.verify_tls);
    } catch (e) {
      throw new OidcError(`${name} could not be reached (${(e as Error).name}).`);
    }
    const answer: unknown = await r.json().catch(() => null);
    if (!r.ok) {
      throw new AppRefused(`${name} ${refused} (${isObject(answer) && typeof answer.error === "string" ? answer.error : r.status}).`);
    }
    if (!isObject(answer)) {
      throw new OidcError(`${name} answered the sign-in with no JSON object.`);
    }
    return answer;
  }
}

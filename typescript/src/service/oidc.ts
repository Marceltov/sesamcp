// Signing in at an OpenID Connect provider (Authentik, Keycloak, …): the authorization code flow with PKCE, `state` and `nonce`. Nothing
// from the provider is logged or stored, and its access token is handed on only for `credential`.
import { createRemoteJWKSet, customFetch, errors, jwtVerify, type JWTVerifyGetKey } from "jose";
import { createHash, randomBytes } from "node:crypto";
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import type { Oidc } from "./config.js";
import { isObject } from "./credentials.js";
import { withoutTrailingSlashes } from "./urls.js";

/** The provider refused, or its answer could not be trusted. The message is safe to show. */
export class OidcError extends Error {}

const ALGORITHMS = ["RS256", "ES256", "PS256"];
const random = () => randomBytes(32).toString("base64url");

/** The secrets of one sign-in at the provider: state, nonce, and the PKCE verifier with its challenge. */
export const newRound = () => {
  const verifier = randomBytes(48).toString("base64url");
  return { state: random(), nonce: random(), verifier, challenge: createHash("sha256").update(verifier).digest("base64url") };
};

type Metadata = { issuer: string; authorization_endpoint: string; token_endpoint: string; jwks_uri: string; userinfo_endpoint?: string };

/** A request as `call` takes it. */
export type CallInit = { method?: string; headers?: Record<string, string>; body?: string };

/** `fetch`, except that it can leave a home-made certificate unchecked (verify_tls: false), which fetch can't. */
export const call = (url: string, init: CallInit, verifyTls: boolean): Promise<Response> =>
  new Promise((done, fail) => {
    const u = new URL(url);
    const go = u.protocol === "https:" ? httpsRequest : httpRequest;
    const options = { method: init.method ?? "GET", headers: init.headers ?? {}, timeout: 15_000, rejectUnauthorized: verifyTls };
    const req = go(u, options, res => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("error", fail);
      res.on("end", () => {
        const status = res.statusCode ?? 502;
        const body = [204, 205, 304].includes(status) ? null : Buffer.concat(chunks);
        const shown = status < 200 ? 502 : status;
        done(new Response(body, { status: shown }));
      });
    });
    req.on("timeout", () => req.destroy(new Error("timeout")));
    req.on("error", fail);
    req.end(init.body);
  });

/** A sign-in at an OpenID Connect provider: its metadata and keys, the authorization URL, and the code traded for verified claims. */
export class OidcClient {
  private meta: Metadata | null = null;
  private keys: JWTVerifyGetKey | null = null;

  constructor(private readonly login: Oidc) {}

  private call = (url: string, init: CallInit = {}): Promise<Response> => call(url, init, this.login.verify_tls);

  private async json(url: string, what: string, headers: Record<string, string> = {}): Promise<Record<string, unknown>> {
    try {
      const r = await this.call(url, { headers: { accept: "application/json", ...headers } });
      const data: unknown = r.ok ? await r.json() : null;
      if (isObject(data)) {
        return data;
      }
    } catch {
      // answered below, like a refusal
    }
    throw new OidcError(`${this.login.name}${what}.`);
  }

  private async metadata(): Promise<Metadata> {
    if (!this.meta) {
      const data = await this.json(`${withoutTrailingSlashes(this.login.issuer)}/.well-known/openid-configuration`, " could not be reached");
      for (const key of ["issuer", "authorization_endpoint", "token_endpoint", "jwks_uri"]) {
        if (typeof data[key] !== "string") {
          throw new OidcError(`${this.login.name}'s discovery document has no ${key}.`);
        }
      }
      this.meta = data as Metadata;
    }
    return this.meta;
  }

  /** The provider's authorization URL for this round, which sends the person back to `redirectUri`. */
  async authorizeUrl(round: { state: string; nonce: string; challenge: string }, redirectUri: string): Promise<string> {
    const u = new URL((await this.metadata()).authorization_endpoint);
    const query = {
      response_type: "code",
      client_id: this.login.client_id,
      redirect_uri: redirectUri,
      scope: this.login.scopes.join(" "),
      state: round.state,
      nonce: round.nonce,
      code_challenge: round.challenge,
      code_challenge_method: "S256",
    };
    for (const [k, v] of Object.entries(query)) {
      u.searchParams.set(k, v);
    }
    return u.toString();
  }

  /**
   * Trades the code and answers the verified ID token's claims, completed from the userinfo endpoint: providers such as Authentik put
   * profile claims (`preferred_username`, `groups`) only there unless told otherwise. The ID token's own claims win; userinfo for another
   * `sub` is refused.
   */
  async claims(code: string, verifier: string, nonce: string, redirectUri: string): Promise<{ claims: Record<string, unknown>; access: string | null }> {
    const { name, client_id, client_secret } = this.login;
    const meta = await this.metadata();
    const form = { grant_type: "authorization_code", code, redirect_uri: redirectUri, code_verifier: verifier, client_id };
    const basic: Record<string, string> = client_secret ? { authorization: `Basic ${Buffer.from(`${client_id}:${client_secret}`).toString("base64")}` } : {};
    const headers = { accept: "application/json", "content-type": "application/x-www-form-urlencoded", ...basic };
    let r: Response;
    try {
      r = await this.call(meta.token_endpoint, { method: "POST", headers, body: new URLSearchParams(form).toString() });
    } catch {
      throw new OidcError(`${name} could not be reached.`);
    }
    const tokens: unknown = await r.json().catch(() => null);
    const answer = isObject(tokens) ? tokens : {};
    if (!r.ok) {
      throw new OidcError(`${name} refused the sign-in (${typeof answer.error === "string" ? answer.error : r.status}).`);
    }
    if (typeof answer.id_token !== "string") {
      throw new OidcError(`${name} sent no ID token.`);
    }
    const own = await this.verify(answer.id_token, nonce);
    const access = typeof answer.access_token === "string" ? answer.access_token : null;
    if (!access || typeof meta.userinfo_endpoint !== "string") {
      return { claims: own, access };
    }
    const info = await this.json(meta.userinfo_endpoint, "'s user info could not be read", { authorization: `Bearer ${access}` });
    if (info.sub !== own.sub) {
      throw new OidcError(`${name}'s user info is for another account.`);
    }
    return { claims: { ...info, ...own }, access };
  }

  private async verify(idToken: string, nonce: string): Promise<Record<string, unknown>> {
    const { name, client_id } = this.login;
    const meta = await this.metadata();
    // jose asks for the keys again for an unknown kid: the provider may have rotated them
    this.keys ??= createRemoteJWKSet(new URL(meta.jwks_uri), {
      cooldownDuration: 5_000,
      [customFetch]: (url, o) => this.call(url, { headers: Object.fromEntries(o.headers) }),
    });
    try {
      const { payload } = await jwtVerify(idToken, this.keys, {
        algorithms: ALGORITHMS,
        audience: client_id,
        issuer: meta.issuer,
        clockTolerance: 60,
        requiredClaims: ["exp", "iat", "sub"],
      });
      if (payload.nonce !== nonce) {
        throw new OidcError(`The sign-in at ${name} could not be verified (nonce).`);
      }
      return payload;
    } catch (e) {
      if (e instanceof OidcError) {
        throw e;
      }
      throw new OidcError(`The sign-in at ${name} could not be verified (${e instanceof errors.JOSEError ? e.code : (e as Error).name}).`);
    }
  }
}

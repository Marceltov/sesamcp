// OAuth access tokens for the app's REST API (/api/v1, the OAuth server's second resource), in any Better Auth instance that has Sesamcp's
// OAuth server in it. A token for /mcp, an API token and a session cookie are no such token.
import { requestToResourceInput, verifyAccessTokenRequest } from "better-auth/oauth2";
import type { AnyAuth } from "./connections.js";
import { whoFor, type McpContext } from "./route.js";
import type { Who } from "./tools.js";

type Claims = { person: string; clientId: string; issuedAt: number | undefined };

/** Whom a request's access token for /api/v1 names (signature, issuer, audience, expiry), and through which client; null without one. */
export async function apiTokenClaims(req: Request, auth: AnyAuth, signIn: { baseUrl: string; jwksUrl?: string }): Promise<Claims | null> {
  try {
    const claims = await verifyAccessTokenRequest(requestToResourceInput(req), {
      verifyOptions: { issuer: `${signIn.baseUrl}/api/auth`, audience: `${signIn.baseUrl}/api/v1` },
      ...(signIn.jwksUrl ? { jwksUrl: signIn.jwksUrl } : { jwksFetch: () => auth.api.getJwks() }),
    });
    const clientId = typeof claims.azp === "string" ? claims.azp : typeof claims.client_id === "string" ? claims.client_id : null;
    return typeof claims.sub === "string" && clientId ? { person: claims.sub, clientId, issuedAt: claims.iat } : null;
  } catch {
    return null;
  }
}

/** Who a request with an access token for /api/v1 acts for: a person who still may, through a client they still allow. Null for anyone else. */
export async function authenticateApi(req: Request, ctx: McpContext): Promise<Who | null> {
  const t = await apiTokenClaims(req, ctx.auth, ctx.signIn);
  const who = t && (await whoFor(ctx, t.person, t.clientId, t.issuedAt));
  return typeof who === "object" ? who : null;
}

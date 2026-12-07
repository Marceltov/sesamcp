// The OAuth server MCP clients sign in through, as Better Auth plugins: for openAuth (sesamcp/signin), and for an app that has accounts of
// its own in a Better Auth instance of its own (open sign-up, account numbers, whatever they are). Either way /mcp, the tokens and the
// connections are SesaMCP's.
import { cimd } from "@better-auth/cimd";
import { fetchClientMetadataResource } from "@better-auth/cimd/node";
import { mcp, type McpOptions } from "@better-auth/mcp";
import { symmetricDecrypt } from "better-auth/crypto";
import { jwt } from "better-auth/plugins/jwt";
import type { AnyAuth } from "./connections.js";

/** Seconds an MCP access token lives: a JWT can't be revoked before it expires, so it is short and the client refreshes it. */
export const ACCESS_TOKEN_SECONDS = 600;

/** Paths an app's Better Auth switches off (its `disabledPaths`): /token would turn a browser session into a JWT signed with the same keys. */
export const DISABLED_PATHS = ["/token"];

/** Where the OAuth server lives and which pages it sends the person to. */
export type OAuthServerOptions = {
  /** PUBLIC_URL, without a trailing slash. */
  baseUrl: string;
  pages: { signIn: string; consent: string };
  /** Whether /api/v1 is a resource of its own that scripts can get tokens for; default true. */
  api?: boolean;
  /** What an app sets differently at the OAuth provider (scopes, a pre-login page). */
  provider?: Omit<McpOptions, "resource" | "loginPage" | "consentPage" | "grantTypes" | "accessTokenExpiresIn">;
};

/** The Better Auth plugins that make an app an OAuth server for MCP clients: JWT access tokens, the OAuth provider, and its pages. */
export function oauthPlugins({ baseUrl, pages, api = true, provider = {} }: OAuthServerOptions) {
  return [
    // Signs the access tokens; /mcp checks them against /api/auth/jwks. A session never becomes a JWT signed with the same keys: no
    // set-auth-jwt header on get-session, and /token is switched off (DISABLED_PATHS).
    jwt({ disableSettingJwtHeader: true }),
    mcp({
      // The REST API is a second resource: a script registers for it (`resources`) and asks for a token with resource=<base>/api/v1,
      // which is then bound to that alone. An /mcp token is refused there, and the reverse.
      ...(api ? { resources: [`${baseUrl}/api/v1`], clientRegistrationAllowedResources: [`${baseUrl}/api/v1`] } : {}),
      // claude.ai registers itself (RFC 7591); clients with a metadata document use cimd() below.
      allowDynamicClientRegistration: true,
      allowUnauthenticatedClientRegistration: true,
      ...provider,
      loginPage: pages.signIn,
      consentPage: pages.consent,
      resource: `${baseUrl}/mcp`,
      accessTokenExpiresIn: ACCESS_TOKEN_SECONDS,
      // Tokens only ever stand for a person: no client_credentials grant, whose tokens name nobody.
      grantTypes: ["authorization_code", "refresh_token"],
    }),
    cimd({ fetchClientMetadataResource, metadataProfile: "mcp-2026-07-28" }),
  ] as const;
}

/**
 * The signing keys are sealed with the instance's secret: after it changed they can't be opened and every token request would fail. Call at
 * start: drops them when they don't open (the next token makes a new one; the tokens signed with the old ones end) and says whether it did.
 */
export async function dropUnreadableKeys(auth: AnyAuth): Promise<boolean> {
  const ctx = await auth.$context;
  const keys = (await ctx.adapter.findMany({ model: "jwks" })) as { privateKey: string }[];
  for (const k of keys) {
    const opens = await symmetricDecrypt({ key: ctx.secretConfig, data: JSON.parse(k.privateKey) as string }).then(
      () => true,
      () => false,
    );
    if (opens) {
      continue;
    }
    await ctx.adapter.deleteMany({ model: "jwks", where: [] });
    return true;
  }
  return false;
}

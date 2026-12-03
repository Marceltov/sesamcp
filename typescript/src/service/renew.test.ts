import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, test, vi } from "vitest";
import { EXPIRES } from "./app.js";
import { ConfigError, loadServiceConfig } from "./config.js";
import { loginHooks, RENEWABLE, usesAccessToken } from "./login.js";

// login.oidc.credential.renew: a credential made with {user} alone (Mealie's reverse-proxy login) is made again.
const EXAMPLE = join(import.meta.dirname, "../../../docs/examples/mealie-oidc.yaml");
const ENV = {
  MEALIE_URL: "http://mealie:9000",
  MEALIE_REVERSE_PROXY_SECRET: "rp-secret",
  OIDC_ISSUER: "https://idp/",
  OIDC_CLIENT_ID: "c",
  OIDC_CLIENT_SECRET: "s",
};
const CLAIMS = { email: "marcel@example.org", groups: ["mealie-users"] };

afterEach(() => vi.unstubAllGlobals());

function mealie(): Request[] {
  const seen: Request[] = [];
  vi.stubGlobal("fetch", async (url: string, init: RequestInit) => {
    seen.push(new Request(url, init));
    return Response.json({ access_token: `mealie-${seen.length}`, token_type: "bearer", expires_in: 172800 });
  });
  return seen;
}

test("the Mealie example renews, with the user and the secret, and never asks for the access token", async () => {
  const s = loadServiceConfig(EXAMPLE, ENV);
  expect(s.login.oidc?.credential?.renew).toBe(true);
  expect(usesAccessToken(s)).toBe(false);
  const seen = mealie();
  const grant = (await loginHooks(s, () => {}, "k").identity(CLAIMS))!;
  expect(grant).toMatchObject({ user: "marcel@example.org", token: "mealie-1", [RENEWABLE]: "1" });
  expect(Number(grant[EXPIRES]) - Date.now() / 1000).toBeCloseTo(172800, -1);
  expect(seen[0]!.url).toBe("http://mealie:9000/api/auth/reverse-proxy");
  expect(seen[0]!.headers.get("x-forwarded-user")).toBe("marcel@example.org");
  expect(seen[0]!.headers.get("x-mealie-reverse-proxy-secret")).toBe("rp-secret");
  expect(seen[0]!.headers.has("authorization")).toBe(false);
});

test("remint makes it again only for a grant the provider vouched for", async () => {
  const s = loadServiceConfig(EXAMPLE, ENV);
  const seen = mealie();
  const hooks = loginHooks(s, () => {}, "k");
  const grant = (await hooks.identity(CLAIMS))!;
  const again = await hooks.remint({ ...grant, [EXPIRES]: "1" });
  expect(again).toMatchObject({ user: "marcel@example.org", token: "mealie-2" });
  expect(Number(again![EXPIRES])).toBeGreaterThan(Date.now() / 1000);
  expect(await hooks.remint({ user: "marcel@example.org", token: "typed" })).toBeNull(); // no mark: another way in made it
  expect(seen).toHaveLength(2);
});

test("renew is refused when the request needs the provider's access token", () => {
  const dir = mkdtempSync(join(tmpdir(), "renew-"));
  const file = join(dir, "c.yaml");
  writeFileSync(
    file,
    `service_name: X
upstream: http://up/mcp
login:
  oidc:
    issuer: https://idp/
    client_id: c
    allowed_users: [marcel]
    credential: {request: {url: "http://up/t", headers: {Authorization: "Bearer {access_token}"}}, token: token, renew: true}
upstream_headers: {Authorization: "Bearer {token}"}
`,
  );
  expect(() => loadServiceConfig(file, {})).toThrow(ConfigError);
  expect(() => loadServiceConfig(file, {})).toThrow(/renew: the request uses \{access_token\}/);
});

# Sesamcp

**Real sign-in for every MCP server.** Sesamcp puts an MCP server in front of your API (tools generated from its OpenAPI spec), or in front of an MCP server you already have, and makes everyone sign in as themselves: through your identity provider (Authentik, Keycloak, any OpenID Connect), or with their own API key or password where there is no single sign-on. Each tool call reaches your API with that person's own credential. You don't build OAuth.

- **Both ways on one page:** single sign-on first, the key or password form folded under it.
- **Link once:** an account at your provider is tied to the app's own key, asked for one time.
- **A library and a service:** `sesamcp.server.build_server` for a server of your own in Python, or the image `ghcr.io/marceltov/sesamcp` with one YAML file.

Docs: [quick start](https://marceltov.github.io/sesamcp/getting-started/), [sign-in](https://marceltov.github.io/sesamcp/sign-in/), [configuration](https://marceltov.github.io/sesamcp/configuration/), [showcase](https://marceltov.github.io/sesamcp/showcase/).

```bash
docker run --rm -v ./sesamcp.yaml:/c.yaml ghcr.io/marceltov/sesamcp sesamcp check /c.yaml
```

## Licence

[GNU Affero General Public License v3.0](https://github.com/Marceltov/sesamcp/blob/main/LICENSE), or a [commercial licence](https://marceltov.github.io/sesamcp/licensing/) for closed products. Outside contributions need the [CLA](https://github.com/Marceltov/sesamcp/blob/main/CLA.md).

Sesamcp grew out of mcp-login-oauth and mcp-login-proxy, which it replaces.

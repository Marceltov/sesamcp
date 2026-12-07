# SesaMCP

**Real sign-in for every MCP server.** SesaMCP puts an MCP server in front of your API (tools generated from its OpenAPI spec), or in front of an MCP server you already have, and makes everyone sign in as themselves: through your identity provider (Authentik, Keycloak, any OpenID Connect), or with their own API key or password where there is no single sign-on. Each tool call reaches your API with that person's own credential. You don't build OAuth.

- **Both ways on one page:** single sign-on first, the key or password form folded under it.
- **Link once:** an account at your provider is tied to the app's own key, asked for one time.
- **A library and a service:** `sesamcp.server.build_server` for a server of your own in Python, or the image `ghcr.io/marceltov/sesamcp`, the service in Go, with one YAML file.

Docs: [quick start](https://sesamcp.marceltov.de/getting-started/), [sign-in](https://sesamcp.marceltov.de/sign-in/), [configuration](https://sesamcp.marceltov.de/configuration/), [showcase](https://sesamcp.marceltov.de/showcase/).

```bash
docker run --rm -v ./sesamcp.yaml:/c.yaml ghcr.io/marceltov/sesamcp sesamcp check /c.yaml
```

## Licence

[GNU Affero General Public License v3.0](https://github.com/Marceltov/sesamcp/blob/main/LICENSE), or a [commercial licence](https://sesamcp.marceltov.de/licensing/) for closed products. Outside contributions need the [CLA](https://github.com/Marceltov/sesamcp/blob/main/CLA.md).

SesaMCP grew out of mcp-login-oauth and mcp-login-proxy, which it replaces.

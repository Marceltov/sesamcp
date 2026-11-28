# Showcase

Every MCP server here runs on Sesamcp, every day, in one household's homelab. Each one is a different answer to the same question: how does a person prove who they are to *this* app, without anyone building OAuth?

## Built with the library

Servers whose tools come from the app's own OpenAPI spec, with a sign-in written for that app.

<div class="grid cards" markdown>

-   **[paperless-ngx-mcp](https://github.com/Marceltov/paperless-ngx-mcp)**

    Paperless-ngx, the document archive. Tools from its `/api/schema/`, as the person signed in.

    *Way in:* Paperless user name, password and 2FA code, which fetch the person's API token from Paperless; people who sign in to Paperless through single sign-on paste that token instead.

-   **[invoiceninja-mcp](https://github.com/Marceltov/invoiceninja-mcp)**

    Invoice Ninja, invoices and clients. Tools from the spec of the release the instance runs.

    *Way in:* email, password and the 2FA code; Sesamcp mints the person an Invoice Ninja token named for the connector, and revokes it when the connector is removed.

-   **[karakeep-mcp](https://github.com/Marceltov/karakeep-mcp)**

    Karakeep, bookmarks and read-later. Tools from the release spec, plus hand-written ones for files.

    *Way in:* a Karakeep API key (the page says which scopes the tools need), or email and password, which mint a new key named after Claude.

-   **[mailflow-mcp](https://github.com/Marceltov/mailflow-mcp)**

    MailFlow webmail: read mail, sort it, write drafts, never send. Hand-written tools, behind the service.

    *Way in:* a MailFlow API token, checked against MailFlow before it is accepted.

</div>

## Run as the service

Existing MCP servers that had only a static token, or no login at all, with Sesamcp in front from a config file.

| In front of | Way in | How the app gets the person |
|---|---|---|
| **Trilium Notes**' built-in MCP server | password and TOTP code | exchanged at Trilium's login for an ETAPI token, revoked at sign-out ([example](https://github.com/Marceltov/sesamcp/blob/main/docs/examples/trilium.yaml)) |
| **OpenCloud** (opencloud-mcp) | Authentik, group-checked | the provider's access token buys an OpenCloud app token; nobody pastes one ([example](https://github.com/Marceltov/sesamcp/blob/main/docs/examples/opencloud-oidc.yaml)) |
| **Grafana**'s MCP server | a Grafana service-account token | passed as `X-Grafana-Service-Account-Token`, so Grafana's own roles decide |
| **OpenBB**'s MCP server | Authentik, group `trading` | the app has no login: the group check is the gate ([example](https://github.com/Marceltov/sesamcp/blob/main/docs/examples/openbb.yaml)) |

## Yours here

A server built on Sesamcp can be listed here: open an issue with its repository and how people sign in.

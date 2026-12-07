# SesaMCP for TypeScript

Per-person sign-in for MCP servers of your own, on [Better Auth](https://www.better-auth.com/): sign-in by mail, passkey or provider, the OAuth server MCP clients need, API tokens for scripts, and tools whose results say what to do next. Framework-free: every part takes a `Request` and gives a `Response`.

| Entry point       | What                                                                                     |
| ----------------- | ---------------------------------------------------------------------------------------- |
| `sesamcp/signin`  | `openAuth`, `signInFromEnv`: accounts, sessions and the OAuth server                     |
| `sesamcp/mcp`     | `mcpRoute`, `defineTool`, `refuse`, `connections`, `revokeConnection`                    |
| `sesamcp/tokens`  | `createApiToken`, `listApiTokens`, `revokeApiToken`, `restCaller`                        |
| `sesamcp/service` | `openService`, `serve`: what a config file describes, as the `sesamcp` command serves it |
| `sesamcp/testing` | `freshAuth`, `signedInCookie`, `callTool`: be someone in a test, without a mail          |

An app keeps its own settings on the person (a time zone, say) with `openAuth`'s `userFields`: [the library guide](https://sesamcp.marceltov.de/library/) says how.

Next.js apps use [next-app-kit](https://github.com/Marceltov/next-app-kit), which adds the route handlers, REST and uploads.

Documentation: [sesamcp.marceltov.de](https://sesamcp.marceltov.de/). Licence: AGPL-3.0, or a [commercial licence](https://sesamcp.marceltov.de/licensing/).

# 3. An app is a config

Date: 2026-11-29. Status: accepted. The first four points were decided by the owner, the fifth and the dropped wait by the builder; written down on 2026-12-01.

The first build fitted Sesamcp to each server that existed already: their token prefixes, their config shapes, parameters only one of them used. Each made sense alone; together they were a collection of special cases, and the servers no longer showed that an API with a spec becomes an MCP server without code.

- **An app with a spec is a config file**, with guides and, where its spec is wrong, an overlay. What the config can't say becomes a feature for every API, or is not built. No code path in Sesamcp is for one app.
- **No backwards compatibility** with mcp-login-oauth and mcp-login-proxy: no old prefixes, stores or config shapes. People reconnect once. An app that uses Sesamcp as a library and holds accounts keeps those.
- **Tests drive the app that production serves**, built by the same function.
- **No tool that calls any URL of the API.** Where an endpoint is missing from a spec, an overlay adds it.
- **An operation with several files stays as it is generated.** Only one with exactly one binary field takes `content_base64`, `url` or an upload.

The cost: a convenience that fits one app only, such as waiting for Paperless-ngx's queued tasks, is gone; the guide says what to call instead. Keys the old servers minted are known only to their old stores and are deleted by hand in the app.

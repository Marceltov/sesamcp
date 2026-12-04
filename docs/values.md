# What Sesamcp stands for

Sesamcp is the sign-in in front of an MCP server: it makes each person sign in as themselves, and then forwards every tool call to the app with that person's own credential, in front of an API described by OpenAPI or of an MCP server that exists already. This page says what it will stay, whoever runs it and whatever it grows into.

It is for anyone deciding whether to trust their app's sign-in to it, and it is the yardstick for every change: a contribution, from a person or an AI, is judged against these points, and a review names the one it touches ("this breaks V1").

## Lines never crossed

When a feature would be easier, or would sell better, by bending one of these, the feature changes or is not built.

### V1. Every call carries the credential of the person who signed in

Sesamcp forwards what each person provides, so each person has their own login in the app and the app sees who did what, with that person's rights and history. It offers every way to get there, and it is built around this order of preference:

1. **Single sign-on that yields the person's own credential for the app**: minted from the sign-in (`oidc.credential`), or the app's own OAuth (`login.app`), and renewed (`renew`, a refresh token) so nobody has to reconnect.
2. **The person's own key or password, typed into Sesamcp's form** (`verify`, `exchange`), for an app that offers no such way. When the app's own key decides what the person may do, a provider sign-in in front of it adds little; *link once* (`oidc.link`) is there for deployments that want it.
3. **One access token shared by everyone**, for an app that offers truly no per-person credential.

Whoever runs Sesamcp configures what they want. What Sesamcp itself does is lead to the highest way the app allows: its docs, examples and defaults take that way, and a lower one says what it gives up.

**Rules out:** a shared service key as Sesamcp's default; a config example, guide or quick start that takes a lower way where the app allows a higher one, or that doesn't say what a lower way gives up; a feature that makes a lower way easier to set up than a higher one; a sign-in mode in which the app only says who signed in and a service key does the calls; Sesamcp falling back to a shared key when a person's credential is refused or can't be renewed.

**ADRs:** [0003](https://github.com/Marceltov/sesamcp/blob/main/docs/adr/0003-an-app-is-a-config.md), [0007](https://github.com/Marceltov/sesamcp/blob/main/docs/adr/0007-an-app-that-signs-in-hands-over-a-credential.md)

### V2. A credential stays on your servers, and nothing usable rests

The client only ever holds Sesamcp's own opaque tokens, which mean nothing outside the deployment. The person's key, password, provider token and the credential sent to the app never reach the client, a log or another host. What a login keeps is only what the calls need, encrypted with a key derived from the server's secret.

**Rules out:** handing the app's credential, or the provider's token, to the MCP client; the client's own headers reaching the app; storing a credential, a token or a form value unencrypted, or keeping a password or a provider token beyond the request that needs it; logging form values, OIDC claims, tokens, keys or a URL that may hold one; sending a person's credential to a host other than the app.

**ADRs:** [0002](https://github.com/Marceltov/sesamcp/blob/main/docs/adr/0002-uploads-by-url.md), [0007](https://github.com/Marceltov/sesamcp/blob/main/docs/adr/0007-an-app-that-signs-in-hands-over-a-credential.md)

### V3. Closed unless the config opens it, and revoked is gone

Who gets in is the config's to say, and a server that doesn't say is not open. An account at the provider alone is never enough. Revoking a connection stops its client at the next call, and signing in again never brings an old token back.

**Rules out:** a server that starts open because a mode or a sign-in is missing; single sign-on without `allowed_users` or `allowed_groups`; private network addresses reachable without the operator saying so; revocation that waits for a token to expire; a token that outlives the connection it was issued on.

**ADRs:** [0004](https://github.com/Marceltov/sesamcp/blob/main/docs/adr/0004-a-token-stands-on-its-connection.md), [0005](https://github.com/Marceltov/sesamcp/blob/main/docs/adr/0005-closed-unless-the-config-opens-it.md)

## What you can rely on

### V4. It runs where you run it

Sesamcp is a container or a library on your own servers, with its store in one folder next to it. It calls your identity provider, your app and the hosts your config names, and nothing else. Losing the store only makes people sign in again.

**Rules out:** a hosted sign-in service that deployments depend on; telemetry or calls home; a store that only works in one company's cloud.

**ADRs:** none yet

### V5. Standards any MCP client speaks

The sign-in is an OAuth 2.1 authorization server with PKCE and dynamic client registration, as the MCP specification asks, so every client that follows it connects without anything made for it. Toward the apps it speaks their published standards too: OpenID Connect, OAuth 2.0 (RFC 6749), OpenAPI.

**Rules out:** token formats or endpoints of our own where a standard exists; behaviour tuned to one client that breaks the standard for others.

**ADRs:** [0001](https://github.com/Marceltov/sesamcp/blob/main/docs/adr/0001-two-languages-one-contract.md), [0007](https://github.com/Marceltov/sesamcp/blob/main/docs/adr/0007-an-app-that-signs-in-hands-over-a-credential.md)

### V6. Open source, and signing in stays free

Sesamcp is under the AGPL-3.0 for everyone, with a commercial licence beside it for products that can't share their code. Signing in, in every way it offers, stays in the free version. What is sold besides is setup, support, and features only companies need, in a folder of their own.

**Rules out:** moving a way to sign in, or a part of V1 to V3, behind the commercial licence; copying code into Sesamcp that its licence doesn't allow (no Teamscale code).

**ADRs:** [0006](https://github.com/Marceltov/sesamcp/blob/main/docs/adr/0006-agpl-and-a-commercial-licence.md)

## Principles that follow

### V7. An app is a config

An app with a spec becomes an MCP server through a config file, with guides and, where its spec is wrong, an overlay. What the config can't say becomes a feature for every API, or is not built.

**Rules out:** a code path, a token prefix or a parameter for one app; backwards compatibility shims for the servers Sesamcp replaced; a general tool that calls any path of the API unless an ADR says when a config may open it.

**ADRs:** [0003](https://github.com/Marceltov/sesamcp/blob/main/docs/adr/0003-an-app-is-a-config.md)

### V8. Two languages, one contract

Sesamcp exists in Python and in TypeScript, and the conformance suite says what both promise over HTTP. A release needs both green; where the two differ, the suite decides, and a difference that stays is written down.

**Rules out:** a feature in one language only without a decision that says so; a release with one language's suite failing; a behaviour the suite doesn't check because only one language has it.

**ADRs:** [0001](https://github.com/Marceltov/sesamcp/blob/main/docs/adr/0001-two-languages-one-contract.md)

### V9. Tool hints a client can trust

A client decides whether to ask before a call by the hints of the tool it calls, so the hints say what the operation does: read-only, a write, or destructive. Where several operations stand behind one tool, the server enforces that each is of the tool's kind.

**Rules out:** one tool that calls every operation under one set of hints; a call tool that runs an operation of another kind; a read-only tool that can write; dropping the escape hatch that lets a client allow or refuse one destructive operation alone.

**ADRs:** [0008](https://github.com/Marceltov/sesamcp/blob/main/docs/adr/0008-discovery-calls-by-kind.md)

## Changing this page

Points keep their numbers, so that reviews and issues citing them stay right. A change needs the maintainer's approval and says why in its pull request. Weakening a line never crossed is a change to what Sesamcp is.

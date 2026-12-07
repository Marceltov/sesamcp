# Security

## Where credentials go

Only to your own servers. The sign-in page is served by SesaMCP:

1. The MCP client (say claude.ai) sends the person's browser to SesaMCP's `/authorize`.
2. They sign in there: at your identity provider, or on the form. The browser posts the form to SesaMCP over your HTTPS.
3. SesaMCP checks it the way the config says. Nothing from the form, no claim and no token is logged.
4. The client receives an authorization code and trades it for opaque tokens, which mean nothing outside this deployment.

The client never sees what was typed, the provider's tokens, or the credential SesaMCP sends to the app. Requests to the app carry `upstream_headers` only: the client's own headers, its token above all, never reach it.

## What is stored

In `/data` (the image's own files in `SESAMCP_DATA/go`), encrypted with a key derived from `MCP_OAUTH_SECRET`: the registered clients, and for each login its tokens and the variables the calls to the app need.

| Way in | A login keeps |
|---|---|
| `users` | the user name only |
| `verify`, `upstream` | the form values the headers use (an API key) |
| `exchange` | the token from the login answer, form values the headers use, and a keyed hash of the account |
| `oidc` | the user name, plus a `credential` if one is made (with `renew`, when it ends); the provider's tokens are dropped after the check |
| `email` | the address; with `link` the linked key instead, under a hash of the address |
| `oidc` with `link` | the user name and the linked key; the link itself under a hash of the issuer and `sub` |

Anyone with the volume *and* the secret could use what is stored: keep `MCP_OAUTH_SECRET` out of the compose file and treat the volume like the app's own data.

## Who gets in

- At the provider: only `allowed_users` or members of `allowed_groups`; an account alone is never enough. The ID token is checked (issuer, audience, nonce, signature), the state is single-use, PKCE throughout.
- On the form: a refused login answers after a short delay; after a few on the same page it has to start again.
- With `users`: argon2id hashes only, an unknown name takes as long as a wrong password, and raw tokens are refused, since nothing behind would check them.
- By email: only `allowed` addresses get a code; it is kept as a hash, counts only in the browser that asked, once, for ten minutes and five tries.
- With link once: a key is linked only after the app accepted it, and only to an account the provider signed in or an address that proved itself.

## A credential made again

With `login.oidc.credential.renew`, SesaMCP makes a person's credential again by itself, from the user name the provider signed in and a secret the app shares with SesaMCP (Mealie's reverse-proxy secret). That secret is a key to every account of the app: with it and a way to the app, anyone can make a credential for any user, with no sign-in. It belongs in the environment or the vault and nowhere else, and the app's port must not be reachable from where SesaMCP is published. A request that needs the provider's access token can't be renewed (the token is never stored), and a login the form made is never renewed: only the provider vouches for the user name.

## What it can't protect

A signed-in client has whatever the app gives that credential. The app's own port must not be reachable from where SesaMCP is published. Connect only clients you trust, and remove the ones you no longer use.

## Upload URLs

`create_upload` hands a URL to the model, so treat it as seen. It is 32 random bytes, stored only as a hash, works for 15 minutes, takes one file and can read nothing. The file is usable only by the person and client that made the upload. Number and room per person, size and total on disk are limited; one person is at most half of the room, over all their clients and sign-ins. When the room is full, the oldest file of whoever holds the most makes way for someone who holds less. A pasted key counts as a person: the app alone knows whose it is. A reverse proxy's access log holds the URL; by then it has been used or has expired.

## Reporting

Report a vulnerability privately through GitHub's [*Report a vulnerability*](https://github.com/Marceltov/sesamcp/security/advisories/new), not in an issue. [SECURITY.md](https://github.com/Marceltov/sesamcp/blob/main/SECURITY.md) says what is covered, which versions get fixes and what each release carries.

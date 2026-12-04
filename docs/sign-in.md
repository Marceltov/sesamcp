# Sign-in

Every MCP client that connects gets the same thing: an OAuth 2.1 authorization server with dynamic client registration and PKCE, as the MCP spec asks for. What differs is the page the person signs in on. It offers a form, single sign-on, the app's own login page or a code by email; a form goes beside any of the others.

## A form

The person types what your app checks: an API key, a user name and password, a 2FA code. Sesamcp checks it one of four ways (`login` in the [configuration](configuration.md#the-config-file)):

| Check | What happens | Fits |
|---|---|---|
| `verify` | one request with the values (e.g. `GET /api/me`); a 2xx accepts them | an API with personal keys |
| `exchange` | the values are sent to the app's login URL; a token from the answer is kept | an app that mints a token from a password |
| `upstream` | one MCP `initialize` with the values (proxy mode) | an MCP server that checks its own token |
| `users` | a fixed list of argon2id hashes | a server with no login of its own |

Nothing typed into the form is logged; the login keeps only what the calls to the app need.

## Single sign-on

With `login.oidc`, the page shows *Continue with Authentik* (or your provider's name). Sesamcp does the authorization-code round trip with PKCE, checks the ID token, and lets in whoever is in `allowed_users` or one of `allowed_groups`. An account at the provider alone is never enough.

What the person then gets at the app depends on the app:

- **It trusts the provider's user** (OpenBB behind Authentik): `{user}` is passed on, for example as a header.
- **It makes a credential from the provider's token** (OpenCloud's app tokens): `credential` sends one request with the access token right after the sign-in and keeps the answer. Nobody pastes anything.
- **It makes a credential for a user name and a shared secret** (Mealie's reverse-proxy login): the same `credential`, without the access token, and with `renew` Sesamcp makes it again before it ends and whenever the app refuses it, so nobody has to reconnect. Whoever holds that secret can act as anyone in the app: it stays with Sesamcp.
- **It knows nothing about the provider**: then single sign-on can't give the app a credential, and the [form](#a-form) alone, with the person's own key, is the way ([V1](values.md#v1-every-call-carries-the-credential-of-the-person-who-signed-in), step 2); *link once*, below, only where a provider sign-in is required anyway.

## At the app itself

With `login.app`, the page shows *Continue with Bambuddy* (or your app's name), and the button leads to the **app's own** login page: the app is its own OAuth authorization server. The person signs in there however the app allows (password, two factors, the app's own single sign-on) and agrees once. No provider of yours stands in between, and no shared service key does the calls.

```mermaid
sequenceDiagram
  participant B as Browser
  participant S as Sesamcp
  participant A as The app
  B->>S: Continue with Bambuddy
  S->>B: to the app's page (code, PKCE, state)
  B->>A: sign in, agree
  A->>B: back to /login/callback with a code
  B->>S: code, state
  S->>A: token endpoint: code, verifier, client secret
  A->>S: who it is, and a credential
  S->>B: back to the MCP client
```

Sesamcp keeps the credential from the answer and sends it with every call, so the app sees the person, with their own rights and history. **An answer without a credential refuses the login**: an app that only says who signed in cannot be called as that person. Who may get in is still the config's to say (`allowed_users`, `allowed_groups`). When the app hands out a refresh token, the credential is renewed before it ends; when the app refuses that, or a credential without a known end, the client has to sign in again.

The round trip is the one single sign-on takes: one `state` per sign-in, used once, in a cookie of the browser that started it; the PKCE verifier never leaves Sesamcp.

## A code by email

With `login.email`, the person types their address, gets a code by email, and types the code into the same page. Nothing but a mail server is needed: no provider, no passwords, no accounts. It fits a machine whose owner reads mail on their phone.

- **The mail holds a code and no link.** Reading it finishes nothing; the code counts only in the browser that asked for it.
- **A code** has eight digits, works once, for at most ten minutes, and ends after five wrong tries.
- **Only who is in `allowed`** gets a mail. Anyone else sees the same page at the same speed.
- **Sending is limited:** in 15 minutes one sender asks for 10 mails, and one inbox gets 20.

The app gets `{email}`, for example as a header, or each person [links their key once](#link-once).

Whoever reads the mailbox can sign in, and a code typed into a fake page is lost like a password: for stronger sign-in use a provider with passkeys. Taking an address off the list stops new sign-ins; a client already connected stays connected until it is revoked.

## Both on one page

Give `oidc`, `app` or `email` and a form check, and the page leads with the provider's button or the address field; the form folds under *Use an API key or password instead*. Each button says which way it is, so pressing one never sends the other. This is how one deployment serves people with an account at your provider and people without one.

## Link once

```mermaid
flowchart TD
  S[Continue with Authentik] --> G{in allowed_groups?}
  G -- no --> R[refused]
  G -- yes --> L{a key linked<br/>to this account?}
  L -- yes --> D[signed in with that key]
  L -- no --> F[the form: paste your key, once]
  F --> V{the app accepts it?}
  V -- yes --> K[linked, then signed in]
  V -- no --> F
```

Start at the provider's button: after the first time, a sign-in at the provider is all it takes.

**Where it fits:** [V1](values.md#v1-every-call-carries-the-credential-of-the-person-who-signed-in) prefers single sign-on that yields the app's credential (step 1), and otherwise the person's own key on the plain [form](#a-form), with no provider in front (step 2): when the app's key decides what the person may do, the provider adds no rights of its own. Link once is that step 2 with a provider in front, so use it only where the deployment needs the provider sign-in for its own sake, for example because every service there must be reached through it. It saves pasting the key again for each new client; it does not make the key any more the person's own.

With `oidc.link: true`, the provider decides who it is, and the app's own key decides what they may do. The first sign-in asks for that key on the form and stores it, encrypted, under the provider's issuer and the person's `sub`. Every later sign-in, from any client, uses it. *Link a different key* on the page replaces it; revoking one connector leaves the link in place, because the next sign-in needs it.

## Tokens

The client gets opaque access and refresh tokens that start with `sesamcp_`; they mean nothing outside this deployment. Logins are kept in `/data`, encrypted with a key from `MCP_OAUTH_SECRET`. A client that revokes its token ends that login, and `revoke` can tell the app to end its token too.

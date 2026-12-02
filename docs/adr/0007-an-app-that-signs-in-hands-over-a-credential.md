# 7. An app that signs people in hands over a credential, or nobody gets in

Date: 2026-12-02. Status: accepted. Asked for by the owner (Marceltov/sesamcp#20); the shape chosen by the builder.

Connecting an MCP client should open the app's **own** login page, and every call should run as the person who signed in there: no provider of ours in between, no shared service key. Apps such as Bambuddy ("connected apps") are their own OAuth authorization server for that: an authorization code with PKCE, redeemed with a client secret.

- **`login.app`**, a way in beside `oidc` and `email`, not an option of `oidc`: there is no discovery, no ID token and no provider, and the app's answer is the credential, not something that buys one (`oidc.credential`). The name says where the person signs in.
- **One round trip.** The browser binding, `state`, the `__Host-` cookie, `/login/callback` and the PKCE verifier are those of `login.oidc`; only the client differs (Python `signin/app.py`, TypeScript `service/app.ts`), so a fix to the round trip reaches both.
- **No credential, no login.** `take` names who it is (`user`) and at least one credential; an answer without it is refused. A mode in which the app only says who it is and a service key does the calls is not built: the app would see one user for everyone.
- **Closed unless the config opens it** (ADR 0005): `allowed_users` or `allowed_groups` is required, as with `oidc`.
- **The credential is renewed where it is used.** With `refresh_token` and `expires_in` in the answer, the call that finds the credential due renews it (one renewal at a time, the newest refresh token). A refusal of the app ends the connection, so the client's refresh fails and the person signs in again; an app that can't be reached leaves it. Without `expires_in` the credential stands until the app refuses it, and a tool call then says to reconnect.
- **Both token styles:** a form (RFC 6749) by default, a JSON body for apps that take one. The client secret is in the body either way (`client_secret_post`).

The cost: the app's refresh token is kept in the login (encrypted, like every credential), a credential that ends inside the 30-second margin is renewed at every call, and HTTP Basic client authentication at the token endpoint is not offered.

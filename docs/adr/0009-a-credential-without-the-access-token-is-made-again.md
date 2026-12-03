# 9. A credential made without the access token is made again, by Sesamcp

Date: 2026-12-03. Status: accepted. Asked for by the owner, for Mealie; the shape chosen by the builder.

Mealie takes no access token of Authentik's, but makes a session token for a user name and a shared secret (its reverse-proxy login), for 48 hours. With `login.oidc.credential` that token is made at the sign-in, and everyone acts as themselves; without more, every connector would have to reconnect every two days.

- **`credential.renew`, opt-in**, an option of the credential and not a way in of its own: the request, the answer and the variable are the credential's.
- **Only a request without `{access_token}`.** The provider's access token is used once and never stored (ADR 0007's rule for the app's tokens holds here too), so a request that needs it can only be sent at the sign-in. A config with both is refused at load instead of failing later.
- **Made again where it is refused.** An upstream 401 makes the credential again for that login and sends the call once more; a second 401, or a refused request, fails as before: sign in again. The retry is below the answer handling (Python: the client's transport; TypeScript: the call's fetch; proxy: the forwarder), so the 401 message is only shown for the answer that counts. Calls refused at once make it once.
- **And before it ends, when the answer says when.** `expires_in` in the answer (Mealie: 172800) puts the end into the login, and the call that finds it due makes it again first, as `login.app` renews with its refresh token (ADR 0007). A failure there is no refusal: the call goes on with the credential it has.
- **Only what the provider vouched for.** A grant is marked renewable when the provider's sign-in made it; a login from the form beside it, whose user name nobody vouched for, is never renewed.

The cost: whoever holds the shared secret and reaches the app can make a credential for any user, so the secret has to stay with Sesamcp; a call the app refuses for another reason than an ended credential costs one more request to the app; and a body is held in memory until the call's answer is known.

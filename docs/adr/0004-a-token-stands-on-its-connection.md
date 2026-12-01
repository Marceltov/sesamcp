# 4. A token stands on its connection

Date: 2026-11-29. Status: accepted. Written down on 2026-12-01.

A connection is one person and one client. Revoking it must stop that client at its next call, and signing in again must not bring an old token back to life: in TypeScript, reconnecting within the ten minutes of an access token did exactly that.

- **Python (`Access`):** a token carries its connection's id. Signing in after a revocation makes a new connection with a new id.
- **TypeScript:** a token counts only if it was issued no earlier than the consent it stands on (`iat` against the consent's `createdAt`).

The cost: a token without `iat` stands on nothing and is refused, and the check is made at every call.

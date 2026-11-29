# 1. Two languages, one contract

Date: 2026-11-29. Status: accepted.

Sesamcp exists in Python (`python/`) and TypeScript (`typescript/`). What both promise over HTTP is `conformance/`: black-box tests that start an example server of one language. A release needs both green. Where the two differ, the suite decides.

Found by the suite and changed in Python: redirect addresses that aren't https, this computer or an app's own scheme are refused at registration; a request to the MCP endpoint with another site's Origin is refused; the metadata names public clients.

Differences that stay:

| | Python | TypeScript |
|---|---|---|
| A person signs in | on a form or at a provider, at every connection | with a session of the app (mail, passkey, provider), and agrees to each client once |
| A used refresh token | dead at once | answers with the same successor for 30 seconds (Better Auth's default for MCP), so a client whose answer got lost isn't signed out; dead afterwards |
| An access token | opaque, looked up at every call, an hour | a signed JWT, ten minutes, checked against the person's consent at every call |
| API of an OAuth client (`/api/v1` as a second resource) | no: API tokens only | yes |
| OpenAPI and proxy mode | yes | not yet |

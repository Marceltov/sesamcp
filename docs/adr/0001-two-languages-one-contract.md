# 1. Two languages, one contract

Date: 2026-11-29. Status: accepted.

Sesamcp exists in Python (`python/`) and TypeScript (`typescript/`). What both promise over HTTP is `conformance/`: black-box tests that start an example server, and the service with many configs, in one language. A release needs both green. Where the two differ, the suite decides.

Found by the suite and changed in Python: redirect addresses that aren't https, this computer or an app's own scheme are refused at registration; a request to the MCP endpoint with another site's Origin is refused; the metadata names public clients.

Differences that stay:

| | Python | TypeScript |
|---|---|---|
| A person signs in | on a form or at a provider, at every connection | with a session of the app (mail, passkey, provider), and agrees to each client once |
| A used refresh token | dead at once | answers with the same successor for 30 seconds (Better Auth's default for MCP), so a client whose answer got lost isn't signed out; dead afterwards |
| An access token | opaque, looked up at every call, an hour | a signed JWT, ten minutes, checked against the person's consent at every call |
| API of an OAuth client (`/api/v1` as a second resource) | no: API tokens only | yes |
| The service (`sesamcp` with a config file) | the image that ships | the same config, from the npm package; no image |
| The service's OAuth issuer | `MCP_BASE_URL`, which may have a path | `<MCP_BASE_URL>/api/auth`; the URL has no path |
| A tool's `title` | FastMCP's rendering of its name | none |
| A service's store | encrypted files in `SESAMCP_DATA` | `auth.sqlite` in `SESAMCP_DATA`, what it holds sealed |

A person signing in to the service does so on the same page, at every connection, in both. The stores are not exchangeable: moving a service from one language to the other means signing in again.

Both generate their tools from a spec on their own (Python with FastMCP, TypeScript with its own code), so `conformance/test_inputs.py` compares what they generate from one awkward spec. On Karakeep's, Paperless-ngx's and InvoiceNinja's specs (566 tools) the names, descriptions, hints and inputs were the same when this was written; only number spelling (`10.0`, `10`) and `title` differed.

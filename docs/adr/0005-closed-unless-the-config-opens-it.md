# 5. Closed unless the config opens it

Date: 2026-11-29. Status: accepted. Written down on 2026-12-01.

- **`fetch_private` is off.** A host in `fetch_hosts` may resolve to a private address only where the operator says so (a homelab needs it). Loopback and link-local addresses are refused even then. The cost: an operator can point SesaMCP at their own network.
- **`static_tokens` is a way in of its own.** A raw token is all such a request brings, so a config whose headers need more than that is refused at start.
- **No server is open by accident.** An unknown mode, and `oauth` or `both` without a sign-in, stop the start; a public server has to say `open`.
- **The upload route answers an app's 401 and 403 as 403**, with what to do. The cost: the client can't tell the two apart by status.

# 2. Uploads by URL

Date: 2026-11-30. Status: accepted.

A file given to a tool as base64 is written by the model byte by byte, and a shell has no access token to send it with. `create_upload` therefore hands out a URL that takes one PUT, and the tool takes the `upload_id`.

- **The URL is a capability:** 32 random bytes, kept as a hash, 15 minutes, one file, and it reads nothing. Whoever sees it can only send that file. Only the person and client that made the upload can use it.
- **In memory, for one process.** A restart forgets what was waiting. Both services already keep their guess limits that way; a shared store would be needed for several processes.
- **Not for an app's own key** (`static_tokens`): Sesamcp can't tell a right key from a wrong one before the app has seen it, so anyone could fill the disk.
- **The app's names win:** where the app has an operation `create_upload`, or an operation has its own `upload_id`, that stays the app's.
- In the Python service the person is the grant, in the TypeScript service the connection: there, signing in again leaves open uploads behind.

Not built: resuming, and files in several parts. A file that does not arrive whole is sent again.

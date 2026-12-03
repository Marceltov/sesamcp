# 10. An app's settings on the person are optional fields of the user

Date: 2026-12-03. Status: accepted. For https://github.com/Marceltov/next-app-kit/issues/37 (a person's chosen time zone); the order (Sesamcp first, then next-app-kit, then the apps) decided by the owner.

An app built on `openAuth` wants to keep a setting on the person: next-app-kit the time zone a person chose, so that dates read in their time. `openAuth` gave the app no way to add to Better Auth's user, so the kit's draft kept a table of its own beside it: a second place that names the person, to join on and to clean up when they are deleted.

- **`openAuth` takes `userFields`** and passes them to Better Auth's `user.additionalFields`. The field is a column of the user table in `auth.sqlite`, comes back on the session's user and in `auth.api`, and is typed there: `openAuth` returns `Auth<F>`.
- **Every field is optional.** Accounts made before the field existed have none, and none of the ways in (code, link, provider, passkey) asks for it, so a required field would refuse every new account. `required` is refused at start. Better Auth's own user fields can't be redefined, and a name is plain camelCase, as the column is named after it.
- **The person may set a field only when the app says so.** Better Auth lets anyone signed in set an additional field through `/api/auth/update-user` unless the field says `input: false`; here a field is the person's to set only with `input: true`. A field the app decides (a plan, a role) stays the server's without the app having to remember.
- **Existing databases gain the column at start.** `openAuth` already runs Better Auth's migrations before it starts, and they add a missing column (nullable) to an existing table without touching its rows. Nothing removes a column: a field the app drops stays in the file, unread.
- **Plain `Auth` means any instance.** An `Auth` with fields is not assignable to one with other fields (Better Auth's types are invariant in its options), so the default of `F` is `any`: `personOf`, `sesamcp/tokens` and the MCP route take every app's instance, and still see Better Auth's own user fields typed.

The cost: a field lives in `auth.sqlite`, not in the app's data file, so an export or backup of the app's data alone doesn't hold it (Better Auth convention: sign-in data in its own file). A setting that belongs to the app's data rather than to the person stays in the app's tables. And a field once added is in every copy of the file from then on.

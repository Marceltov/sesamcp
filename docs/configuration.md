# Configuration

## Environment

| Variable | Default | Meaning |
|---|---|---|
| `MCP_BASE_URL` | required | Public URL of the server; also the OAuth issuer (`https`, or `http` only for localhost) |
| `MCP_OAUTH_SECRET` | required | Encrypts the stored logins in `/data`; changing it logs every client out |
| `SESAMCP_CONFIG` | `/config/sesamcp.yaml` | The config file |
| `SESAMCP_DATA` | `/data/oauth` | Where the stored logins are kept: the image's in `SESAMCP_DATA/go` |
| `MCP_PORT` | `8081` | Port it listens on inside the container |
| `MCP_PROXY_HOPS` | `1` | How many reverse proxies stand before it, for the [guess limit](service.md#guessing) |
| `MCP_TOOLSETS` | the file's `toolsets` | OpenAPI mode: `all`, a list, or `default,<more>` |
| `LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING` (or `WARN`) or `ERROR` |
| any other | | Referenced from the config file as `${NAME}`, for secrets such as the user list |

A missing or invalid setting stops the container at startup with a message naming it.

## The config file

`${NAME}` is replaced from the environment when the file is loaded; a name that isn't set is an error. `${NAME:-default}` uses the default for an unset or empty name, and the default may be another reference. Files the config names are relative to it. `{name}` placeholders are filled per login or per request from the variables below. `{{` and `}}` are literal braces.

| Key | Default | Meaning |
|---|---|---|
| `service_name` | required | Shown on the login form |
| `upstream` | one of the two | Proxy mode: the MCP server's full URL, e.g. `http://trilium:8080/mcp`; the query string of each request is kept |
| `openapi` | one of the two | OpenAPI mode: the API to make tools from (below) |
| `instructions` | none | Added to the server's `initialize` result as `instructions` |
| `fields` | required with a form check, none with `oidc`, `app` or `email` alone | The login form: a list of `{name, label, type, required, autocomplete, hint, icon, link, path, bullets, group, trim}` (below) |
| `theme` | none | The upstream's design on the login pages (below) |
| `favicon` | none | A URL `/favicon.ico` redirects to, e.g. the upstream app's own icon, for clients that show a connector with its domain's favicon |
| `icons` | none | `openapi` only: `{src, mime_type, sizes}` entries clients may show for the connector |
| `permission_hint` | none | `openapi` only: where in the app a person widens a permission, named when the app answers 403 |
| `login` | required | At most one form check (`users`, `upstream`, `exchange`, `verify`; only `verify` and `exchange` go together) and optionally one of `oidc`, `app` or `email` (below) |
| `messages` | none | For `exchange` and `verify`: an error code from the answer → the text shown on the form |
| `revoke` | none | A request sent when a client revokes its login: `{method, url, headers, json}` |
| `static_tokens` | off | A variable name: a raw `Authorization` header (with or without `Bearer`) is accepted as that variable and passed on; the server judges it. Not allowed with `users` |
| `vars` | none | Derived variables: `{name: {base64: "<template>"}}` |
| `upstream_headers` | none | Headers added to each request to the app, e.g. `{Authorization: "Basic {basic}"}`. The client's own `Authorization` is never forwarded. With two ways in, they may use only what both give |
| `health` | none | A URL `/health` checks; without it `/health` only says SesaMCP runs |

Text fields are trimmed before they're used; password fields are passed exactly as typed.

### `fields`

`type` is `text`, `password` or `email`. The rest say where the value comes from:

| Key | Shown |
|---|---|
| `hint` | A sentence above the input |
| `icon` | `key`, `lock`, `user` or `mail`, before the label |
| `link` | `{text, url}` on the label's line, opening in a new tab |
| `path` | The way there in the upstream's UI, e.g. `[Settings, Security, API tokens]` |
| `bullets` | `{label, items}`, a list of what the value needs, e.g. `{label: Scopes, items: [read, draft]}` |
| `group` | Fields of one group fold under this line, closed at first |
| `trim` | Spaces around the value go. Default: for every type but `password`; `true` suits a pasted key |

### `theme`

The sign-in's `PageTheme` (`sesamcp.signin`): `light` and `dark` set the page's CSS variables (`accent`, `accent-hover`, `focus`, `font`, `font-heading`, `bg`, `card`, `radius`, `logo-height` and the others in `sesamcp/signin/pages.py`), `dark` on top of `light`. `logo` is the path of an image file in the container, read at startup and inlined, with `logo_ratio` its width divided by its height. A monochrome wordmark is drawn in the text colour in place of the name; an app icon in colour sets `logo_tint: false` and `logo_name: true`. A bad value or an unreadable logo stops the container at startup.

```yaml
theme:
  light: {accent: "#5340d6", accent-hover: "#3f2fb0", focus: "#5340d6", font: '"DM Sans", system-ui, sans-serif'}
  dark: {accent: "#9b82ff", accent-hover: "#b9a8ff", focus: "#9b82ff"}
  logo: /config/logo.svg
  logo_ratio: 1
  logo_tint: false
  logo_name: true
```

### `openapi`

| Key | Default | Meaning |
|---|---|---|
| `api_url` | required | The base URL the spec's paths are relative to, e.g. `http://app:8000/api` |
| `spec` | required | Where the spec comes from (below) |
| `name` | `<service_name> MCP` | The MCP server's name |
| `toolsets` | all | The first path segments that are tools by default; `MCP_TOOLSETS` overrides |
| `toolset_prefix` | none | Stripped before taking the first segment, e.g. `/api/` |
| `never_exposed` | none | Path prefixes that never become tools (user admin, token minting) |
| `guides` | none | `operationId` → a description that replaces the spec's |
| `read_only`, `destructive`, `not_destructive`, `open_world` | none | Operation IDs whose hint differs from the HTTP method's. Every DELETE is destructive and says it cannot be undone, unless it is in `not_destructive` |
| `overlays` | none | Spec patches as [OpenAPI Overlay 1.0](https://spec.openapis.org/overlay/v1.0.0.html) files, relative to the config file, applied in order |
| `headers` | none | Sent with every call. A header parameter of the spec that `headers` or `upstream_headers` sends is no parameter of the tools. `{spec.info.version}` is a value of the spec; `{value, match}` takes only the part of it the pattern's group captures; a header that carries the credential is refused |
| `max_file_bytes` | 10 MiB | The largest answer a tool or the upload route returns, a file or text ([files](#files)) |
| `max_upload_bytes` | 50 MiB | The largest file a tool or the upload route takes |
| `fetch_hosts` | none | A list, or one comma-separated text (`${FETCH_HOSTS:-}`). Hosts an upload's `url` may name; without them there is no `url` |
| `fetch_private` | `false` | `true`: a host in `fetch_hosts` may have a private address. Loopback and link-local addresses are always refused |
| `discovery` | `false` | `true`: the client lists a few tools that find and call the operations instead of every operation ([discovery](#discovery)) |
| `direct` | none | With `discovery`: operation IDs that are also listed as tools of their own |
| `redact` | none | `remove`: field names taken out of every JSON answer; `mask`: field names whose text keeps only its `first` and `last` characters ([redaction](#redaction)) |

`spec` is one of: `url` (the app's own, e.g. `/api/schema/`); `file` (a path in the container); `version_url` with `version_field` (default `version`) or `version_header` (the version is a header of the answer, even of a 401 or 403) and `template`, a URL with `{version}` such as a release's `openapi.json`. `bundled` is a file used when the download fails. `wait` (default 60) is how long the app may take to answer at start-up.

A PUT is left out where the same path has PATCH; a body that is an `allOf` with a `oneOf` of objects is flattened so every variant's fields are offered.

Where an operation offers JSON among its request bodies, JSON is used. An argument the spec doesn't declare goes into the JSON body, and only there; an operation without one refuses it.

### Discovery

A large spec makes a long tool list, and every tool's description and input schema goes to the model with each conversation. With `discovery: true` the client lists these instead, plus `create_upload` where an operation takes a file:

| Tool | What it does | Hints |
|---|---|---|
| `search_tools` | Tools by words of their names and descriptions (`query`), in one `toolset` (first path segment after `toolset_prefix`) or all, at most `limit` (1 to 50, default 10). Each comes with its description, annotations, input schema, `call` (the call tool it takes) and `direct`. Without a query and a toolset: the toolsets with their tools' names | read-only |
| `call_read` | Calls an operation that only reads: `name` and `arguments` | read-only, idempotent |
| `call_write` | Calls an operation that changes something but destroys nothing | not read-only, not destructive |
| `call_destructive` | Calls an operation that destroys: a DELETE, a PUT, what `destructive` names | destructive |

An operation's kind comes from its hints, with `read_only`, `destructive` and `not_destructive` as without discovery. Each call tool takes only operations of its kind and refuses the others, naming the right one, so the hints a client asks by are those of the operation it reaches. A call tool is open-world when one of its operations is, and is only listed when it has an operation to call. A call runs the operation's own tool: the same headers, credential, files, uploads, refusals and limits. A search scores two points for each word in a tool's name and one for each in its description, best first, then by name.

`direct` lists operations (by `operationId`, or by tool name) that are also tools of their own, with their own name and hints, so a client can allow or refuse each of them alone: allowing `call_destructive` once allows every operation that destroys. Only these are callable by their own name; every other operation is reached through the call tools. `direct` needs `discovery`; an operation it names that the spec lacks is refused like a misspelt annotation set, and one with the name of a discovery tool stops the start.

[ADR 0008](https://github.com/Marceltov/sesamcp/blob/main/docs/adr/0008-discovery-calls-by-kind.md) has the reasons.

### Redaction

```yaml
openapi:
  redact:
    remove: [ip_address, access_code]
    mask: {serial_number: {first: 3, last: 4}}   # 01S00A123456 -> 01S*****3456
```

A field of one of these names is taken out wherever it stands in a JSON answer (in an object, at any depth, in lists), before a tool, the upload route or an error message shows it; an error answer is redacted too. A masked text keeps its `first` and `last` characters, the rest becomes `*`; a text that short is all `*`. A masked field that holds no text (a number, an object) is removed; null stays null. Names are matched exactly. A body that is text but no JSON, and a file, are left as they are. A name can't be both removed and masked.

### Files

**Out of the app:** an answer that is neither JSON nor text comes back as an image or an embedded file.

**Into the app:** an operation whose `multipart/form-data` body has exactly one binary field becomes a tool that takes `filename` with `content_base64`, or `url`. A binary field is `format: binary` (OpenAPI 3.0), or `contentMediaType` without a `contentEncoding` (3.1, as FastAPI writes it); with an encoding such as `base64` the field is text the client sends itself. The same holds for an array of such fields. A form field the spec allows only one value for (`const`, or an `enum` of one) is sent by itself.

`url` is downloaded by SesaMCP, over https, from `fetch_hosts` only. The host's address is checked and the connection goes to that address; redirects are refused, and the person's credential is never sent there.

For a file too big to pass through a model, `create_upload` gives out a URL that takes the file once, for 15 minutes and without any other credential:

```sh
curl -sS --fail-with-body -T receipt.pdf "https://mcp.example.com/uploads/<token>"
```

The tool then takes the `upload_id` instead of `content_base64` or `url`. An upload belongs to the person and the client that made it; a call the app refuses leaves it for another try. Files wait in `SESAMCP_DATA/uploads`, at most four of the largest together and two of them one person's (a full room takes from whoever holds the most), and a restart clears them, so this is for one process. Whoever calls with the app's own key (`static_tokens`) has no upload URL. The tool is there when an operation takes a file and the app has no `create_upload` of its own; an operation with an `upload_id` of its own keeps it and takes no upload URL.

With a token in the shell, the same operations take a file over plain HTTP, behind the same sign-in:

```sh
curl -H "Authorization: Bearer $TOKEN" -F file=@receipt.pdf \
  "https://mcp.example.com/upload/uploadExpense?id=42"
```

Path and query parameters go in the query. The answer is the app's own; a 401 or 403 from the app comes back as a 403 that says what to do.

### `login.verify`

`{request, error, reason}`: the form's values fill one request, `GET` unless `method` says otherwise; any 2xx accepts them, and the login keeps the values the headers use. `error` is the JSON field of a refusal, looked up in `messages`.

```yaml
login:
  verify:
    request: {url: "http://app:8000/api/me", headers: {Authorization: "Bearer {api_key}"}}
```

### `login.users`

A fixed list: `name:hash` entries separated by spaces or newlines, the hashes argon2id (`sesamcp hash` makes one). The form must have a `user` and a `password` field. The login only keeps `{user}`, never the password, and `static_tokens` is refused: the server behind it has no login, so a raw token would let anyone in.

### `login.upstream`

`upstream: {}`. The form's values are rendered into `upstream_headers` and tried with one `initialize` request to `upstream`; any 2xx answer accepts the login. The login keeps the form's values that `upstream_headers`, `vars` and `revoke` use.

### `login.exchange`

| Key | Meaning |
|---|---|
| `steps` | One or more requests, in order. Each is `{request, take}`: `request` is `{method, url, headers, json}` with the form's fields, the variables of earlier steps, `{client_name}` (the connecting app), `{date}` and `{random}` as placeholders; in `json`, a value that renders empty is left out. `take` maps a variable to the dotted path of its value in the JSON answer, such as `data.0.token`, or `data[company.id="42"].token` for one entry of a list ([below](#one-entry-of-a-list)) |
| `error` | The dotted path of a refusal's code, looked up in `messages`; then the HTTP status is looked up there; otherwise the form shows the status |
| `reason` | Dotted paths of the app's own words, shown when `messages` has none |
| `fields`, `optional` | With `verify` as well: this way's part of the form, and which of them may stay empty |

#### One entry of a list

Some apps answer a login with a list: one entry per account, company or workspace of the person, each with a credential of its own. A part `name[field="value"]` of a `take` path picks the one entry of the list at `name` whose `field` (a dotted path inside the entry) is that text or whole number; the path goes on from that entry. The value is written in double quotes, holds none itself and is not empty; it is fixed by the config (`${COMPANY_ID}` from the environment), not by the form. A path written any other way stops the start.

```yaml
login:
  exchange:
    steps:
      - request: {url: "${APP_URL}/api/login", json: {email: "{email}", password: "{password}", code: "{code}"}}
        take:
          token: data[company.id="${COMPANY_ID}"].token
          user: data[company.id="${COMPANY_ID}"].user.email
upstream_headers: {Authorization: "Bearer {token}"}
```

- **No entry matches, or more than one: the login is refused**, and the form says which (`The login answer holds no '…'`, `… more than one entry for '…'`). It never falls back to the first entry.
- **Each variable is its own path**: the token and who signed in come from the same entry when their selectors are the same.
- **A credential that ends** (a session token the person ends by logging out of the app) is used until the app refuses it; the next call then asks the person to sign in again, as with every other login.

Invoice Ninja is one such app: `POST /api/v1/login` answers with one entry per company of the user, and a token reaches only its own company. A connector per company keeps that company's token. Example: [`docs/examples/invoiceninja.yaml`](https://github.com/Marceltov/sesamcp/blob/main/docs/examples/invoiceninja.yaml).

### A pasted key or a password

`verify` and `exchange` can share one form, each with its own `fields`. The person fills in one part: the key is checked, or the password is traded for a new one. Filling in both or neither is refused, and nothing is sent.

`revoke` then has to use a variable only `exchange` takes (the new key's id), so a key the person pasted is never revoked.

### `login.oidc`

People sign in at an OpenID Connect provider (Authentik, Keycloak, …): the login page shows the consent card and a button, "Continue with <name>"; with a form check as well, the form folds under it ([both on one page](sign-in.md#both-on-one-page)). mcp-login-oauth does the round trip and checks the ID token; SesaMCP then lets in whoever is allowed. Example: [`docs/examples/authentik.yaml`](https://github.com/Marceltov/sesamcp/blob/main/docs/examples/authentik.yaml).

| Key | Default | Meaning |
|---|---|---|
| `issuer` | required | The provider's issuer, exactly as published. Authentik: `https://<host>/application/o/<slug>/` |
| `client_id`, `client_secret` | required, none | The client registered at the provider; without a secret it is public (PKCE only) |
| `name` | `single sign-on` | On the button and in error pages |
| `scopes` | `[openid, profile, email]` | Authentik puts `groups` into `profile` |
| `user_claim` | `preferred_username` | The claim that becomes `{user}` |
| `allowed_groups`, `allowed_users` | none | Who gets in: a name in `allowed_users` or one of the token's `groups` in `allowed_groups`. At least one list is required: an account at the provider alone is not enough |
| `verify_tls` | `true` | `false` turns certificate checks off for the provider |
| `credential` | none | Turn the sign-in into the upstream's own credential (below) |
| `link` | `false` | Link the app's key to the provider's account once, through the form ([link once](sign-in.md#link-once)); needs a form check, excludes `credential` |

Register `<MCP_BASE_URL>/login/callback` as the redirect URI at the provider. The login keeps only `{user}` (plus the linked form values with `link`); `fields` and `static_tokens` are refused with `oidc` alone. `{user}` can go upstream, for example `upstream_headers: {X-Forwarded-User: "{user}"}`.

#### `login.oidc.credential`

For an upstream that takes a credential of its own on every request and makes one only for its provider's access token. OpenCloud is one: everyone signs in through Authentik, and `POST /auth-app/tokens` creates an app token for the person whose access token it carries. With `credential`, SesaMCP sends that one request right after the sign-in, keeps the credential from the answer in the login, and forwards it from then on; the access token is used for this request only and never stored. Nobody makes or pastes a token. Example: [`docs/examples/opencloud-oidc.yaml`](https://github.com/Marceltov/sesamcp/blob/main/docs/examples/opencloud-oidc.yaml).

| Key | Default | Meaning |
|---|---|---|
| `request` | required | `{method, url, headers, json}` as in `login.exchange`; it may use `{access_token}` (the provider's) and `{user}` |
| `token` | required | The JSON field of the answer that holds the credential |
| `variable` | `token` | The variable it becomes, for `vars` and `upstream_headers` |
| `renew` | `false` | `true`: SesaMCP makes the credential again by itself ([below](#renew)). Only for a request without `{access_token}` |

A refused answer or one without the field shows on the login page, and the person is not let in. Without `renew`, a credential with an expiry (OpenCloud's `expiry=2160h`) ends that login when it runs out: the upstream then refuses it, and the client has to sign in again. Pick the expiry with that in mind. The provider's client also needs the scopes the upstream wants in the access token (OpenCloud with roles from Authentik: `roles`).

##### `renew`

Some apps make a credential for a user name and a secret they share with SesaMCP, without the provider's access token. Mealie is one: `GET /api/auth/reverse-proxy` with `X-Forwarded-User` and `X-Mealie-Reverse-Proxy-Secret` answers with a session token that lasts 48 hours. Such a request can be sent again at any time, and with `renew: true` SesaMCP does:

- **When the app refuses it.** A call the app answers with 401 makes the credential again for that login (the same request, with the `{user}` the provider signed in), keeps the new one, and sends the call once more. If the request is refused, or the call is refused again, it fails as without `renew`: the person has to sign in again. Calls refused at once make it once. This holds for tool calls, the upload route and, in proxy mode, every request to the MCP server.
- **Before it ends.** When the answer holds `expires_in` (seconds, as Mealie's does), the call that finds the credential within 30 seconds of its end makes it again first. If that fails, the call goes on with the one it has.

The request may use `{user}`, environment values and literals; one with `{access_token}` is refused at load, because the provider's access token is used once at the sign-in and never kept. Only a login the provider signed in is renewed. The connection itself still ends when its client is revoked, or when its refresh token runs out unused (30 days).

**What it means for security:** whoever holds the shared secret and can reach the app can make a credential for *any* user, without signing in anywhere. Keep the secret with SesaMCP (in the environment or the vault, `${...}` in the config, never in the file), and keep the app's own port out of reach from where SesaMCP is published. Example: [`docs/examples/mealie-oidc.yaml`](https://github.com/Marceltov/sesamcp/blob/main/docs/examples/mealie-oidc.yaml). [ADR 0009](https://github.com/Marceltov/sesamcp/blob/main/docs/adr/0009-a-credential-without-the-access-token-is-made-again.md) has the reasons.

In Authentik: *Applications → Providers → Create → OAuth2/OpenID Provider*, then an application for it. Checked against Authentik 2026.8:

- client type **confidential**, the redirect URI above (strict), a signing key;
- the scope mappings **openid, profile and email** (`groups` comes with `profile`); without them the token carries no scopes and the userinfo endpoint answers 403;
- grant types including **authorization_code**: a provider made through the API or a blueprint starts with none, and Authentik then refuses the login as "otherwise malformed";
- profile claims don't have to be in the ID token: SesaMCP reads `preferred_username` and `groups` from the userinfo endpoint.

A policy binding on the application can limit who may sign in there as well.

### `login.app`

People sign in on the app's **own** login page, when the app is its own OAuth authorization server ([at the app itself](sign-in.md#at-the-app-itself)). The page shows *Continue with <name>*; the browser goes to the app with an authorization code request (PKCE S256 and `state`), the person signs in there however the app allows, and SesaMCP redeems the code at the app's token endpoint with its client secret. The JSON answer says who it is and holds a credential, which every call to the app then carries, in proxy and OpenAPI mode. Example: [`docs/examples/bambuddy.yaml`](https://github.com/Marceltov/sesamcp/blob/main/docs/examples/bambuddy.yaml).

```yaml
login:
  app:
    name: Bambuddy
    authorize_url: https://bambuddy.example/connect/authorize   # where the browser goes
    token: {url: "http://bambuddy:8000/api/v1/connect/token", style: json}   # where SesaMCP asks
    client_id: ${APP_CLIENT_ID}
    client_secret: ${APP_CLIENT_SECRET}
    take: {user: user.username, token: access_token}
    groups: user.groups
    allowed_groups: [Administrators]
upstream_headers: {Authorization: "Bearer {token}"}
```

| Key | Default | Meaning |
|---|---|---|
| `authorize_url` | required | The app's page the browser is sent to, with `response_type=code`, `client_id`, `redirect_uri`, `state`, `code_challenge`, `code_challenge_method=S256` (and `scope` with `scopes`) |
| `token.url` | required | The app's token endpoint; it may be an internal address the browser never sees |
| `token.style` | `form` | How the token request is sent: `form` (`application/x-www-form-urlencoded`, RFC 6749) or `json` (a JSON body, Bambuddy). The client id and secret are in the body either way |
| `client_id`, `client_secret` | required, none | The client registered at the app; without a secret it is public (PKCE only) |
| `name` | `the app` | On the button and in error pages |
| `scopes` | none | Sent as `scope` when there are any |
| `take` | required | Variable → dotted path in the token answer, as in `login.exchange`. `user` is who signed in; every other entry is the credential. Each must be in the answer and not empty |
| `groups` | none | The dotted path of the person's groups in the answer (a list of names); needed for `allowed_groups` |
| `allowed_groups`, `allowed_users` | none | Who gets in: `user` in `allowed_users`, or one of `groups` in `allowed_groups`. At least one list is required: an account at the app alone is not enough |
| `verify_tls` | `true` | `false` turns certificate checks off for the token endpoint |

Register `<MCP_BASE_URL>/login/callback` as the redirect URI at the app. The login keeps `{user}` and the credential from `take`, for `vars`, `upstream_headers` and `revoke`.

- **An answer without the credential refuses the login.** There is no mode in which the app only says who it is and a shared key does the calls: every call runs as the person who signed in.
- **A refresh token keeps the credential fresh.** When the answer holds `refresh_token` and `expires_in`, the credential is renewed at the token endpoint (`grant_type=refresh_token`, same style) shortly before it ends, at the call that finds it due; a new `refresh_token` in that answer replaces the old one. When the app refuses the refresh, the login ends and the client has to sign in again. An app that can't be reached leaves the login, and the next call tries again.
- **Without `expires_in`** the credential is used until the app refuses it: a tool call then says the person has to sign in again (reconnect the connector), as with every other login.

Beside a form check the form folds under the button, as with `oidc`. `fields` and `static_tokens` are refused with `app` alone, and `app` goes neither with `oidc` nor with `email`.

### `login.email`

People type their address and then the code they get by email ([a code by email](sign-in.md#a-code-by-email)). Alone or beside a form check, never beside `oidc`.

```yaml
login:
  email:
    allowed: [ada@example.com, "@example.org"]
    from: "Pets <login@example.com>"
    smtp: ${SMTP_URL}
upstream_headers: {X-Email: "{email}"}
```

| Key | Default | Meaning |
|---|---|---|
| `allowed` | required | Addresses, or `@domain` for everyone at it (not at its subdomains); a list or a comma-separated text such as `${ALLOWED}` |
| `from` | required | The sender, as `Name <address>` or an address |
| `smtp` | required | `smtp://user:password@host` (port 587, STARTTLS required) or `smtps://…` (port 465). Special characters in the password are percent-encoded. `smtp://host?tls=off` sends unencrypted, and takes no password |
| `link` | `false` | Link the app's key to the address once, through the form; needs a form check |

The login keeps `{email}` in lower case, or the linked form values with `link`. `fields` and `static_tokens` are refused with `email` alone, and without `link` no field may be called `email`. A mail that could not be sent is in the log and not on the page, which would tell who is allowed. The TypeScript package needs `nodemailer` for it.

## Data volume

Mount a volume at `/data`. It holds the OAuth store (registered clients, tokens and each login's variables), encrypted with a key derived from `MCP_OAUTH_SECRET` and `store_salt`. Without the volume, every container restart logs all clients out.

## Endpoints

| Path | What |
|---|---|
| `/mcp` | The MCP server, behind the login |
| `/login/callback` | With `oidc` or `app`: where the provider or the app sends the browser back |
| `/login/link` | With `oidc.link`: the form that links a key, once |
| `/favicon.ico` | A redirect to `favicon`; 404 without it |
| `/health` | `{"status": "ok"}`, plus `"upstream": "ok" \| "unreachable"` with `health` set; no login needed |
| `/.well-known/…`, `/authorize`, `/token`, `/register`, `/revoke` and the login page | The OAuth endpoints MCP clients find and use on their own |

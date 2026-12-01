# Sign-in and roles: central's API

The routes central serves for sign-in, accounts, users and tokens, and the
rules every API route follows. uptight-web is the main caller; scripts use
API tokens. The README's "Users and roles" and "Built-in sign-in" sections
describe the same features for operators.

## Rules every route follows

- Central checks every `/api/` request against the route table in
  `internal/authz/routes.go`. A route with no entry gets 403.
- The table names one permission per route. The roles, and the
  permissions each one holds, are in `internal/authz/roles.go`.
  `internal/authz/testdata/authz_matrix.golden` shows who may call what.
- Edition checks (Team, Business) run inside the handler, after the
  permission check. They keep their own 403 body: `{"error":…,"needs":…}`.

## Errors (frozen)

| Status | Body | When |
|---|---|---|
| 401 | `{"error":"unauthorized","reason":"no_credentials"}` | No credential, or one central does not know |
| 401 | `{"error":"unauthorized","reason":"login_required"}` | The relay token with no session where a user is needed |
| 401 | `{"error":"unauthorized","reason":"session_expired"}` | The session timed out or was revoked |
| 401 | `{"error":"unauthorized","reason":"user_disabled"}` | The user or token owner is disabled |
| 400 | `{"error":"bad_request","reason":"relay_header_without_relay"}` | A relay-only header without the relay token |
| 400 | `{"error":"bad_request","reason":"api_token_cannot_name_user"}` | The api_token with `X-Forwarded-User` in native mode |
| 403 | `{"error":"forbidden","needs_permission":"config.write"}` | The principal lacks the route's permission |
| 403 | `{"error":"reauthenticate","reauth":true}` | Step-up needed (user, token and own-credential changes) |
| 400 | `{"error":"bad_request","reason":"header_not_accepted"}` | `X-Forwarded-User` where central does not take it: native mode without `auth.header.enabled`, or any credential but the relay token in native mode |
| 403 | `{"error":"forbidden","reason":"header_conflict"}` | The header name is a native user's username (audited as `auth.header_conflict`) |
| 403 | `{"error":"forbidden","reason":"csrf_failed"}` | A session request that changes something without the session's CSRF token in `X-Uptight-CSRF` |
| 403 | `{"error":"forbidden"}` | A registered route with no route table entry (default deny; central logs an ERROR) |
| 500 | `{"error":"internal error","reason":"internal_error"}` | The users, sessions or tokens lookup failed |

Order of checks: the relay-only header rule (400), authentication
(401, or 400 and 403 above), then a path with no route gets the mux's
404 or 405, then the route table (403), the step-up hook (403
`reauthenticate`), and last the CSRF check for sessions. The relay token
alone on a route that needs more than `auth.flow` or `public` gets 401
`login_required`, not 403, so uptight-web sends the browser to sign in.

The relay-only headers are exactly these six: `X-Uptight-Session`,
`X-Uptight-Client-IP`, `X-Uptight-Client-UA`, `X-Uptight-CSRF`,
`X-Uptight-Activity`, `X-Uptight-Proxy-Groups`.

## Who can call (principals)

| Kind | Credential | Permissions | Audit `auth` |
|---|---|---|---|
| `session` | relay token + `X-Uptight-Session` | the user's role | `session` |
| `header` | relay token or api_token + `X-Forwarded-User` | the header user's role | `header` |
| `api_token` | api_token alone (header mode) | admin | `api_token` |
| `relay` | relay token alone | `auth.flow`, `public` | `relay` |
| `token` | `Bearer upt_api_…` | min(token role, owner role) | `token:<id>` |
| `mcp` | `Bearer upt_mcp_…`, or an `mcp.tokens` entry | min(token role, owner role); config tokens: `read`, `audit.read`, `maintenance.read` | `mcp:<id>` or `mcp:<name>` |
| `maintenance` | a `maintenance.tokens` entry | `maintenance.read`, `maintenance.write` | `maintenance:<name>` |

## Routes

Each section lists the route, its permission and the milestone that adds
it. Fill in the request and response for each.

### Your own account (0.11; `self`)

#### `GET /api/v1/me`

Answers in header and native mode, so uptight-web has one code path. It
needs `self`: every user principal has it; the api_token alone has it (as
admin); the relay token alone gets 401 `login_required`; a maintenance or
config MCP token gets 403.

Response:

```json
{
  "user": {"id": 7, "username": "alice", "display_name": "", "email": "",
           "kind": "person", "origin": "header", "role": "editor",
           "role_source": "default", "status": "active"},
  "principal": {"kind": "header", "auth": "header", "name": "alice",
                "role": "editor", "auth_at": null},
  "permissions": ["self", "read", "…"],
  "mode": "header"
}
```

- `user` is null for a principal with no user (the api_token alone, the
  relay token alone, a config token). For a DB token it is the owner.
- `principal.kind` is one of the kinds below. `principal.auth` is the
  audit log's `auth` value. `principal.name` is the actor central records
  for this principal.
- `principal.role` is the effective role: the user's role, or for a DB
  token min(token role, owner role). It is "" for credentials with a
  permission set of their own.
- `principal.auth_at` is when a session's user last proved who they are
  (step-up); null for every other principal.
- `permissions` is the principal's permission set, in the fixed order of
  `authz.Perms()`. A user principal through the relay token also holds
  `auth.flow` and `public`.
- `mode` is central's `auth.mode`: `header` or `native`.

#### `GET /api/v1/me/sessions`, `DELETE /api/v1/me/sessions`, `DELETE /api/v1/me/sessions/{id}`

`GET` returns `{"items":[Session],"next_cursor":null}`, most recently seen
first. A Session is:

```json
{"id": 12, "current": true, "method": "password+totp", "device": false,
 "provider": "", "created_at": "…", "auth_at": "…", "last_seen_at": "…",
 "idle_expires_at": "…", "expires_at": "…", "ip": "203.0.113.4",
 "user_agent": "Firefox/…"}
```

`DELETE /me/sessions` signs you out everywhere, this session included.
With `?keep_current=1` it keeps the session making the request. It answers
`{"revoked": 3}`. `DELETE /me/sessions/{id}` answers 204; another user's
session gives 404. Both write `auth.session_revoked`.

A credential with no user (the api_token alone, a server.yaml token) gets
400 `no_user` on every `/me/sessions` and `/me/tokens` route.

#### `GET /api/v1/me/tokens`, `POST /api/v1/me/tokens`, `DELETE /api/v1/me/tokens/{id}`

The create body is:

```json
{"name": "claude", "kind": "mcp", "role": "viewer", "expires_in_days": 90}
```

- `kind` is `api` (the default) or `mcp`.
- `role` defaults to your role and may not be above it.
- `expires_in_days` defaults to `auth.tokens.default_lifetime` and may not
  exceed `max_lifetime`.

It answers 201 with `Cache-Control: no-store`:

```json
{"token": "upt_mcp_…", "item": Token}
```

The token is shown this once. Central stores only its sha256
(`auth.HashToken` of the whole string, prefix included).

A Token is:

```json
{"id": 4, "name": "claude", "kind": "mcp", "display": "upt_mcp_Ab3dE6gH…",
 "owner_id": 7, "owner": "alice", "owner_kind": "person", "owner_status": "active",
 "role": "viewer", "effective_role": "viewer", "created_at": "…", "created_by": "alice",
 "expires_at": "…", "expired": false, "last_used_at": null, "last_used_ip": "",
 "revoked_at": null, "revoked_by": ""}
```

`effective_role` is the lower of the token's role and its owner's role; it
is "" while the owner is not active. `GET` lists live tokens; add `?all=1`
to include revoked and expired ones. The list also carries `mcp_enabled`.
A token cannot create tokens (403 `token_cannot_create_tokens`). A header
user owns no token unless `auth.header.tokens: true` (403
`header_user_tokens_off`; an existing token of a header user is refused
with 401 `no_credentials` while the setting is off), since a token keeps
working after the proxy drops the person. Service accounts are not
affected. Creating a token needs step-up.

### Users and service accounts (0.11; `user.manage`, step-up)

`GET /api/v1/users`, `POST /api/v1/users`, `GET /api/v1/users/{id}`,
`POST /api/v1/users/{id}/disable`, `POST /api/v1/users/{id}/enable`,
`POST /api/v1/users/{id}/invite`, `PUT /api/v1/users/{id}/role` (sets and
pins the role), `POST /api/v1/users/{id}/unpin`,
`GET /api/v1/users/{id}/sessions`, `DELETE /api/v1/users/{id}/sessions`.

`GET /api/v1/users?status=&role=&origin=&kind=&q=` returns
`{"items":[UserListItem],"next_cursor":null,"pending":2}`. `pending` counts
the active users with role none, whatever the filter.

A User is:

```json
{"id": 7, "username": "alice", "display_name": "", "email": "", "email_verified": false,
 "kind": "person", "origin": "header", "role": "editor", "role_source": "manual",
 "pinned": true, "status": "active", "invite": null, "locked": false, "locked_until": null,
 "created_at": "…", "created_by": "root", "created_via": "ui", "updated_at": "…",
 "updated_by": "root", "last_login_at": null, "last_seen_at": null,
 "disabled_at": null, "disabled_by": ""}
```

A UserListItem adds `has_password`, `totp`, `identities`, `live_tokens`,
`last_token_use` and `passkeys` (how many the user has).

`POST /api/v1/users`:

```json
{"username": "alice", "display_name": "Alice", "email": "alice@example.com",
 "kind": "person", "origin": "header", "role": "viewer",
 "invite": {"provider": "okta", "subject": "00u1abcd"}}
```

- `kind` is `person` (the default) or `service`. A service account never
  signs in; it only owns tokens.
- `origin` defaults to `header` in header mode and to `native` otherwise.
  A service account and an invited user are always native.
- A header username must be exactly what the proxy sends.
- A native username is lower-cased and must match
  `^[a-z0-9][a-z0-9._@-]{0,63}$`. The names api, git, poll, status-page,
  system, unknown, uptight-web and web are reserved (a header user may be
  called web). The CLI refuses them too.
- `role` is required and may not be above yours.
- An invite needs a provider from `auth.oidc`, plus a subject or the
  user's email. It lasts 7 days.
- It answers 201 `{"user": User}`.

`GET /api/v1/users/{id}` returns
`{"user": User, "identities": [...], "tokens": [Token], "passkeys": [Passkey]}`
(Passkey: see "Passkeys" below).

Every other route answers `{"user": User}`:
- `PUT /api/v1/users/{id}/role` with `{"role":"viewer"}` sets the role and
  pins it.
- `POST /api/v1/users/{id}/unpin` hands the role back to group mapping
  (Team). The role stays until the next sign-in maps it.
- `POST /api/v1/users/{id}/disable` ends the user's sessions at once and
  stops their tokens.
- `POST /api/v1/users/{id}/enable`.
- `POST /api/v1/users/{id}/invite` with
  `{"provider":"okta","subject":"…","email":"…"}`.

`GET /api/v1/users/{id}/sessions` lists the user's sessions.
`DELETE /api/v1/users/{id}/sessions` signs the user out everywhere and
answers `{"revoked": n}`. Their tokens keep working.

#### Errors of the users and tokens routes

Refused changes answer `{"error":"<sentence>","reason":"<code>"}`:

| Status | reason | When |
|---|---|---|
| 400 | `no_user` | The credential has no user (the api_token alone, a server.yaml token) |
| 403 | `role_above_own` | The role is above your own, or the user's role is above yours |
| 403 | `personal_token_of_another_user` | A token for a person who is not you |
| 403 | `token_cannot_create_tokens` | A DB API or MCP token tried to create a token |
| 403 | `header_user_tokens_off` | The token's owner is a header user and `auth.header.tokens` is off |
| 409 | `own_account` | You tried to change your own role, unpin yourself or disable yourself |
| 409 | `last_admin` | The change would leave no active admin |
| 409 | `config_managed` | The role comes from server.yaml |
| 409 | `user_disabled` | The user, or the token's owner, is disabled |
| 409 | `user_exists`, `token_name_taken` | The name is taken |

### Tokens of every user (0.11; `token.manage`, step-up)

`GET /api/v1/tokens`, `POST /api/v1/tokens`, `DELETE /api/v1/tokens/{id}`.

`GET /api/v1/tokens?owner_id=&kind=&all=1` returns
`{"items":[Token],"next_cursor":null,"config":[{"name":"test","kind":"mcp","access":"read, audit.read and maintenance.read"}],"mcp_enabled":true}`.
`config` lists the server.yaml credentials by name, never by value.

`POST /api/v1/tokens` takes the /me body plus `owner_id`. The owner must be
a service account or you; an admin cannot create a token that acts as
another person. The role may not be above yours or the owner's.

`DELETE /api/v1/tokens/{id}` answers 204, or 404 when the token is already
revoked.

### Config writes and `config.secrets` (0.11)

`POST /api/v1/config/{kind}`, `PUT /api/v1/config/{kind}/{name}` and
`POST /api/v1/config/checks/test` also answer 403
`{"error":"forbidden","needs_permission":"config.secrets"}` when the object
adds a (secret, field, destination) pair that the saved object lacks and
the caller lacks `config.secrets`. The field is where the reference sits
(a header name, the body, a step's form). The destination of a request
field is the whole request: method, scheme, host, port, path and query;
other fields reach every destination of the object. So moving a secret to
another field, path, query or flow step needs `config.secrets`. The draft test compares the draft with the
saved check named by `replace`, or else with the UI or git check of the
draft's name. Each refusal is audited as `authz.denied` with the secret
names (not rate-limited); each admin write that adds pairs is audited as
`config.secrets_used`.

### How uptight-web calls central

uptight-web always sends `Authorization: Bearer <UPTIGHT_WEB_TOKEN>`, the
relay token; it no longer has an api_token path. Its web.env needs only
`UPTIGHT_API_URL` and `UPTIGHT_WEB_TOKEN`: the sign-in mode, public_url and
the header settings come from central's server.yaml through
`GET /api/v1/auth/config`. A header-mode central therefore needs a relay
token too (`auth.web_tokens` or `UPTIGHT_WEB_TOKEN`); central logs a WARN
without one.

With the relay token it also sends:
- `X-Uptight-Client-IP`: the browser's address, as Express sees it under
  `UPTIGHT_WEB_TRUST_PROXY` (default `loopback`).
- `X-Uptight-Client-UA`: the browser's User-Agent, at most 512 bytes,
  control characters removed.
- `X-Uptight-Proxy-Groups`: the proxy's groups header
  (`auth.header.groups_header`), at most 4096 bytes. It is sent only
  together with `X-Forwarded-User`.
- `X-Uptight-Session`: the session cookie's token. Native mode only.
- `X-Uptight-CSRF`: `base64url(HMAC-SHA256(key = the session token string,
  "uptight-csrf-v1"))`, unpadded (`auth.CSRFToken`). Sent on POST, PUT,
  PATCH and DELETE when there is a session.
- `X-Uptight-Activity: background`: sent on polled page fragments, which
  must not extend the idle timer.

The status listener sends the relay token alone, with no user. At start,
and every 60s after, uptight-web reads `GET /api/v1/auth/config` with the
relay token alone; until that succeeds it serves a 503 holding page. It
reads it again at once when central answers 400 with reason `header_off`,
`relay_header` or `api_token_no_user`, which mean the mode changed.

### Local sign-in (0.12)

uptight-web calls these with the relay token. The browser never sees a
central URL: the web keeps the session token in `__Host-uptight_session`
(`uptight_session` over plain http), a pending second step in
`__Host-uptight_mfa`, and a pending passkey ceremony in
`__Host-uptight_webauthn` (`uptight_webauthn` over plain http).

**The session object.** Every answer that signs someone in carries:

```json
{"result": "session",
 "session": {"token": "<43 chars>", "max_age": 86400, "device": false, "method": "password+totp"},
 "user": {"username": "alice", "display_name": "Alice", "role": "admin"},
 "recovery_codes": ["abcd-efgh-…"],        // only when TOTP enrolment just finished
 "recovery_codes_left": 9}                  // only when a recovery code was used
```

`max_age` is the seconds left of the absolute lifetime: the cookie's
Max-Age. `device` is true for a "keep me signed in" session. `method` is
`password`, `password+totp`, `passkey`, `link:break_glass` or an OIDC
method.

**The pending object.** A correct first factor that needs more:

```json
{"result": "totp",   "pending": "<43 chars>", "max_age": 300}   // enter a TOTP or recovery code
{"result": "enroll", "pending": "<43 chars>", "max_age": 600}   // policy needs TOTP: enrol first
```

The web stores `pending` in `__Host-uptight_mfa` (Max-Age `max_age`) and
shows the code or enrolment page. No session exists before the second
factor; the enrol-only state reaches nothing but `POST /auth/totp`.

#### `GET /api/v1/auth/config` (`auth.flow`)

What uptight-web runs by. Central decides; the web follows.

```json
{"mode": "native", "public_url": "https://192.168.1.10:8091",
 "public_origin": "https://192.168.1.10:8091", "transport": "https", "header": null,
 "local": {"enabled": true, "password_min_length": 12, "require_totp": "admin",
           "passkeys": false},
 "device_sessions": true, "providers": [], "admins": false, "first_admin_link": true}
```

- `mode`: `native` or `header`. A server.yaml without `auth.mode` is
  `native`, which needs public_url, `auth.secret_key` and a relay token;
  central refuses to start without them and lists every missing item.
- `public_url` as written, and `public_origin`: its origin as a browser
  writes it (scheme and host in lower case, IPv6 shortened, no default
  port). The web checks that `new URL(public_url).origin` equals it.
  Both are `""` when public_url is unset (header mode only).
- `transport`: `https`; `localhost` for plain http on a loopback host;
  `plain_http` for plain http elsewhere, which native mode allows only
  with `auth.allow_http: true`; `""` without public_url. Session cookies
  follow it (`__Host-` over https).
- `header`: present only while header users are accepted (header mode, or
  native with `auth.header.enabled`, combined mode), else `null`:
  `{"identity_header": "X-Forwarded-User", "groups_header": "",
  "default_user": "web", "proxy_addrs": ["10.0.0.5"]}`. These are
  `auth.header.*` in server.yaml. Combined mode requires `proxy_addrs`.
- `local.passkeys` is true only when passkeys work at public_url:
  native mode, `auth.local.enabled` and `auth.local.passkeys` on, and
  public_url's origin (`public_origin`, the passkeys' origin; its host is
  the RP ID) with a host name, not an IP address, and `transport` `https`
  or `localhost`. `plain_http` (`auth.allow_http`) is not a secure
  context, so passkeys are off there. In the example it is false because
  the host is an IP address. The login page shows "Sign in with a passkey"
  only when it is true.
- `admins`: whether an admin exists that someone can sign in as: an
  active person with a password or an IdP identity, or a header admin
  while header users are accepted. An admin without a password (such as
  the bootstrap `admin` before setup) does not count.
- `first_admin_link`: native mode with local accounts and
  `auth.local.bootstrap` on and no `auth.oidc[].admins`. While `admins` is
  false, the login page then says to open the one-time setup link in the
  Uptight server's log (`grep setup_url`) or to run
  `sudo uptight users setup-link --admin <name>` on the central host.
- `providers` lists OIDC providers (planned).

No secrets are in it; header names and `proxy_addrs` are visible to relay
token holders. An HA follower forwards `/api/` to the leader.

public_url is checked in every mode when set: `http` or `https`, a host,
an optional port, and an empty or `/` path; no user info, query or
fragment. The host is a name of labels `[A-Za-z0-9_-]` joined by dots
(no trailing dot, last label not a number), a dotted-quad IPv4 address,
or an IPv6 address in brackets (no zone, not IPv4-mapped). `%` and
non-ASCII hosts are refused. These rules leave out every form Go and a
browser read differently; `web/test/fixtures/public_urls.json` is the
table both sides test.

#### The first admin's setup link

In native mode with local accounts on, the leader checks at the start of
each term whether a usable admin exists (as `admins` above). If not, it
creates the native admin `auth.local.bootstrap.username` (default
`admin`), or reuses it when it is an active native admin with no password,
and logs at WARN:

```
no administrator yet: open this one-time setup link within 1h to set the first admin's password
  setup_url=<public_url>/auth/setup#<code> username=admin expires_at=…
```

The link is an ordinary setup link (`created_by: system:bootstrap`, 1h,
single use, replacing the user's earlier unused setup links); creating it
writes `user.create` (first time) and `auth.setup_link_created` (detail
`{"purpose":"setup","bootstrap":true,"node":…}`) with actor
`system:bootstrap`, auth `system`. Each new term logs a fresh link while
no usable admin exists; nothing is re-issued within a term. A database
error is retried every 30s within the term. Nothing is logged in header
mode, on a follower, with local accounts off, with
`auth.local.bootstrap.enabled: false`, or with `auth.oidc[].admins` (INFO
"first admin comes from auth.oidc admins"). When the username belongs to
a user that cannot be the first admin (a header user, disabled, not an
admin, a service account, or with a password), central logs a WARN naming
`sudo uptight users setup-link --admin <name>` and changes nothing.

The link is a credential in the log: anyone who can read central's log
(journal readers, `/var/log/uptight/uptight.log`, `docker logs`) can use
it within the hour. Do not ship logs off the host before setup, or turn
the bootstrap off and use the CLI.

#### `POST /api/v1/auth/password` (`auth.flow`)

Body (at most 4 KiB): `{"username": "alice", "password": "…", "device": true}`.

- 200 session, or 200 pending (`totp` when the user has TOTP, `enroll`
  when the policy needs it and they have none). `device` is honoured only
  through TOTP: a password-only sign-in gets an ordinary session
  (`session.device: false`).
- 401 `{"error":"invalid_credentials"}` for an unknown user, a wrong
  password, a disabled, invited, locked, header or service user: one
  answer, similar timing (an unknown user costs a dummy hash).
- 429 `{"error":"rate_limited","retry_after":<seconds>}`: 30 attempts per
  10 min per client IP (per /64 for IPv6), or the password hasher is busy.
- 400 `{"error":"bad_request","reason":"local_disabled"}` when
  `auth.local.enabled` is false.

#### `POST /api/v1/auth/totp` (`auth.flow`)

- With a `totp` pending: `{"pending": "…", "code": "123456"}`. The code is
  a 6-digit TOTP or a recovery code. 200 session; 401
  `{"error":"invalid_code","attempts_left":3}`; after 5 wrong codes, or
  past 5 min, 401 `{"error":"expired"}` (sign in again). Every wrong code
  also counts toward the account lockout, like a wrong password, so codes
  cannot be guessed without bound by starting new sign-ins; the code that
  locks the account answers `expired`, and so does every other pending
  sign-in of that user while the lock lasts, even with the right code.
- With an `enroll` pending and no code: `{"pending": "…"}` starts (or
  restarts) enrolment: 200 `{"result":"enroll","secret":"BASE32",
  "uri":"otpauth://totp/…","qr":"data:image/png;base64,…"}`. An
  unconfirmed seed from an earlier start is shown again, so reloading the
  page never invalidates a scanned code.
- With an `enroll` pending and a code: confirms the enrolment. 200 session
  with `recovery_codes` (show them once).

#### `POST /api/v1/auth/setup` (`auth.flow`)

A setup or reset link (`/auth/setup#<code>`). The web's page moves the
fragment into a form field; the code never reaches a URL. 400
`reason: local_disabled` when `auth.local.enabled` is false.

- `{"code": "…", "peek": true}`: 200 `{"username": "alice",
  "purpose": "setup"|"reset", "expires_at": "…", "password_min_length": 12}`
  without using the link; 404 `{"error":"link_invalid"}` when it is unknown,
  used or expired. A bootstrap link (`created_by: system:bootstrap`) is
  also `link_invalid` once a usable admin other than its user exists,
  however that admin was made (another setup link, OIDC, the CLI); central
  logs INFO "bootstrap link retired: an admin exists". This is checked on
  peek and again just before the link is used.
- `{"code": "…", "password": "…", "device": false}`: sets the password and
  uses the link. 400 `{"error":"weak_password","reason":"too_short",
  "message":"…"}` leaves the link unused. Then, as after a password: a
  session, or a `totp` pending (the user has TOTP), or an `enroll`
  pending (the policy needs it). The user's other sessions end.

#### `POST /api/v1/auth/link` (`auth.flow`)

A break-glass link (`/auth/link#<code>`): `{"code": "…"}`. 200 session
(`method: "link:break_glass"`, at most 1h, never a device session); it
works when `auth.local.enabled` is false. 404 `{"error":"link_invalid"}`.

#### `POST /api/v1/auth/logout` (`self`, session)

Ends the session making the request. 200 `{}`.

#### `POST /api/v1/auth/reauth` (`self`, session)

`{"password": "…", "code": "123456"}` (`code` when the user has TOTP).
200 session: a new token, `auth_at` now, the absolute expiry kept. 401
`{"error":"invalid_credentials"}`; 429 as for the password. Wrong
passwords and wrong codes count toward the account lockout.

#### Step-up

A session whose `auth_at` is older than `auth.session.reauth_window`
(15m) gets 403 `{"error":"reauthenticate","reauth":true}` on:
- every unsafe `user.manage` and `token.manage` route;
- `POST /api/v1/me/tokens`, `POST /api/v1/me/totp`, `DELETE /api/v1/me/totp`,
  `POST /api/v1/me/totp/recovery-codes`;
- `POST /api/v1/me/passkeys/begin` and `DELETE /api/v1/me/passkeys/{id}`
  (adding a passkey's finish is not step-up: its pending was made under
  step-up, for this session, and lives 5 minutes).

A session can step up with its password (`POST /api/v1/auth/reauth`) or
with one of its passkeys (`POST /api/v1/auth/reauth/passkey/begin` and
`/finish`).

`POST /api/v1/me/password` needs the current password instead.

#### `POST /api/v1/me/password` (`self`, session)

`{"current_password": "…", "new_password": "…"}`. 200 session (a new
token, `auth_at` unchanged: a password alone is no step-up for a
two-factor user); the user's other sessions end. 400 `local_disabled`
when `auth.local.enabled` is false. 401 `{"error":"invalid_credentials"}`
for a wrong current password; 400 `weak_password` as for setup.

#### `GET /api/v1/me/credentials` (`self`)

```json
{"password": true, "password_changed_at": "…", "totp": true,
 "totp_required": true, "recovery_codes_left": 10, "local": true,
 "passkeys_available": true, "passkeys": [Passkey]}
```

`local` is false for header users and when `auth.local.enabled` is off.
`passkeys_available` is `local.passkeys` of `GET /api/v1/auth/config`.

#### `POST /api/v1/me/totp`, `POST /api/v1/me/totp/confirm`, `DELETE /api/v1/me/totp` (`self`, session, step-up)

- `POST /me/totp`: starts enrolment, `{"secret","uri","qr"}` as above, with
  a new seed each time. 409 `reason: totp_enrolled` when one is confirmed
  (remove it first).
- `POST /me/totp/confirm` `{"code": "123456"}`: 200 session (a new token)
  with `recovery_codes`; the user's other sessions end. 400
  `{"error":"invalid_code"}`.
- `DELETE /me/totp`: removes TOTP and the recovery codes; 200 `{}`, the
  session is kept. 409 `reason: totp_required` when `require_totp` covers
  the user; 404 `reason: no_totp` when there is none.
- `POST /me/totp/recovery-codes` (step-up): 200 `{"recovery_codes":[…]}`,
  a new set shown once; the old codes stop working. 409 `reason: no_totp`.

Refusals here use the users API shape: `{"error":"<sentence>","reason":"<code>"}`.

#### Admin actions on users (`user.manage`, step-up)

- `POST /api/v1/users/{id}/setup-link`: 200 `{"path": "/auth/setup",
  "code": "…", "purpose": "setup"|"reset", "expires_at": "…"}`. The web
  shows `<public_url><path>#<code>` once (public_url as
  `GET /api/v1/auth/config` gives it). `setup` when the user has no
  password, `reset` otherwise (the old password works until the link is
  used). 24h, or 1h for an admin. 400 for header and service users.
- `GET /api/v1/users/{id}` also answers `has_password` and `totp` (a
  confirmed enrolment) next to `user`.
- `DELETE /api/v1/users/{id}/totp`: removes their TOTP and recovery codes.
  404 `reason: no_totp` when they have none.
- `POST /api/v1/users/{id}/unlock`: clears a password lockout. 200 user.
- `DELETE /api/v1/users/{id}/passkeys/{passkey}`: removes one of their
  passkeys and ends the sessions that signed in with it (never the
  admin's own). 200 `{"sessions_revoked": n}`; 404 `reason: no_passkey`.
  A reset link or a password change does not remove passkeys: after a
  suspected compromise, remove them too.

### Passkeys (free)

WebAuthn passkeys of local accounts, in native mode only. A passkey
replaces the password and the TOTP code: user verification (a
fingerprint, face, PIN or screen lock) is required, so a passkey sign-in
satisfies `require_totp` and never asks for enrolment. Sign-in is
usernameless (discoverable credentials only).

- **Relying party.** The RP ID is `public_url`'s host, lower-cased; the
  origin is `public_url`'s scheme, host and port (the default port left
  out). Passkeys work only with a host name (no IP address, no trailing
  dot, ASCII: write an IDN in punycode) over https, or `localhost` /
  `*.localhost` over http. Otherwise they are off, `auth/config` says
  `local.passkeys: false`, every begin answers 400
  `reason: passkeys_unavailable`, and central logs a WARN at start.
- **Ceremonies.** Each begin stores the library's challenge in
  `auth_pending` (5 minutes, single use) and answers a 43-character
  `pending` token, which uptight-web keeps in the webauthn cookie.
  `credential` is the browser's PublicKeyCredential as JSON, binary fields
  in base64url. Finish bodies take at most 64 KiB, the others 4 KiB.
- **Who.** An active native person with a password may add up to 20
  passkeys. A header or service user, or `auth.local.enabled: false`,
  cannot use them.
- **Lockout.** A passkey sign-in ignores the password lockout, and a
  failed one never counts toward it; it counts toward the per-IP limit
  (30 per 10 min, per /64 for IPv6), as does every begin. At most 2000
  passkey sign-ins may be pending at once (429 beyond).
- **Counters.** A signature counter that goes backwards (or a lost race)
  flags the passkey as a possible copy: it is refused at every sign-in
  until it is removed. Synced passkeys (counter 0) are fine.

A Passkey is:

```json
{"id": 3, "name": "MacBook", "created_at": "…", "last_used_at": null,
 "synced": true, "backup_eligible": true, "transports": ["internal", "hybrid"],
 "rp_id": "uptight.example.com", "usable": true, "clone_warning": false}
```

`synced` is the backup state (the platform copies it to the user's other
devices). `usable` is false when `rp_id` is not the current RP ID (the
host name in `public_url` changed): remove it and add it again.

#### `POST /api/v1/auth/passkey/begin` (`auth.flow`)

`{"device": true}`. 200 `{"result":"passkey","pending":"<43>","max_age":300,
"options":{"publicKey":{…}}}` with an empty `allowCredentials`. 400
`reason: local_disabled` or `passkeys_unavailable`; 429.

#### `POST /api/v1/auth/passkey/finish` (`auth.flow`)

`{"pending": "…", "credential": {…}}`. 200 session (`method: "passkey"`;
`device` as asked at begin, when `device_sessions` is on); never a second
step. 401 `{"error":"expired"}` for an unknown, used or expired pending;
401 `{"error":"invalid_credentials"}` for everything else (an unknown
passkey, a user handle that does not match, a disabled, invited, header
or service user, no user verification, a passkey of another RP ID, a
flagged copy).

#### `POST /api/v1/auth/reauth/passkey/begin`, `POST /api/v1/auth/reauth/passkey/finish` (`self`, session)

Step-up with one of your usable passkeys. begin `{}`: 200 as above, the
pending bound to this session; 409 `reason: no_passkey`; 400
`passkeys_unavailable`; 429. finish `{"pending","credential"}`: 200
session (a new token, `auth_at` now), as `POST /auth/reauth`; 401
`expired` or `invalid_credentials`.

#### `POST /api/v1/me/passkeys/begin` (`self`, session, step-up)

`{}`. 200 `{"pending","max_age":300,"options":{"publicKey":{…}}}`:
resident key and user verification required, no attestation, ES256,
EdDSA and RS256, your passkeys excluded. 409 `reason: not_local`,
`no_password` or `too_many_passkeys`; 400 `passkeys_unavailable` or
`local_disabled`.

#### `POST /api/v1/me/passkeys/finish` (`self`, session)

`{"pending","name","credential"}`. The name is checked first (trimmed, 1
to 64 characters, no control characters): 400 `reason: invalid_name`
leaves the pending unused. Then 200 `{"passkey": Passkey}` (the session
is kept, no rotation); 401 `{"error":"expired"}` for a pending of another
session or user; 400 `reason: invalid_passkey` (no user verification, a
wrong origin or RP ID); 409 `passkey_exists`, `name_taken` (per user,
any case) or `too_many_passkeys`.

#### `PATCH /api/v1/me/passkeys/{id}`, `DELETE /api/v1/me/passkeys/{id}` (`self`, session)

- PATCH `{"name": "…"}`: 200 `{"passkey": Passkey}`; 404 `no_passkey`;
  409 `name_taken`; 400 `invalid_name`.
- DELETE (step-up): removes it and ends the sessions that signed in with
  it, except this one. 200 `{"sessions_revoked": n}`; 404 `no_passkey`.

There is no last-credential guard: a passkey needs a password, and
nothing removes passwords.

#### Audit

- `auth.login` `{method:"passkey", passkey_id, passkey, device, ip, ua}`.
- `auth.login_failed` reasons `passkey_unknown` (actor unknown_user; only
  an 8-byte hash prefix of the credential id is logged),
  `passkey_invalid`, `passkey_clone`, and the usual `not_local`,
  `disabled`, `invited`.
- `auth.reauth` `{method:"passkey", passkey_id}`.
- `auth.passkey_added` `{passkey_id, name, aaguid, backup_eligible,
  transports, session_method}` (a break-glass session may add one; it is
  recorded here).
- `auth.passkey_renamed`, `auth.passkey_removed` `{passkey_id, name,
  sessions_revoked}`, `auth.passkey_clone_warning`, and
  `auth.passkeys_reset` (`uptight users passkey-reset`).

### OIDC (planned)

Relay token alone (`auth.flow`):
`POST /api/v1/auth/oidc/{provider}/start`,
`POST /api/v1/auth/oidc/{provider}/callback`,
`POST /api/v1/auth/oidc/{provider}/backchannel` (planned).

Admin (`user.manage`): `GET /api/v1/auth/status`.

The request and response bodies are written when OIDC ships.

### Audit export and access review (planned; `audit.read`, Business)

`GET /api/v1/audit/export?format=jsonl|csv&since&until`,
`GET /api/v1/users/access-review?format=csv`.

The columns are not settled yet.

## Adding a route

1. Add its entry to `internal/authz/routes.go` (or, for a route only the
   paid edition registers, to that edition's routes file).
2. Write the pattern as a string literal in a route method that `apiMux`
   calls. `go test ./internal/authz` fails on a route with no entry, an
   entry with no route, and a pattern that is not a literal.
3. Run `go test ./internal/authz -run TestMatrixGolden -update` and review
   the matrix diff.

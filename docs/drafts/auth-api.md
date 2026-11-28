# Sign-in and roles: central's API (draft)

Status: skeleton, written by chunk A0. Each chunk fills in the bodies of
the routes it builds. Do not publish this file; chunk D1 merges what users
need into the README.

Design: uptight-pro/docs/sso-rbac-plan.md, sections 3 and 4.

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
| 400 | `{"error":"bad_request","reason":"header_not_accepted"}` | `X-Forwarded-User` where central does not take it: native mode without `auth.header.enabled`, or any credential but the relay token in native mode (B1) |
| 403 | `{"error":"forbidden","reason":"header_conflict"}` | The header name is a native user's username (audited as `auth.header_conflict`) (B1) |
| 403 | `{"error":"forbidden","reason":"csrf_failed"}` | A session request that changes something without the session's CSRF token in `X-Uptight-CSRF` (B1) |
| 403 | `{"error":"forbidden"}` | A registered route with no route table entry (default deny; central logs an ERROR) (B1) |
| 500 | `{"error":"internal error","reason":"internal_error"}` | The users, sessions or tokens lookup failed (B1) |

Order of checks (B1): the relay-only header rule (400), authentication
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

### Your own account (M1a; `self`)

#### `GET /api/v1/me` (B1)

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

#### `GET /api/v1/me/sessions`, `DELETE /api/v1/me/sessions`, `DELETE /api/v1/me/sessions/{id}` (B4)

TODO(B4): session list item; `DELETE /me/sessions` signs out everywhere.

#### `GET /api/v1/me/tokens`, `POST /api/v1/me/tokens`, `DELETE /api/v1/me/tokens/{id}` (B4)

TODO(B4): token create body (name, kind, role, expires_in) and the one-time
token in the response. Creating a token needs step-up.

### Users and service accounts (M1a; `user.manage`, step-up)

`GET /api/v1/users`, `POST /api/v1/users`, `GET /api/v1/users/{id}`,
`POST /api/v1/users/{id}/disable`, `POST /api/v1/users/{id}/enable`,
`POST /api/v1/users/{id}/invite`, `PUT /api/v1/users/{id}/role` (sets and
pins the role), `POST /api/v1/users/{id}/unpin`,
`GET /api/v1/users/{id}/sessions`, `DELETE /api/v1/users/{id}/sessions`.

TODO(B4): bodies. 409 for the last active admin; refusal to change your
own role.

### Tokens of every user (M1a; `token.manage`, step-up)

`GET /api/v1/tokens`, `POST /api/v1/tokens`, `DELETE /api/v1/tokens/{id}`.

TODO(B4): bodies; tokens from server.yaml listed read-only.

### Local sign-in (M1b)

Relay token alone (`auth.flow`): `GET /api/v1/auth/config`,
`POST /api/v1/auth/password`, `POST /api/v1/auth/totp`,
`POST /api/v1/auth/setup`, `POST /api/v1/auth/link`.

Session (`self`): `POST /api/v1/auth/logout`, `POST /api/v1/auth/reauth`,
`POST /api/v1/me/password`, `POST /api/v1/me/totp`,
`POST /api/v1/me/totp/confirm`, `DELETE /api/v1/me/totp`.

TODO(B2, C1): bodies.

### OIDC (M1c, M2)

Relay token alone (`auth.flow`):
`POST /api/v1/auth/oidc/{provider}/start`,
`POST /api/v1/auth/oidc/{provider}/callback`,
`POST /api/v1/auth/oidc/{provider}/backchannel` (M2).

Admin (`user.manage`): `GET /api/v1/auth/status`.

TODO(B3, C3): bodies.

### Audit export and access review (M2; `audit.read`, Business)

`GET /api/v1/audit/export?format=jsonl|csv&since&until`,
`GET /api/v1/users/access-review?format=csv`.

TODO(C6): columns.

## Adding a route

1. Add its entry to `internal/authz/routes.go` (or, for a route only the
   paid edition registers, to that edition's routes file).
2. Write the pattern as a string literal in a route method that `apiMux`
   calls. `go test ./internal/authz` fails on a route with no entry, an
   entry with no route, and a pattern that is not a literal.
3. Run `go test ./internal/authz -run TestMatrixGolden -update` and review
   the matrix diff.

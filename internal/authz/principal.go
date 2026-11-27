package authz

import (
	"context"
	"strconv"
	"time"
)

// The kinds of Principal (section 3.9 of the plan).
const (
	// KindSession is a signed-in user: the relay token plus
	// X-Uptight-Session.
	KindSession = "session"
	// KindHeader is a user named by X-Forwarded-User, through the relay
	// token or the api_token in header mode.
	KindHeader = "header"
	// KindAPIToken is the api_token with no user named: the principal
	// "api", an admin in header mode.
	KindAPIToken = "api_token"
	// KindRelay is the relay token alone: RelayPerms.
	KindRelay = "relay"
	// KindToken is a DB API token (upt_api_…); TokenID is set.
	KindToken = "token"
	// KindMCP is an MCP token: a DB token (upt_mcp_…, TokenID set) or one
	// from server.yaml (TokenID 0, Name is the token name).
	KindMCP = "mcp"
	// KindMaintenance is a maintenance token from server.yaml; Name is the
	// token name.
	KindMaintenance = "maintenance"
	// KindCLI is the uptight command on central's host.
	KindCLI = "cli"
	// KindSystem is central itself (sweepers, the reload loop).
	KindSystem = "system"
)

// Principal is who a request runs as, after authentication. Central puts
// it in the request context (With) and every check reads it from there
// (From).
type Principal struct {
	Kind   string // one of the Kind constants
	UserID int64  // the users row; 0 for a credential with no user
	// Name is the actor recorded in the audit log: the username, the
	// token name for config tokens, "api" for the api_token, "web" for
	// the relay token alone.
	Name string
	// Role is the user's role, or a DB token's effective role. It is ""
	// for credentials that hold a permission set of their own (relay,
	// config MCP and maintenance tokens).
	Role Role
	// Perms is what the principal may do; Can reads only this.
	Perms     PermSet
	SessionID int64     // the sessions row, for KindSession
	TokenID   int64     // the api_tokens row, for KindToken and DB KindMCP
	AuthAt    time.Time // when the user last proved who they are (step-up)
	Groups    []string  // IdP or proxy groups, for role mapping (Team)
	ClientIP  string    // the address used for rate limits and the audit
}

// Can reports whether p holds perm.
func (p Principal) Can(perm Perm) bool { return p.Perms.Has(perm) }

// Object is what an action applies to, for roles scoped by team or tag
// (Business, later). Handlers that act on one object call Allows with it,
// so scoping can be added without touching them again.
type Object struct {
	Kind string            // "check", "server", "incident", …
	Name string            // its name or id
	Tags map[string]string // its tags, matched against a scoped binding
}

// Allows reports whether p may use perm on obj. Version 1 has no scoped
// roles and ignores obj: it is Can.
func (p Principal) Allows(perm Perm, obj Object) bool {
	_ = obj
	return p.Can(perm)
}

// Auth is the audit log's auth column for p: session, header, api_token,
// relay, token:<id>, mcp:<id|name>, maintenance:<name>, cli or system.
func (p Principal) Auth() string {
	switch p.Kind {
	case KindToken:
		return "token:" + strconv.FormatInt(p.TokenID, 10)
	case KindMCP:
		if p.TokenID != 0 {
			return "mcp:" + strconv.FormatInt(p.TokenID, 10)
		}
		return "mcp:" + p.Name
	case KindMaintenance:
		return "maintenance:" + p.Name
	}
	return p.Kind
}

type principalKey struct{}

// With returns ctx carrying p.
func With(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

// From returns the Principal of ctx; false when none was set, which every
// check must treat as no permissions.
func From(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(Principal)
	return p, ok
}

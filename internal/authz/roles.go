package authz

import "fmt"

// Role is one of the five fixed roles. Each role holds every permission of
// the role below it.
type Role string

// The roles, lowest first.
const (
	// RoleNone is a known user waiting for access: only their own account.
	RoleNone      Role = "none"
	RoleViewer    Role = "viewer"
	RoleResponder Role = "responder"
	RoleEditor    Role = "editor"
	RoleAdmin     Role = "admin"
)

// allRoles is every role, lowest first.
var allRoles = []Role{RoleNone, RoleViewer, RoleResponder, RoleEditor, RoleAdmin}

// added is what each role adds to the role below it (section 4.1 of the
// plan).
var added = map[Role]PermSet{
	// Public is in every role: the public status page shows nothing a
	// signed-in user could not see, and the old status listener reads it
	// with the api_token.
	RoleNone:      NewPermSet(Self, Public),
	RoleViewer:    NewPermSet(Read, MaintenanceRead),
	RoleResponder: NewPermSet(IncidentAck, MuteWrite, MaintenanceWrite, OncallOverride, CheckRun, StatusPageNote),
	RoleEditor:    NewPermSet(ConfigWrite, ConfigTest, ConfigReload, DiscoveryDecide, VulnAccept, VulnFeeds),
	RoleAdmin:     NewPermSet(ConfigSecrets, AgentManage, VulnRemediate, AuditRead, UserManage, TokenManage),
}

// rolePerms is each role's full permission set.
var rolePerms = func() map[Role]PermSet {
	m := make(map[Role]PermSet, len(allRoles))
	var acc PermSet
	for _, r := range allRoles {
		acc |= added[r]
		m[r] = acc
	}
	return m
}()

// Roles returns the roles, lowest first.
func Roles() []Role { return append([]Role(nil), allRoles...) }

// ParseRole returns the role named s, or an error naming the valid roles.
func ParseRole(s string) (Role, error) {
	r := Role(s)
	if r.Valid() {
		return r, nil
	}
	return "", fmt.Errorf("unknown role %q: use none, viewer, responder, editor or admin", s)
}

// Valid reports whether r is one of the five roles.
func (r Role) Valid() bool {
	_, ok := rolePerms[r]
	return ok
}

// rank is r's position, lowest 0; -1 for an unknown role.
func (r Role) rank() int {
	for i, x := range allRoles {
		if x == r {
			return i
		}
	}
	return -1
}

// AtLeast reports whether r is o or higher. An unknown role is below
// every role, and an unknown o is never reached.
func (r Role) AtLeast(o Role) bool {
	if !o.Valid() {
		return false
	}
	return r.rank() >= o.rank()
}

// Perms is r's permission set; empty for an unknown role.
func (r Role) Perms() PermSet { return rolePerms[r] }

// MinRole is the lower of a and b, or "" (no permissions) when either is
// not a valid role. A DB token's effective role is MinRole(token role,
// owner role).
func MinRole(a, b Role) Role {
	if !a.Valid() || !b.Valid() {
		return ""
	}
	if a.rank() <= b.rank() {
		return a
	}
	return b
}

// RelayPerms is what the relay token (UPTIGHT_WEB_TOKEN) grants on its
// own: the login endpoints and the public status page.
func RelayPerms() PermSet { return NewPermSet(AuthFlow, Public) }

// ConfigMCPPerms is what an MCP token from server.yaml (mcp.tokens) grants:
// every read, plus the audit log its audit_log tool reads and the
// maintenance windows its list_maintenance tool reads today.
func ConfigMCPPerms() PermSet { return NewPermSet(Read, AuditRead, MaintenanceRead) }

// MaintenanceTokenPerms is what a maintenance token from server.yaml
// (maintenance.tokens) grants: listing, opening, changing and ending
// maintenance windows.
func MaintenanceTokenPerms() PermSet { return NewPermSet(MaintenanceRead, MaintenanceWrite) }

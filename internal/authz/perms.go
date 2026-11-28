// Package authz is who may do what on central's API: the permissions, the
// five fixed roles, the Principal a request runs as, and the route table
// that names the permission each API route needs.
//
// Central enforces the table on every request: a route that is not in it
// is refused (default deny). uptight-web reads a principal's permissions
// only to hide controls; it never decides access.
package authz

import (
	"encoding/json"
	"strings"
)

// Perm is one fine-grained permission.
type Perm string

// The permissions. Each role holds a fixed set of them (roles.go); some
// credentials hold a set of their own (RelayPerms, ConfigMCPPerms,
// MaintenanceTokenPerms).
const (
	// Self is a signed-in person's own account: /me, their sessions and
	// tokens, logout. Every role has it, none included.
	Self Perm = "self"
	// Read is every read-only view: dashboards, checks, incidents,
	// inventory, config, on-call and the rest.
	Read Perm = "read"
	// MaintenanceRead lists maintenance windows.
	MaintenanceRead Perm = "maintenance.read"

	// Responder permissions.
	IncidentAck      Perm = "incident.ack"
	MuteWrite        Perm = "mute.write"
	MaintenanceWrite Perm = "maintenance.write"
	OncallOverride   Perm = "oncall.override"
	CheckRun         Perm = "check.run"
	StatusPageNote   Perm = "statuspage.note"

	// Editor permissions.
	ConfigWrite     Perm = "config.write"
	ConfigTest      Perm = "config.test"
	ConfigReload    Perm = "config.reload"
	DiscoveryDecide Perm = "discovery.decide"
	VulnAccept      Perm = "vuln.accept"
	VulnFeeds       Perm = "vuln.feeds"

	// Admin permissions.

	// ConfigSecrets is checked by the config handlers, not by the route
	// table: a write or draft test that adds a ${secret:} reference, or
	// points a secret-carrying object at a new destination, needs it.
	ConfigSecrets Perm = "config.secrets"
	AgentManage   Perm = "agent.manage"
	VulnRemediate Perm = "vuln.remediate"
	AuditRead     Perm = "audit.read"
	UserManage    Perm = "user.manage"
	TokenManage   Perm = "token.manage"

	// Public is the public status page read. The relay token holds it on
	// its own, so the status listener needs no other credential.
	Public Perm = "public"
	// AuthFlow is the login endpoints. Only the relay token holds it.
	AuthFlow Perm = "auth.flow"
)

// allPerms is every permission in a fixed order: the bit order of PermSet
// and the order PermSet.List returns.
var allPerms = []Perm{
	Self, Read, MaintenanceRead,
	IncidentAck, MuteWrite, MaintenanceWrite, OncallOverride, CheckRun, StatusPageNote,
	ConfigWrite, ConfigTest, ConfigReload, DiscoveryDecide, VulnAccept, VulnFeeds,
	ConfigSecrets, AgentManage, VulnRemediate, AuditRead, UserManage, TokenManage,
	Public, AuthFlow,
}

// permBit is the bit of each permission in a PermSet.
var permBit = func() map[Perm]PermSet {
	m := make(map[Perm]PermSet, len(allPerms))
	for i, p := range allPerms {
		m[p] = 1 << i
	}
	return m
}()

// Perms returns every permission, in a fixed order.
func Perms() []Perm { return append([]Perm(nil), allPerms...) }

// Valid reports whether p is a known permission.
func (p Perm) Valid() bool {
	_, ok := permBit[p]
	return ok
}

// PermSet is a set of permissions. The zero value is empty. It is a plain
// value: copying a Principal copies its set.
type PermSet uint64

// NewPermSet returns the set of ps. Unknown permissions are left out.
func NewPermSet(ps ...Perm) PermSet {
	var s PermSet
	for _, p := range ps {
		s |= permBit[p]
	}
	return s
}

// Has reports whether s holds p. An unknown permission is never held.
func (s PermSet) Has(p Perm) bool {
	b, ok := permBit[p]
	return ok && s&b != 0
}

// Union is the permissions in s or in o.
func (s PermSet) Union(o PermSet) PermSet { return s | o }

// Intersect is the permissions in both s and o.
func (s PermSet) Intersect(o PermSet) PermSet { return s & o }

// Contains reports whether s holds every permission of o.
func (s PermSet) Contains(o PermSet) bool { return s&o == o }

// List is the permissions of s in the fixed order of Perms; never nil.
func (s PermSet) List() []Perm {
	out := []Perm{}
	for _, p := range allPerms {
		if s.Has(p) {
			out = append(out, p)
		}
	}
	return out
}

// String is the permissions of s, comma-separated.
func (s PermSet) String() string {
	l := s.List()
	parts := make([]string, len(l))
	for i, p := range l {
		parts[i] = string(p)
	}
	return strings.Join(parts, ",")
}

// MarshalJSON writes s as a list of permission names, so /me can return
// it as is.
func (s PermSet) MarshalJSON() ([]byte, error) { return json.Marshal(s.List()) }

// UnmarshalJSON reads a list of permission names. Unknown names are
// ignored, so an older reader drops permissions it does not know.
func (s *PermSet) UnmarshalJSON(b []byte) error {
	var names []Perm
	if err := json.Unmarshal(b, &names); err != nil {
		return err
	}
	*s = NewPermSet(names...)
	return nil
}

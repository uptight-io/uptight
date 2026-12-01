package authz

import (
	"slices"
	"strings"
)

// Route is one entry of the route table: an API mux pattern, exactly as
// internal/server registers it, and the permission it needs.
type Route struct {
	Pattern string
	Perm    Perm
	// Planned names the milestone whose handler will serve the route
	// ("M1a", "M1b", …). It is "" for a route served today. The
	// completeness test requires every route with Planned "" to be
	// registered, and lets a planned route be registered or not.
	Planned string
}

// Required is the permission the API route with mux pattern needs. false
// means the pattern has no entry, and central must refuse the request
// (403, default deny).
func Required(pattern string) (Perm, bool) {
	p, ok := routeIndex[pattern]
	return p, ok
}

// Routes returns the whole table (this edition's routes included), sorted
// by path and then method.
func Routes() []Route {
	out := append(append([]Route(nil), coreRoutes...), editionRoutes...)
	slices.SortFunc(out, compareRoutes)
	return out
}

// compareRoutes orders routes by path, then method.
func compareRoutes(a, b Route) int {
	am, ap, _ := strings.Cut(a.Pattern, " ")
	bm, bp, _ := strings.Cut(b.Pattern, " ")
	if c := strings.Compare(ap, bp); c != 0 {
		return c
	}
	return strings.Compare(am, bm)
}

// routeIndex maps each pattern to its permission. A pattern listed twice
// keeps its first entry; the tests refuse duplicates.
var routeIndex = func() map[string]Perm {
	m := make(map[string]Perm, len(coreRoutes)+len(editionRoutes))
	for _, r := range append(append([]Route(nil), coreRoutes...), editionRoutes...) {
		if _, dup := m[r.Pattern]; !dup {
			m[r.Pattern] = r.Perm
		}
	}
	return m
}()

// coreRoutes is the open source edition's table. editionRoutes (in
// routes_community.go, or the paid edition's file that replaces it) adds
// the routes only that edition registers, so this tree names none of
// them.
//
// Every GET is Read unless listed otherwise. Keep each group sorted by
// path.
var coreRoutes = []Route{
	// Reads.
	{Pattern: "GET /api/v1/agent-upgrades", Perm: Read},
	{Pattern: "GET /api/v1/agents", Perm: Read},
	{Pattern: "GET /api/v1/alerting", Perm: Read},
	{Pattern: "GET /api/v1/alerting/explain", Perm: Read},
	// The preview evaluates a draft routing config; it changes nothing.
	{Pattern: "POST /api/v1/alerting/preview", Perm: Read},
	{Pattern: "GET /api/v1/checks", Perm: Read},
	{Pattern: "GET /api/v1/checks/{name}", Perm: Read},
	{Pattern: "GET /api/v1/checks/{name}/history", Perm: Read},
	{Pattern: "GET /api/v1/checks/{name}/incidents", Perm: Read},
	{Pattern: "GET /api/v1/checks/{name}/results", Perm: Read},
	{Pattern: "GET /api/v1/cluster", Perm: Read},
	{Pattern: "GET /api/v1/config/notices", Perm: Read},
	{Pattern: "GET /api/v1/config/revisions", Perm: Read},
	{Pattern: "GET /api/v1/config/status", Perm: Read},
	{Pattern: "GET /api/v1/config/{kind}", Perm: Read},
	{Pattern: "GET /api/v1/config/{kind}/{name}", Perm: Read},
	{Pattern: "GET /api/v1/config/{kind}/{name}/export", Perm: Read},
	{Pattern: "GET /api/v1/dashboard", Perm: Read},
	{Pattern: "GET /api/v1/discovered", Perm: Read},
	{Pattern: "GET /api/v1/discovery/decisions", Perm: Read},
	{Pattern: "GET /api/v1/edition", Perm: Read},
	{Pattern: "GET /api/v1/escalations", Perm: Read},
	{Pattern: "GET /api/v1/incidents", Perm: Read},
	{Pattern: "GET /api/v1/incidents/{id}", Perm: Read},
	{Pattern: "GET /api/v1/incidents/{id}/escalation", Perm: Read},
	{Pattern: "GET /api/v1/inventory/containers", Perm: Read},
	{Pattern: "GET /api/v1/inventory/disks", Perm: Read},
	{Pattern: "GET /api/v1/java", Perm: Read},
	{Pattern: "GET /api/v1/mutes", Perm: Read},
	{Pattern: "GET /api/v1/oncall", Perm: Read},
	{Pattern: "GET /api/v1/packages", Perm: Read},
	{Pattern: "GET /api/v1/servers", Perm: Read},
	{Pattern: "GET /api/v1/servers/{id}", Perm: Read},
	{Pattern: "GET /api/v1/servers/{id}/packages", Perm: Read},
	{Pattern: "GET /api/v1/services", Perm: Read},
	{Pattern: "GET /api/v1/sources", Perm: Read},
	{Pattern: "GET /api/v1/sources/{name}", Perm: Read},
	{Pattern: "GET /api/v1/status-pages", Perm: Read},
	{Pattern: "GET /api/v1/status-pages/{name}", Perm: Read},
	{Pattern: "GET /api/v1/summary", Perm: Read},

	// Maintenance windows: the maintenance tokens' routes.
	{Pattern: "GET /api/v1/maintenance", Perm: MaintenanceRead},
	{Pattern: "POST /api/v1/maintenance/windows", Perm: MaintenanceWrite},
	{Pattern: "GET /api/v1/maintenance/windows/{id}", Perm: MaintenanceRead},
	{Pattern: "PATCH /api/v1/maintenance/windows/{id}", Perm: MaintenanceWrite},
	{Pattern: "DELETE /api/v1/maintenance/windows/{id}", Perm: MaintenanceWrite},

	// The public status page: the status listener's only route.
	{Pattern: "GET /api/v1/status-pages/{name}/public", Perm: Public},

	// The audit log viewer (also gated by the AuditLog edition feature).
	{Pattern: "GET /api/v1/audit", Perm: AuditRead},

	// Responder.
	{Pattern: "POST /api/v1/checks/{name}/test", Perm: CheckRun},
	{Pattern: "POST /api/v1/incidents/{id}/ack", Perm: IncidentAck},
	{Pattern: "POST /api/v1/mutes", Perm: MuteWrite},
	{Pattern: "DELETE /api/v1/mutes/{id}", Perm: MuteWrite},
	{Pattern: "POST /api/v1/oncall/{name}/overrides", Perm: OncallOverride},
	{Pattern: "DELETE /api/v1/oncall/{name}/overrides/{id}", Perm: OncallOverride},
	{Pattern: "POST /api/v1/status-pages/{name}/notes", Perm: StatusPageNote},
	{Pattern: "DELETE /api/v1/status-pages/{name}/notes/{id}", Perm: StatusPageNote},

	// Editor. The config write and draft test handlers also check
	// ConfigSecrets.
	{Pattern: "POST /api/v1/config/channels/{name}/test", Perm: ConfigTest},
	{Pattern: "POST /api/v1/config/checks/test", Perm: ConfigTest},
	{Pattern: "POST /api/v1/config/notices/{id}/dismiss", Perm: ConfigWrite},
	{Pattern: "POST /api/v1/config/reload", Perm: ConfigReload},
	{Pattern: "POST /api/v1/config/{kind}", Perm: ConfigWrite},
	{Pattern: "POST /api/v1/config/{kind}/validate", Perm: ConfigWrite},
	{Pattern: "PUT /api/v1/config/{kind}/{name}", Perm: ConfigWrite},
	{Pattern: "DELETE /api/v1/config/{kind}/{name}", Perm: ConfigWrite},
	{Pattern: "POST /api/v1/discovery/decisions", Perm: DiscoveryDecide},
	{Pattern: "DELETE /api/v1/discovery/decisions/{id}", Perm: DiscoveryDecide},

	// Admin: the fleet actions.
	{Pattern: "DELETE /api/v1/agents/{id}", Perm: AgentManage},
	{Pattern: "POST /api/v1/agents/{id}/reset-key", Perm: AgentManage},
	{Pattern: "POST /api/v1/agents/{id}/revoke", Perm: AgentManage},
	{Pattern: "POST /api/v1/agents/{id}/upgrade", Perm: AgentManage},

	// Sign-in and roles. A route with Planned has no handler yet; it names
	// the milestone that adds it. docs/drafts/auth-api.md has the bodies.

	// Your own account (M1a: B1 and B4).
	{Pattern: "GET /api/v1/me", Perm: Self},
	{Pattern: "GET /api/v1/me/sessions", Perm: Self},
	{Pattern: "DELETE /api/v1/me/sessions", Perm: Self},
	{Pattern: "DELETE /api/v1/me/sessions/{id}", Perm: Self},
	{Pattern: "GET /api/v1/me/tokens", Perm: Self},
	{Pattern: "POST /api/v1/me/tokens", Perm: Self},
	{Pattern: "DELETE /api/v1/me/tokens/{id}", Perm: Self},
	{Pattern: "GET /api/v1/me/credentials", Perm: Self},

	// Users and service accounts (M1a: B4).
	{Pattern: "GET /api/v1/users", Perm: UserManage},
	{Pattern: "POST /api/v1/users", Perm: UserManage},
	{Pattern: "GET /api/v1/users/{id}", Perm: UserManage},
	{Pattern: "POST /api/v1/users/{id}/disable", Perm: UserManage},
	{Pattern: "POST /api/v1/users/{id}/enable", Perm: UserManage},
	{Pattern: "POST /api/v1/users/{id}/invite", Perm: UserManage},
	{Pattern: "PUT /api/v1/users/{id}/role", Perm: UserManage},
	{Pattern: "POST /api/v1/users/{id}/unpin", Perm: UserManage},
	{Pattern: "GET /api/v1/users/{id}/sessions", Perm: UserManage},
	{Pattern: "DELETE /api/v1/users/{id}/sessions", Perm: UserManage},
	{Pattern: "POST /api/v1/users/{id}/setup-link", Perm: UserManage},
	{Pattern: "DELETE /api/v1/users/{id}/totp", Perm: UserManage},
	{Pattern: "POST /api/v1/users/{id}/unlock", Perm: UserManage},

	// API and MCP tokens of every user (M1a: B4).
	{Pattern: "GET /api/v1/tokens", Perm: TokenManage},
	{Pattern: "POST /api/v1/tokens", Perm: TokenManage},
	{Pattern: "DELETE /api/v1/tokens/{id}", Perm: TokenManage},

	// Local sign-in (M1b: B2 and C1). The relay token alone reaches the
	// AuthFlow routes; logout, reauth and own credentials need a session.
	{Pattern: "GET /api/v1/auth/config", Perm: AuthFlow},
	{Pattern: "POST /api/v1/auth/link", Perm: AuthFlow},
	{Pattern: "POST /api/v1/auth/password", Perm: AuthFlow},
	{Pattern: "POST /api/v1/auth/setup", Perm: AuthFlow},
	{Pattern: "POST /api/v1/auth/totp", Perm: AuthFlow},
	{Pattern: "POST /api/v1/auth/logout", Perm: Self},
	{Pattern: "POST /api/v1/auth/reauth", Perm: Self},
	{Pattern: "POST /api/v1/me/password", Perm: Self},
	{Pattern: "POST /api/v1/me/totp", Perm: Self},
	{Pattern: "DELETE /api/v1/me/totp", Perm: Self},
	{Pattern: "POST /api/v1/me/totp/confirm", Perm: Self},
	{Pattern: "POST /api/v1/me/totp/recovery-codes", Perm: Self},

	// Passkeys (free; docs/drafts/auth-api.md "Passkeys").
	{Pattern: "POST /api/v1/auth/passkey/begin", Perm: AuthFlow},
	{Pattern: "POST /api/v1/auth/passkey/finish", Perm: AuthFlow},
	{Pattern: "POST /api/v1/auth/reauth/passkey/begin", Perm: Self},
	{Pattern: "POST /api/v1/auth/reauth/passkey/finish", Perm: Self},
	{Pattern: "POST /api/v1/me/passkeys/begin", Perm: Self},
	{Pattern: "POST /api/v1/me/passkeys/finish", Perm: Self},
	{Pattern: "PATCH /api/v1/me/passkeys/{id}", Perm: Self},
	{Pattern: "DELETE /api/v1/me/passkeys/{id}", Perm: Self},
	{Pattern: "DELETE /api/v1/users/{id}/passkeys/{passkey}", Perm: UserManage},

	// OIDC (M1c: B3; back-channel logout M2: C3).
	{Pattern: "POST /api/v1/auth/oidc/{provider}/start", Perm: AuthFlow, Planned: "M1c"},
	{Pattern: "POST /api/v1/auth/oidc/{provider}/callback", Perm: AuthFlow, Planned: "M1c"},
	{Pattern: "POST /api/v1/auth/oidc/{provider}/backchannel", Perm: AuthFlow, Planned: "M2"},
	{Pattern: "GET /api/v1/auth/status", Perm: UserManage, Planned: "M1c"},

	// Audit export and access review (M2: C6; also gated by the Business
	// edition feature AuditExport).
	{Pattern: "GET /api/v1/audit/export", Perm: AuditRead, Planned: "M2"},
	{Pattern: "GET /api/v1/users/access-review", Perm: AuditRead, Planned: "M2"},
}

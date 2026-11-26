package agentproto

import "slices"

// Capabilities are the features a central supports beyond ProtocolVersion.
// Central lists them in EnrollResponse.Capabilities,
// PushResponse.Capabilities and GET /api/v1/cluster (capabilities), so an
// agent, a cluster reader or uptight-web can tell whether the central it
// talks to accepts a feature's data before it sends any, and so uptight-web
// can ship before central. A central that predates a capability, or the
// field, lists nothing: a client treats a missing capability as "upgrade
// central first".
const (
	// CapContainers: central accepts container and container-runtime
	// inventory items, container checks and their results.
	CapContainers = "containers"
)

// CentralCapabilities returns the capabilities this build's central
// advertises, sorted; a new slice on every call.
func CentralCapabilities() []string {
	return []string{CapContainers}
}

// HasCapability reports whether caps lists c.
func HasCapability(caps []string, c string) bool {
	return slices.Contains(caps, c)
}

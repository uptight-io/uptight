package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/store"
)

// clusterNodesWithin is how far back GET /api/v1/cluster and the config
// status list cluster nodes.
const clusterNodesWithin = 24 * time.Hour

// standbyStatus is the outcome of a follower's dry run of the last applied
// config revision.
type standbyStatus struct {
	OK       bool
	Error    string
	Revision string
	At       time.Time
}

// version is the reported version: Version, or "dev".
func (s *Server) version() string {
	if s.Version != "" {
		return s.Version
	}
	return "dev"
}

// cancelStandby cancels a dry run in progress, if any.
func (s *Server) cancelStandby() {
	s.standbyMu.Lock()
	defer s.standbyMu.Unlock()
	if s.standbyCancel != nil {
		s.standbyCancel()
	}
}

// configHealth reports whether this node's config is good. On the leader it
// is the live runtime and the last reload; on a follower, its last dry run.
func (s *Server) configHealth() (ok bool, msg string) {
	if _, leader := s.leaderFence(); leader {
		if s.runtime() == nil {
			return false, errNoRuntime.Error()
		}
		if p := s.currentStatus().LastReload.Problems; len(p) > 0 {
			return false, p[0]
		}
		return true, ""
	}
	st := s.standby.Load()
	if st == nil {
		return false, "not checked yet"
	}
	return st.OK, st.Error
}

// onTick publishes this node in cluster_nodes after every elector step.
func (s *Server) onTick(ctx context.Context, leader bool) {
	e := s.elector.Load()
	if e == nil {
		return
	}
	role := "follower"
	if leader {
		role = "leader"
	}
	ok, msg := s.configHealth()
	err := s.st.TouchClusterNode(ctx, store.ClusterNode{Node: s.nodeID(), Holder: e.Holder(), Addr: s.sc.HA.AdvertiseURL,
		Version: s.version(), Role: role, ConfigOK: ok, ConfigError: msg, AuthHash: s.authHash()})
	if err != nil && !errors.Is(err, context.Canceled) {
		slog.Warn("touch cluster node", "error", err)
	}
}

// capMCP is the capability GET /api/v1/cluster lists while /mcp is served
// (mcp.enabled, or MCP tokens configured), so the Tokens page can say when
// MCP is off.
const capMCP = "mcp"

// authHash is this node's cluster_nodes.auth_hash: the auth block's HMAC
// keyed by the api_token. Equal values on two nodes mean identical auth
// blocks, secret keys and relay tokens; the value reveals nothing without
// the api_token.
func (s *Server) authHash() string { return s.sc.Auth.AuthHMAC(s.sc.APIToken) }

// capabilities is what this node's central supports: the build's
// capabilities, plus capMCP while MCP is on.
func (s *Server) capabilities() []string {
	caps := agentproto.CentralCapabilities()
	if s.sc.MCP.Enabled() {
		caps = append(caps, capMCP)
	}
	return caps
}

// ClusterView is the answer of GET /api/v1/cluster.
type ClusterView struct {
	Node    string             `json:"node"`
	Role    string             `json:"role"` // leader|follower
	Version string             `json:"version"`
	Epoch   int64              `json:"epoch"`  // 0 on a follower
	Leader  *ClusterLeaderView `json:"leader"` // null when no valid lease
	Config  ClusterConfigView  `json:"config"`
	Nodes   []ClusterNodeView  `json:"nodes"`
	Deadman DeadmanView        `json:"deadman"`
	// Capabilities lists what this node's central supports
	// (agentproto.CentralCapabilities); never null. uptight-web shows a
	// feature's pages only when it is listed. During a rolling upgrade each
	// node answers for its own build. "mcp" is listed while /mcp is
	// served.
	Capabilities []string `json:"capabilities"`
}

// ClusterLeaderView is the lease as this node knows it.
type ClusterLeaderView struct {
	Node      string    `json:"node"`
	Addr      string    `json:"addr"`
	Epoch     int64     `json:"epoch"`
	Since     time.Time `json:"since"`
	ExpiresAt time.Time `json:"expires_at"`
}

// ClusterConfigView is this node's config health.
type ClusterConfigView struct {
	OK    bool   `json:"ok"`
	Error string `json:"error"`
}

// ClusterNodeView is one row of cluster_nodes.
type ClusterNodeView struct {
	Node        string `json:"node"`
	Addr        string `json:"addr"`
	Version     string `json:"version"`
	Role        string `json:"role"`
	ConfigOK    bool   `json:"config_ok"`
	ConfigError string `json:"config_error"`
	// AuthHash is the node's hash of its auth block (see authHash); ""
	// from a node older than 0.11. Nodes whose values differ have
	// different auth blocks.
	AuthHash   string    `json:"auth_hash"`
	LastSeenAt time.Time `json:"last_seen_at"`
}

// clusterNodes lists the nodes seen in the last 24 hours, never nil.
func (s *Server) clusterNodes(ctx context.Context) ([]ClusterNodeView, error) {
	nodes, err := s.st.ClusterNodes(ctx, clusterNodesWithin)
	if err != nil {
		return nil, err
	}
	out := make([]ClusterNodeView, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, ClusterNodeView{Node: n.Node, Addr: n.Addr, Version: n.Version, Role: n.Role,
			ConfigOK: n.ConfigOK, ConfigError: n.ConfigError, AuthHash: n.AuthHash, LastSeenAt: n.LastSeenAt.UTC()})
	}
	return out, nil
}

// knownLease is the lease as this node knows it; false without an elector or
// a valid lease.
func (s *Server) knownLease() (store.Lease, bool) {
	e := s.elector.Load()
	if e == nil {
		return store.Lease{}, false
	}
	return e.Known()
}

func (s *Server) clusterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/cluster", s.handleCluster)
	mux.HandleFunc("GET /api/v1/edition", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.editionView(r.Context(), time.Now()))
	})
}

func (s *Server) handleCluster(w http.ResponseWriter, r *http.Request) {
	v := ClusterView{Node: s.nodeID(), Role: "follower", Version: s.version(),
		Capabilities: s.capabilities()}
	if f, ok := s.leaderFence(); ok && f != nil {
		v.Role, v.Epoch = "leader", f.Epoch
	}
	if l, ok := s.knownLease(); ok {
		v.Leader = &ClusterLeaderView{Node: l.Node, Addr: l.Addr, Epoch: l.Epoch, Since: l.AcquiredAt.UTC(),
			ExpiresAt: l.ExpiresAt.UTC()}
	}
	v.Config.OK, v.Config.Error = s.configHealth()
	v.Deadman = s.deadmanView()
	nodes, err := s.clusterNodes(r.Context())
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	v.Nodes = nodes
	writeJSON(w, http.StatusOK, v)
}

// forwardable reports whether a node that is not serving sends a request
// to the leader: everything under /api/, /agent/v1/ and /ingest/v1/, and
// /mcp exactly,
// except GET /healthz and GET /api/v1/cluster, which every node answers
// itself.
func forwardable(method, path string) bool {
	if method == http.MethodGet && (path == "/healthz" || path == "/api/v1/cluster") {
		return false
	}
	return strings.HasPrefix(path, "/api/") || strings.HasPrefix(path, "/agent/v1/") ||
		strings.HasPrefix(path, "/ingest/v1/") || path == "/mcp"
}

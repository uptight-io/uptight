//go:build !pro

package server

import (
	"context"
	"net/http"
	"sync/atomic"
)

// What the open source build has in place of the Pro edition's code, which
// replaces this file. There is no vulnerability detection (s.vulns is
// always nil, its API is not registered and the counts are empty) and one
// status page is served. One node runs: a second node on the same database
// refuses to start, and nothing is forwarded between nodes.

// vulnService is never created in this build.
type vulnService struct {
	noLoop       bool
	checksLoaded atomic.Bool
}

func (v *vulnService) loadChecks(context.Context) error { return nil }
func (v *vulnService) resetCounts()                     {}
func (v *vulnService) clearForced()                     {}
func (v *vulnService) run(context.Context)              {}

// initVulns leaves vulnerability detection off.
func (s *Server) initVulns() {}

// vulnRoutes registers nothing: the vulnerability API answers 404.
func (s *Server) vulnRoutes(*http.ServeMux) {}

// summaryVulns is SummaryView.Vulnerabilities: not enabled.
func (s *Server) summaryVulns() *SummaryVulns { return &SummaryVulns{} }

// agentVulnCounts is AgentView.Vulnerabilities: always nil.
func (s *Server) agentVulnCounts(string) *AgentVulnCounts { return nil }

// statusPageLimit is how many status pages are served: one.
func statusPageLimit() int { return 1 }

// standbyAllowed reports whether this node may start as a standby behind
// another leader: never, one node runs in this build.
func standbyAllowed() bool { return false }

// standbyCheck is the standby's config dry run: nothing, there is no
// standby.
func (s *Server) standbyCheck(context.Context) {}

// forward wraps local. One node serves in this build, so nothing is
// forwarded: while this node is not serving (starting up, or after losing
// its lease) the API answers 503.
func (s *Server) forward(local http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if forwardable(r.Method, r.URL.Path) && !s.serving() {
			writeJSON(w, http.StatusServiceUnavailable, errorBody("not ready"))
			return
		}
		local.ServeHTTP(w, r)
	})
}

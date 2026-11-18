package server

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/brandonmc21/uptight/internal/config"
	"github.com/brandonmc21/uptight/internal/store"
)

// Central-owned checks are checks central itself creates and evaluates.
// The vulnerability alerts of the Pro edition are the only ones; the open
// source build never creates any, and retires the ones it finds.

const (
	// vulnCheckPrefix starts the name of every vulnerability alert check.
	vulnCheckPrefix = "vuln:"
	// vulnSource is the Source and vulnOwner the Owner of the live
	// vulnerability alert checks.
	vulnSource = "vulnerability"
	vulnOwner  = "central"

	reasonVulnScanningOff = "vulnerability scanning disabled"
)

// vulnCheck is one live central-owned check.
type vulnCheck struct {
	Check    config.Check
	Settings config.Settings
	ID       int64
	CVE, Env string
}

// vulnCheckSet is the set of live vulnerability alert checks. It is
// immutable once published; a nil set is empty.
type vulnCheckSet struct{ m map[string]vulnCheck }

// Get returns the named check.
func (s *vulnCheckSet) Get(name string) (vulnCheck, bool) {
	if s == nil {
		return vulnCheck{}, false
	}
	c, ok := s.m[name]
	return c, ok
}

// Names returns the check names, sorted.
func (s *vulnCheckSet) Names() []string {
	if s == nil {
		return nil
	}
	out := make([]string, 0, len(s.m))
	for n := range s.m {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

// retireAllCentral retires every central-owned check and resolves its
// incident, and deletes the vuln_alerts rows: the promotion of a server
// with vulnerability detection off.
func (s *Server) retireAllCentral(ctx context.Context) error {
	now := time.Now()
	var res store.SyncResult
	if err := withDB(ctx, func(ctx context.Context) error {
		var err error
		res, err = s.st.SyncCentralChecks(ctx, nil, now)
		return err
	}); err != nil {
		return err
	}
	s.vulnChecks.Store(nil)
	for _, name := range res.Retired {
		if err := s.engine.Resolve(ctx, name, reasonVulnScanningOff, now, nil); err != nil {
			slog.Error("resolve vulnerability check", "check", name, "error", err)
		}
	}
	if len(res.Retired) == 0 {
		return nil
	}
	return withDB(ctx, func(ctx context.Context) error { return s.st.DeleteAllVulnAlerts(ctx) })
}

// vulnCheckOf reports whether name is a vulnerability alert check name.
func vulnCheckOf(name string) bool { return strings.HasPrefix(name, vulnCheckPrefix) }

// AgentVulnCounts is one agent's open vulnerability matches.
type AgentVulnCounts struct {
	Actionable int `json:"actionable"`
	Total      int `json:"total"`
}

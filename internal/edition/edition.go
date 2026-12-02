// Package edition says which edition of Uptight this binary is and which
// paid features it has. The open source build is always the Community
// edition: nothing in this repository turns a feature on. A Pro build adds
// its own packages, which call OnStart and Set.
package edition

import (
	"context"
	"slices"
	"sync"
	"time"
)

// Feature names one paid feature.
type Feature string

const (
	HighAvailability Feature = "high_availability"
	Vulnerabilities  Feature = "vulnerabilities"
	UpgradeRings     Feature = "upgrade_rings"
	StatusPages      Feature = "status_pages"
	// PullSources runs the prometheus and influxdb data sources.
	PullSources Feature = "pull_sources"
	// Escalations runs escalation chains and on-call rotations (oncall:
	// notify entries and overrides). Without it, alert rules still notify
	// their own channels.
	Escalations Feature = "escalations"
	// AuditLog shows the audit log (API, MCP, web). Audit entries are
	// recorded in every edition.
	AuditLog Feature = "audit_log"
	// DiskForecastWarnings turns a disk forecast into a warning
	// (forecast_warn_days). The forecast itself is shown in every edition.
	DiskForecastWarnings Feature = "disk_forecast_warnings"
)

// needs is the user-facing text for a feature the running edition lacks.
var needs = map[Feature]string{
	Escalations:          "escalation and on-call need an Uptight Team license",
	AuditLog:             "the audit log needs an Uptight Team license",
	DiskForecastWarnings: "disk forecast warnings (forecast_warn_days) need an Uptight Team license",
}

// Needs says, for a person, that f needs a paid license.
func Needs(f Feature) string {
	if s, ok := needs[f]; ok {
		return s
	}
	return string(f) + " needs an Uptight Team license"
}

// Community is the edition of the open source build.
const Community = "community"

// Info describes the running edition. GET /api/v1/edition returns it.
type Info struct {
	Edition  string    `json:"edition"`
	Features []Feature `json:"features"`
	// Licensee and Expires describe the license of a paid edition.
	Licensee string     `json:"licensee,omitempty"`
	Expires  *time.Time `json:"expires,omitempty"`
	// Notice is a message for the administrator, such as a license that
	// has expired or could not be read.
	Notice string `json:"notice,omitempty"`
	// Plan is the license's plan as signed (for example "team", or the
	// legacy "pro"); Edition is the normalised tier.
	Plan string `json:"plan,omitempty"`
	// MaxHosts is how many hosts the license covers; 0 is unlimited.
	MaxHosts int `json:"max_hosts,omitempty"`
}

var (
	mu       sync.RWMutex
	current  = Info{Edition: Community, Features: []Feature{}}
	starters []func(context.Context)
)

// Set replaces the running edition.
func Set(i Info) {
	if i.Edition == "" {
		i.Edition = Community
	}
	i.Features = slices.Clone(i.Features)
	if i.Features == nil {
		i.Features = []Feature{}
	}
	mu.Lock()
	current = i
	mu.Unlock()
}

// Current returns the running edition.
func Current() Info {
	mu.RLock()
	defer mu.RUnlock()
	i := current
	i.Features = slices.Clone(i.Features)
	return i
}

// Has reports whether the running edition includes f.
func Has(f Feature) bool {
	mu.RLock()
	defer mu.RUnlock()
	return slices.Contains(current.Features, f)
}

// OnStart registers fn to run once when the server starts, before it
// serves. A paid edition reads its license there. fn must not stop the
// server: a license problem leaves the Community edition running.
func OnStart(fn func(context.Context)) {
	mu.Lock()
	starters = append(starters, fn)
	mu.Unlock()
}

// Start runs the functions registered with OnStart, in order.
func Start(ctx context.Context) {
	mu.RLock()
	fns := slices.Clone(starters)
	mu.RUnlock()
	for _, fn := range fns {
		fn(ctx)
	}
}

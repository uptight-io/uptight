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
)

// Community is the edition of the open source build.
const Community = "community"

// Info describes the running edition. GET /api/v1/edition returns it.
type Info struct {
	Edition  string    `json:"edition"`
	Features []Feature `json:"features"`
	// Licensee and Expires describe the licence of a paid edition.
	Licensee string     `json:"licensee,omitempty"`
	Expires  *time.Time `json:"expires,omitempty"`
	// Notice is a message for the administrator, such as a licence that
	// has expired or could not be read.
	Notice string `json:"notice,omitempty"`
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
// serves. A paid edition reads its licence there. fn must not stop the
// server: a licence problem leaves the Community edition running.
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

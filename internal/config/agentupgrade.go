package config

import (
	"fmt"
	"regexp"
	"slices"
	"time"

	"github.com/brandonmc21/uptight/internal/agentproto"
)

// UpgradeLatest is the agent_upgrades version that means central's own
// build version.
const UpgradeLatest = "latest"

// Defaults and limits of an agent_upgrades ring.
const (
	defaultUpgradeCanary      = 1
	defaultUpgradeCanarySoak  = 15 * time.Minute
	defaultUpgradeMaxParallel = 5
	maxUpgradeSoak            = 720 * time.Hour
	maxUpgradeCanarySoak      = 24 * time.Hour
)

// upgradeRingNameRe is the name of an agent_upgrades ring.
var upgradeRingNameRe = regexp.MustCompile(`^[a-z0-9_-]{1,63}$`)

// AgentUpgradeRing is one ring of agent_upgrades. An agent belongs to the
// first ring whose On matches it.
type AgentUpgradeRing struct {
	Name        string        `yaml:"name"`
	On          Selector      `yaml:"on"`
	Version     string        `yaml:"version"` // "latest" or strict x.y.z
	Window      *Repeat       `yaml:"window,omitempty"`
	After       *UpgradeAfter `yaml:"after,omitempty"`
	Canary      *int          `yaml:"canary,omitempty"`       // nil: 1
	CanarySoak  *Duration     `yaml:"canary_soak,omitempty"`  // nil: 15m
	MaxParallel *int          `yaml:"max_parallel,omitempty"` // nil: 5
	Paused      bool          `yaml:"paused,omitempty"`
	File        string        `yaml:"-"`
}

// UpgradeAfter gates a ring on an earlier one.
type UpgradeAfter struct {
	Ring string   `yaml:"ring"`
	Soak Duration `yaml:"soak"`
}

// CanaryCount is the number of canaries of the ring (default 1).
func (r AgentUpgradeRing) CanaryCount() int {
	if r.Canary == nil {
		return defaultUpgradeCanary
	}
	return *r.Canary
}

// CanarySoakDuration is how long every canary must run the target before
// the rest of the ring follows (default 15m).
func (r AgentUpgradeRing) CanarySoakDuration() time.Duration {
	if r.CanarySoak == nil {
		return defaultUpgradeCanarySoak
	}
	return r.CanarySoak.Duration
}

// Parallel is the most agents of the ring upgrading at once (default 5).
func (r AgentUpgradeRing) Parallel() int {
	if r.MaxParallel == nil {
		return defaultUpgradeMaxParallel
	}
	return *r.MaxParallel
}

// cloneAgentUpgrades returns a copy of rings that shares no pointer, slice
// or map with it.
func cloneAgentUpgrades(rings []AgentUpgradeRing) []AgentUpgradeRing {
	if rings == nil {
		return nil
	}
	out := make([]AgentUpgradeRing, len(rings))
	for i, r := range rings {
		r.On = Selector{Host: slices.Clone(r.On.Host)}
		if rings[i].On.Tags != nil {
			r.On.Tags = make(map[string]StringList, len(rings[i].On.Tags))
			for k, v := range rings[i].On.Tags {
				r.On.Tags[k] = slices.Clone(v)
			}
		}
		if r.Window != nil {
			w := *r.Window
			w.Days = slices.Clone(w.Days)
			r.Window = &w
		}
		if r.After != nil {
			r.After = new(*r.After)
		}
		if r.Canary != nil {
			r.Canary = new(*r.Canary)
		}
		if r.CanarySoak != nil {
			r.CanarySoak = new(*r.CanarySoak)
		}
		if r.MaxParallel != nil {
			r.MaxParallel = new(*r.MaxParallel)
		}
		out[i] = r
	}
	return out
}

// validateAgentUpgrades checks the agent_upgrades rings in order: names,
// selectors, versions, windows, after gates (on an earlier ring only, so
// there are no cycles), canaries and max_parallel.
func (v *validator) validateAgentUpgrades(rings []AgentUpgradeRing) {
	seen := map[string]string{}              // name -> file
	earlier := map[string]AgentUpgradeRing{} // rings before the current one
	for _, r := range rings {
		it := item{r.File, "agent_upgrade", r.Name}
		if !upgradeRingNameRe.MatchString(r.Name) {
			v.problem(it, "name", "name must match ^[a-z0-9_-]{1,63}$")
		}
		if first, dup := seen[r.Name]; dup {
			v.problem(it, "name", fmt.Sprintf("duplicate name (also in %s)", first))
		} else {
			seen[r.Name] = r.File
		}
		if r.On.IsEmpty() {
			v.problem(it, "on", "a selector is required")
		}
		own, exact := agentproto.ParseStrictVersion(r.Version)
		if r.Version != UpgradeLatest && !exact {
			v.problem(it, "version", "must be latest or x.y.z (like 0.8.0)")
		}
		if r.Window != nil {
			v.repeat(it, "window.", r.Window)
		}
		if a := r.After; a != nil {
			if prev, ok := earlier[a.Ring]; !ok {
				v.problem(it, "after.ring", fmt.Sprintf("no ring %q earlier in the list", a.Ring))
			} else if theirs, ok := agentproto.ParseStrictVersion(prev.Version); ok && exact && agentproto.CompareVersions(theirs, own) < 0 {
				v.warn(it, fmt.Sprintf("after.ring: ring %q targets %s, below %s; this gate never opens", prev.Name, prev.Version, r.Version))
			}
			if a.Soak.Duration < 0 || a.Soak.Duration > maxUpgradeSoak {
				v.problem(it, "after.soak", "must be between 0 and 720h")
			}
		}
		if r.Canary != nil && *r.Canary < 0 {
			v.problem(it, "canary", "must be 0 or more")
		}
		if r.CanarySoak != nil && (r.CanarySoak.Duration < 0 || r.CanarySoak.Duration > maxUpgradeCanarySoak) {
			v.problem(it, "canary_soak", "must be between 0 and 24h")
		}
		if r.MaxParallel != nil && *r.MaxParallel < 1 {
			v.problem(it, "max_parallel", "must be 1 or more")
		}
		if _, ok := earlier[r.Name]; !ok {
			earlier[r.Name] = r
		}
	}
}

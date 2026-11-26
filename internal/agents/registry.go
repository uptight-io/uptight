package agents

import (
	"maps"
	"slices"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/config"
)

// CheckInfo is one live agent check as the engine sees it.
type CheckInfo struct {
	Check    config.Check
	Settings config.Settings
	ID       int64
	AgentID  string
	// Source, Kind and Identity are copied from the CheckDef.
	Source, Kind, Identity string
	// ItemTags is the CheckDef's item tag layer, and Spec a copy of its spec
	// (nil for the heartbeat): Compute carries both over to the item's next
	// check (PrevCheck).
	ItemTags map[string]string
	Spec     *agentproto.CheckSpec
	// Image is the CheckDef's Image, carried over likewise.
	Image string
}

// Registry is an immutable set of live agent checks keyed by check name,
// indexed by agent. Changes produce a new Registry.
type Registry struct {
	m       map[string]CheckInfo
	byAgent map[string]map[string]CheckInfo // agent id -> name -> entry; never modified
}

// NewRegistry returns a Registry holding a copy of m.
func NewRegistry(m map[string]CheckInfo) *Registry {
	r := &Registry{m: maps.Clone(m), byAgent: map[string]map[string]CheckInfo{}}
	if r.m == nil {
		r.m = map[string]CheckInfo{}
	}
	for name, ci := range m {
		inner := r.byAgent[ci.AgentID]
		if inner == nil {
			inner = map[string]CheckInfo{}
			r.byAgent[ci.AgentID] = inner
		}
		inner[name] = ci
	}
	return r
}

// Get returns the check named name. A nil Registry has no checks.
func (r *Registry) Get(name string) (CheckInfo, bool) {
	if r == nil {
		return CheckInfo{}, false
	}
	ci, ok := r.m[name]
	return ci, ok
}

// Names returns the sorted check names.
func (r *Registry) Names() []string {
	if r == nil {
		return nil
	}
	return slices.Sorted(maps.Keys(r.m))
}

// agent returns agentID's entries. The map is shared and must not be modified.
func (r *Registry) agent(agentID string) map[string]CheckInfo {
	if r == nil {
		return nil
	}
	return r.byAgent[agentID]
}

// WithAgent returns a copy of r with every entry of agentID replaced by defs.
// Only the outer maps are copied: other agents' entries are shared.
func (r *Registry) WithAgent(agentID string, defs map[string]CheckInfo) *Registry {
	if r == nil {
		r = NewRegistry(nil)
	}
	old := r.byAgent[agentID]
	m := make(map[string]CheckInfo, len(r.m)-len(old)+len(defs))
	for name, ci := range r.m {
		if _, mine := old[name]; !mine {
			m[name] = ci
		}
	}
	maps.Copy(m, defs)
	byAgent := maps.Clone(r.byAgent)
	if len(defs) == 0 {
		delete(byAgent, agentID)
	} else {
		byAgent[agentID] = maps.Clone(defs)
	}
	return &Registry{m: m, byAgent: byAgent}
}

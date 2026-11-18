package agents

import (
	"math"
	"slices"
	"strings"
	"time"

	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/config"
	"github.com/brandonmc21/uptight/internal/store"
)

// hostSince is the first uptight-agent release that runs cpu, memory and
// io checks. It must equal the release VERSION (0.6.0).
const hostSince = "0.6.0"

// HostSince is hostSince, for messages and docs tests.
const HostSince = hostSince

// supportsHostChecks reports whether an agent of version runs cpu, memory
// and io checks. A version that does not start with a number (a "dev"
// build, or none) counts as current.
func supportsHostChecks(version string) bool {
	v, ok := parseVersion(version)
	if !ok {
		return true
	}
	since, _ := parseVersion(hostSince)
	return slices.Compare(v[:], since[:]) >= 0
}

// hostKey reports whether a "kind|identity" key is of a host kind.
func hostKey(key string) bool {
	kind, _, _ := strings.Cut(key, "|")
	return agentproto.IsHostKind(kind)
}

// withoutHostChecks removes the host-kind checks from out.Checks and
// out.Assignment.Checks, the host-kind keys from out.Why, and host-kind
// entries from out.Ignored and out.Waiting, recomputing the assignment
// version only when a check was removed. out itself is not changed.
func withoutHostChecks(out Output) Output {
	isHost := func(c CheckDef) bool { return agentproto.IsHostKind(c.Kind) }
	isHostItem := func(w WaitingItem) bool { return agentproto.IsHostKind(w.Kind) }
	removed := slices.ContainsFunc(out.Checks, isHost)
	out.Checks = slices.DeleteFunc(slices.Clone(out.Checks), isHost)
	out.Ignored = slices.DeleteFunc(slices.Clone(out.Ignored), isHostItem)
	out.Waiting = slices.DeleteFunc(slices.Clone(out.Waiting), isHostItem)
	why := make(map[string]Why, len(out.Why))
	for k, w := range out.Why {
		if !hostKey(k) {
			why[k] = w
		}
	}
	out.Why = why
	specs := slices.DeleteFunc(slices.Clone(out.Assignment.Checks), func(s agentproto.CheckSpec) bool {
		return agentproto.IsHostKind(s.Kind)
	})
	if specs == nil {
		specs = []agentproto.CheckSpec{}
	}
	out.Assignment.Checks = specs
	if removed {
		out.Assignment.Version = out.Assignment.ComputeVersion()
	}
	return out
}

// hasHostKindItem reports whether items holds an item of a host kind.
func hasHostKindItem(items []agentproto.InventoryItem) bool {
	return slices.ContainsFunc(items, func(it agentproto.InventoryItem) bool {
		return agentproto.IsHostKind(it.Kind)
	})
}

// hostSpec is the protocol form of effective host thresholds.
func hostSpec(t config.HostThresholds) *agentproto.HostSpec {
	return &agentproto.HostSpec{WarnPct: t.WarnPct, CritPct: t.CritPct, WindowS: int(t.Window / time.Second),
		PressureWarnPct: t.PressureWarnPct}
}

// maxHostSeconds bounds a host measurement's window and covered seconds.
const maxHostSeconds = 86400

// sanitizeHost returns a copy of h for a result of check kind, or nil when h
// is nil or h.Kind != kind. Source and Device are cut to 32 and 64 bytes; a Pct,
// PressurePct or OOMKills outside its range (0..100, 0..100, >= 0) becomes nil;
// WindowS and CoveredS are clamped to 0..86400; CPUs that are not finite or
// are outside 0..65536 become 0; UsedBytes and TotalBytes both become 0 when
// UsedBytes > 2*TotalBytes.
func sanitizeHost(kind string, h *check.HostInfo) *check.HostInfo {
	if h == nil || h.Kind != kind || !agentproto.IsHostKind(kind) {
		return nil
	}
	out := *h
	out.Source = truncate(out.Source, 32)
	out.Device = truncate(out.Device, 64)
	inRange := func(p *int, lo, hi int) *int {
		if p == nil || *p < lo || *p > hi {
			return nil
		}
		return new(*p)
	}
	out.Pct = inRange(h.Pct, 0, 100)
	out.PressurePct = inRange(h.PressurePct, 0, 100)
	out.OOMKills = inRange(h.OOMKills, 0, math.MaxInt)
	out.WindowS = min(max(out.WindowS, 0), maxHostSeconds)
	out.CoveredS = min(max(out.CoveredS, 0), maxHostSeconds)
	if math.IsNaN(out.CPUs) || out.CPUs < 0 || out.CPUs > 65536 {
		out.CPUs = 0
	}
	// UsedBytes > 2*TotalBytes, without overflowing.
	if out.UsedBytes > out.TotalBytes && out.UsedBytes-out.TotalBytes > out.TotalBytes {
		out.UsedBytes, out.TotalBytes = 0, 0
	}
	return &out
}

// hostAskEvery is how long askHost waits before asking an agent for its
// inventory again when the previous ask brought none (a lost response).
const hostAskEvery = 10 * time.Minute

// askHost reports whether to ask agent id for its inventory now (Judgment
// call x): false once this process stored the agent's inventory
// (markHostAsked), otherwise true when it never asked or last asked
// hostAskEvery or longer ago, recording now as the new ask time. An agent
// upgraded before central is so asked once by the upgraded central, and
// again if that response was lost.
func (m *Manager) askHost(id string) bool {
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.hostStored[id] {
		return false
	}
	if last, ok := m.hostAskedAt[id]; ok && now.Sub(last) < hostAskEvery {
		return false
	}
	m.hostAskedAt[id] = now
	return true
}

// hostItemsDropped reports, at most every hostAskEvery per agent in this
// process, that agent a's stored inventory may have lost host items to an
// older central (Judgment call x): an agent upgraded before central sent its
// cpu, memory and io items to a central that dropped them but stored the
// hash of what was sent, so the hash alone never asks for them again. That
// shows as a stored hash that is not the hash of the stored items. An
// inventory this process stored never counts (markHostAsked).
func (m *Manager) hostItemsDropped(a store.Agent) bool {
	return supportsHostChecks(a.Version) && !hasHostKindItem(a.Inventory) &&
		a.InventoryHash != agentproto.InventoryHash(a.Inventory) && m.askHost(a.ID)
}

// markHostAsked records that this process stored agent id's inventory, so
// askHost never asks for it.
func (m *Manager) markHostAsked(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.hostStored[id] = true
	delete(m.hostAskedAt, id)
}

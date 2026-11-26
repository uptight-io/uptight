package agents

import (
	"slices"
	"strings"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/kinds"
)

// The version gate: central never assigns a check whose kind needs a newer
// agent (kinds.Kind.MinAgent). An older agent would never run it, so the
// check would sit silent until it read "no data"; instead it is not made at
// all, and pages show the kind as needing a newer agent (Output.Gated,
// NeedsAgent), and central logs it once per agent.

// HostSince is the first uptight-agent release that runs cpu, memory and
// io checks, for messages and docs tests. It must equal the release
// VERSION (0.6.0).
const HostSince = kinds.HostSince

// kindSupported reports whether an agent of version runs checks of kind:
// the kind has no MinAgent, or version is that or newer. A version that
// does not start with a number (a "dev" build, or none) counts as current.
// Kinds the registry does not know (such as probe) have their own gates.
func kindSupported(version, kind string) bool {
	min := kinds.MinAgent(kind)
	if min == "" {
		return true
	}
	v, ok := parseVersion(version)
	if !ok {
		return true
	}
	m, _ := parseVersion(min)
	return slices.Compare(v[:], m[:]) >= 0
}

// NeedsAgent is the agent release kind needs when an agent of version is
// older than that, else "": what a page shows as "needs agent ≥ X".
func NeedsAgent(version, kind string) string {
	if kindSupported(version, kind) {
		return ""
	}
	return kinds.MinAgent(kind)
}

// supportsHostChecks reports whether an agent of version runs cpu, memory
// and io checks.
func supportsHostChecks(version string) bool { return kindSupported(version, "cpu") }

// gateKinds removes from out what an agent of version cannot run: the
// checks and assignment specs of kinds that need a newer agent, their keys
// from out.Why, and their items from out.Ignored, out.Waiting, out.Java and
// out.Items, recomputing the assignment version only when a check was
// removed, and recording each gated kind in out.Gated. out is returned as
// is when nothing is gated; otherwise out itself is not changed. An agent check of a gated kind, and an
// upgraded-then-downgraded agent's kept items, are so retired instead of
// left silent.
func gateKinds(version string, out Output) Output {
	kinds := map[string]string{}
	gated := func(kind string) bool {
		if kindSupported(version, kind) {
			return false
		}
		kinds[kind] = NeedsAgent(version, kind)
		return true
	}
	if !gatesAny(out, gated) {
		return out
	}
	isGated := func(c CheckDef) bool { return gated(c.Kind) }
	isGatedItem := func(w WaitingItem) bool { return gated(w.Kind) }
	removed := slices.ContainsFunc(out.Checks, isGated)
	out.Checks = slices.DeleteFunc(slices.Clone(out.Checks), isGated)
	out.Ignored = slices.DeleteFunc(slices.Clone(out.Ignored), isGatedItem)
	out.Waiting = slices.DeleteFunc(slices.Clone(out.Waiting), isGatedItem)
	out.Java = slices.DeleteFunc(slices.Clone(out.Java), isGatedItem)
	if out.Items != nil {
		items := map[string][]agentproto.InventoryItem{}
		for kind, l := range out.Items {
			if !gated(kind) {
				items[kind] = l
			}
		}
		out.Items = items
	}
	why := make(map[string]Why, len(out.Why))
	for k, w := range out.Why {
		if kind, _, _ := strings.Cut(k, "|"); !gated(kind) {
			why[k] = w
		}
	}
	out.Why = why
	specs := slices.DeleteFunc(slices.Clone(out.Assignment.Checks), func(s agentproto.CheckSpec) bool {
		return gated(s.Kind)
	})
	if specs == nil {
		specs = []agentproto.CheckSpec{}
	}
	out.Assignment.Checks = specs
	if removed {
		out.Assignment.Version = out.Assignment.ComputeVersion()
	}
	out.Gated = kinds
	return out
}

// gatesAny reports whether gated holds for the kind of anything in out. It
// asks gated of every kind in out (which records them).
func gatesAny(out Output, gated func(string) bool) bool {
	hit := false
	for _, c := range out.Checks {
		hit = gated(c.Kind) || hit
	}
	for _, s := range out.Assignment.Checks {
		hit = gated(s.Kind) || hit
	}
	for k := range out.Why {
		kind, _, _ := strings.Cut(k, "|")
		hit = gated(kind) || hit
	}
	for kind := range out.Items {
		hit = gated(kind) || hit
	}
	for _, l := range [][]WaitingItem{out.Ignored, out.Waiting, out.Java} {
		for _, w := range l {
			hit = gated(w.Kind) || hit
		}
	}
	return hit
}

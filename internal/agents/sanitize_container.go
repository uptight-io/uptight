package agents

import (
	"math"
	"slices"
	"sort"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/imageref"
)

// Central's limits on what an agent reports of containers: the agent keeps
// the same ones, so they cut only what a faulty or hostile agent sends.
const (
	// maxHealthOutput bounds ContainerInfo.HealthOutput, in bytes.
	maxHealthOutput = 200
	// maxContainerID bounds a replica's ID: the short ID's 12 hex digits.
	maxContainerID = 12
	// maxRunsWindowS bounds ContainerInfo.RunsWindowS.
	maxRunsWindowS = 86400
)

// containerField cuts a container text field to agentproto.MaxContainerField.
func containerField(s string) string { return truncate(s, agentproto.MaxContainerField) }

// containerImage strips any userinfo from an image reference and cuts it.
func containerImage(s string) string { return containerField(imageref.StripUserinfo(s)) }

// oneOf returns s when it is one of the allowed values, else "".
func oneOf(s string, allowed ...string) string {
	if slices.Contains(allowed, s) {
		return s
	}
	return ""
}

// sanitizeContainerItem cuts a container or container-runtime item's
// payload to central's limits (KindHooks.SanitizeItem), on a copy: at most
// agentproto.MaxContainerReplicas replicas, every text field at most
// agentproto.MaxContainerField bytes, image userinfo stripped, Watch and
// each replica's RestartPolicy one of their values ("" otherwise), and the
// fields of the other container kind cleared. An item without a payload is
// kept as it is: its verdict is the default one.
func sanitizeContainerItem(it *agentproto.InventoryItem) string {
	if it.Container == nil {
		return ""
	}
	c := *it.Container
	c.Runtime = containerField(c.Runtime)
	if it.Kind == agentproto.ContainerRuntimeKind {
		c.Image, c.Project, c.Service, c.Watch, c.Replicas = "", "", "", "", nil
		c.Version, c.APIVersion, c.Socket = containerField(c.Version), containerField(c.APIVersion), containerField(c.Socket)
		it.Container = &c
		return ""
	}
	c.Version, c.APIVersion, c.Socket = "", "", ""
	c.Image = containerImage(c.Image)
	c.Project, c.Service = containerField(c.Project), containerField(c.Service)
	c.Watch = oneOf(c.Watch, "true", "false")
	if len(c.Replicas) > 0 {
		reps := slices.Clone(c.Replicas[:min(len(c.Replicas), agentproto.MaxContainerReplicas)])
		for i := range reps {
			r := &reps[i]
			r.Name = containerField(r.Name)
			r.RestartPolicy = oneOf(r.RestartPolicy, agentproto.RestartNo, agentproto.RestartAlways,
				agentproto.RestartUnlessStopped, agentproto.RestartOnFailure)
		}
		c.Replicas = reps
	} else {
		c.Replicas = nil
	}
	it.Container = &c
	return ""
}

// sanitizeContainerInfo returns a copy of a result's container detail for a
// check of kind, cut to central's limits, or nil when ci is nil or of
// another kind. Counts are clamped to their ranges, a percentage outside
// 0..100 is dropped, health is one of Docker's values ("" otherwise), and
// the fields of the other container kind are cleared.
func sanitizeContainerInfo(kind string, ci *check.ContainerInfo) *check.ContainerInfo {
	if ci == nil || ci.Kind != kind {
		return nil
	}
	out := *ci
	out.Runtime = containerField(out.Runtime)
	if kind == agentproto.ContainerRuntimeKind {
		out = check.ContainerInfo{Kind: kind, Runtime: out.Runtime, Version: containerField(ci.Version),
			APIVersion: containerField(ci.APIVersion), Socket: containerField(ci.Socket)}
		return &out
	}
	out.Version, out.APIVersion, out.Socket = "", "", ""
	out.Image = containerImage(out.Image)
	out.ImageVersion, out.ImageRevision = containerField(out.ImageVersion), containerField(out.ImageRevision)
	out.Project, out.Service = containerField(out.Project), containerField(out.Service)
	out.Health = oneOf(out.Health, "healthy", "unhealthy", "starting")
	out.HealthOutput = truncate(out.HealthOutput, maxHealthOutput)
	out.Recreated = containerField(out.Recreated)
	out.Total = max(out.Total, 0)
	out.Running = min(max(out.Running, 0), out.Total)
	out.Runs = max(out.Runs, 0)
	out.RunsWindowS = min(max(out.RunsWindowS, 0), maxRunsWindowS)
	out.CPUPct, out.MemPct = pctOrNil(ci.CPUPct), pctOrNil(ci.MemPct)
	if out.MemPct == nil {
		out.MemOfHost = false
	}
	if len(ci.Replicas) > 0 {
		reps := slices.Clone(ci.Replicas[:min(len(ci.Replicas), agentproto.MaxContainerReplicas)])
		for i := range reps {
			r := &reps[i]
			r.Name, r.ID, r.Image = containerField(r.Name), truncate(r.ID, maxContainerID), containerImage(r.Image)
			r.State, r.Health = containerField(r.State), oneOf(r.Health, "healthy", "unhealthy", "starting")
			r.RestartCount = max(r.RestartCount, 0)
			if r.ExitCode != nil {
				r.ExitCode = new(*r.ExitCode)
			}
			if r.StartedAt != nil {
				r.StartedAt = new(*r.StartedAt)
			}
			if r.FinishedAt != nil {
				r.FinishedAt = new(*r.FinishedAt)
			}
		}
		out.Replicas = reps
	} else {
		out.Replicas = nil
	}
	return &out
}

// pctOrNil copies a percentage in 0..100; nil otherwise.
func pctOrNil(p *int) *int {
	if p == nil || *p < 0 || *p > 100 {
		return nil
	}
	return new(*p)
}

// sanitizeBuiltinCounts returns the builtin counts of a push cut to
// central's limits: at most agentproto.MaxBuiltinCounts keys (the first by
// name), each at most agentproto.MaxBuiltinCountKey bytes of printable
// text, with a count above 0 (capped at math.MaxInt32). nil when none is
// left.
func sanitizeBuiltinCounts(in map[string]int) map[string]int {
	keys := make([]string, 0, len(in))
	for k, n := range in {
		if k != "" && len(k) <= agentproto.MaxBuiltinCountKey && n > 0 && check.CleanText(k) == k && printable(k) {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return nil
	}
	sort.Strings(keys)
	out := make(map[string]int, min(len(keys), agentproto.MaxBuiltinCounts))
	for _, k := range keys[:min(len(keys), agentproto.MaxBuiltinCounts)] {
		out[k] = min(in[k], math.MaxInt32)
	}
	return out
}

// printable reports whether s has no space or control character.
func printable(s string) bool {
	for _, r := range s {
		if r <= ' ' || r == 0x7f {
			return false
		}
	}
	return true
}

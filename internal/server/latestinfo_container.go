package server

import (
	"slices"

	"uptight.io/uptight/internal/check"
)

// Containers keep their latest detail (check.ContainerInfo) in the
// engine's latest-detail cache: GET /api/v1/inventory/containers and the
// check page read a container's replicas, health and restarts from it, up
// results included. Like every entry of the cache it is blank after a
// restart or a failover until the check's next result.

func init() {
	registerLatestInfo(func(r check.Result) any {
		if r.Container == nil {
			return nil
		}
		return *cleanContainerInfo(r.Container, func(s string) string { return s })
	})
}

// cleanContainerInfo returns a deep copy of a result's container detail
// with every text field passed through clean (storeResult's scrub and
// CleanText); nil stays nil. The agent scrubbed every text field of the
// detail, the health output included, of every secret value it knows (its
// secrets file and UPTIGHT_SECRET_* variables) before sending it; this
// scrubs central's own secrets.
func cleanContainerInfo(ci *check.ContainerInfo, clean func(string) string) *check.ContainerInfo {
	if ci == nil {
		return nil
	}
	out := *ci
	for _, f := range []*string{&out.Kind, &out.Runtime, &out.Image, &out.ImageVersion, &out.ImageRevision,
		&out.Project, &out.Service, &out.Health, &out.HealthOutput, &out.Recreated, &out.Version,
		&out.APIVersion, &out.Socket} {
		*f = clean(*f)
	}
	cp := func(p *int) *int {
		if p == nil {
			return nil
		}
		return new(*p)
	}
	out.CPUPct, out.MemPct = cp(ci.CPUPct), cp(ci.MemPct)
	out.Replicas = slices.Clone(ci.Replicas)
	for i := range out.Replicas {
		r := &out.Replicas[i]
		r.Name, r.ID, r.Image, r.State, r.Health = clean(r.Name), clean(r.ID), clean(r.Image), clean(r.State), clean(r.Health)
		r.ExitCode = cp(r.ExitCode)
		if r.StartedAt != nil {
			r.StartedAt = new(*r.StartedAt)
		}
		if r.FinishedAt != nil {
			r.FinishedAt = new(*r.FinishedAt)
		}
	}
	return &out
}

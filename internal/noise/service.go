package noise

import (
	"slices"

	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
)

// ServiceMemberStatus is the current status of one service check used for
// service health roll-ups.
type ServiceMemberStatus struct {
	Check  string
	Status check.Status
}

// ServiceRollupResult summarizes a service's rolled-up status ("up",
// "degraded", "down", or "unknown") and up/total check counts.
type ServiceRollupResult struct {
	Status    string
	Up, Total int
}

// RollupService computes the status of a service from its members' statuses,
// respecting critical_members and min_up. Warning and unknown members count as
// not up, not down; a service whose members are all unknown is unknown.
func RollupService(minUp int, criticalMembers []string, members []ServiceMemberStatus) ServiceRollupResult {
	out := ServiceRollupResult{Total: len(members)}
	down, unknown, criticalDown := 0, 0, false
	for _, m := range members {
		switch m.Status {
		case check.StatusUp:
			out.Up++
		case check.StatusUnknown:
			unknown++
		case check.StatusDown:
			down++
			if slices.ContainsFunc(criticalMembers, func(p string) bool { return config.NameMatches(p, m.Check) }) {
				criticalDown = true
			}
		}
	}
	allUp := out.Up == out.Total
	switch {
	case out.Total == 0, unknown == out.Total:
		out.Status = "unknown"
	case criticalDown:
		out.Status = "down"
	case minUp > 0 && out.Up < minUp:
		out.Status = "down"
	case minUp > 0:
		out.Status = "degraded"
		if allUp {
			out.Status = "up"
		}
	case allUp:
		out.Status = "up"
	case down == out.Total:
		out.Status = "down"
	default:
		out.Status = "degraded"
	}
	return out
}

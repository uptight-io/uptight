package agents

import (
	"path"
	"slices"
	"strings"

	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/config"
)

// Services is the compiled service membership of a config. A nil *Services
// behaves like one with no services.
type Services struct {
	list   []config.Service // sorted by Name
	byName map[string]config.Service
}

// CompileServices compiles svcs for membership lookups and roll-ups.
func CompileServices(svcs []config.Service) *Services {
	s := &Services{list: slices.Clone(svcs), byName: make(map[string]config.Service, len(svcs))}
	slices.SortFunc(s.list, func(a, b config.Service) int { return strings.Compare(a.Name, b.Name) })
	for _, svc := range s.list {
		s.byName[svc.Name] = svc
	}
	return s
}

// nameMatches reports whether name equals pattern or matches it as a glob.
func nameMatches(pattern, name string) bool {
	if pattern == name {
		return true
	}
	ok, err := path.Match(pattern, name)
	return err == nil && ok
}

func serviceMatchesCheck(m config.ServiceMatch, c config.Check) bool {
	if len(m.Type) > 0 && !slices.Contains(m.Type, c.Type) {
		return false
	}
	if len(m.Check) > 0 && !globAny(m.Check, c.Name) {
		return false
	}
	for k, want := range m.Tags {
		v, ok := c.Tags[k]
		if !ok || !slices.Contains(want, v) {
			return false
		}
	}
	return true
}

// isMember reports whether c belongs to svc. A vulnerability alert check
// never does: those are per (CVE, env) and would make every status page
// show the fleet's CVEs.
func isMember(svc config.Service, c config.Check) bool {
	if c.Type == config.VulnerabilityCheckType {
		return false
	}
	if slices.Contains(c.Services, svc.Name) {
		return true
	}
	if slices.ContainsFunc(svc.Members.Checks, func(p string) bool { return nameMatches(p, c.Name) }) {
		return true
	}
	return slices.ContainsFunc(svc.Members.Match, func(m config.ServiceMatch) bool { return serviceMatchesCheck(m, c) })
}

// Of returns the sorted names of the services c belongs to.
func (s *Services) Of(c config.Check) []string {
	if s == nil {
		return nil
	}
	var out []string
	for _, svc := range s.list {
		if isMember(svc, c) {
			out = append(out, svc.Name)
		}
	}
	return out
}

// MemberStatus is the current status of one service member.
type MemberStatus struct {
	Check  string
	Status check.Status
}

// ServiceStatus is the rolled-up status of one service.
type ServiceStatus struct {
	Name, Display string
	Status        string // up|degraded|down|unknown
	Up, Total     int
	Members       []MemberStatus
}

// Rollup computes the status of service name from its members' statuses.
// Warning and unknown members count as not up, but not as down. A service
// whose members are all unknown is unknown.
func (s *Services) Rollup(name string, members []MemberStatus) ServiceStatus {
	var svc config.Service
	if s != nil {
		svc = s.byName[name]
	}
	out := ServiceStatus{Name: name, Display: svc.Display, Total: len(members), Members: members}
	down, unknown, criticalDown := 0, 0, false
	for _, m := range members {
		switch m.Status {
		case check.StatusUp:
			out.Up++
		case check.StatusUnknown:
			unknown++
		case check.StatusDown:
			down++
			if slices.ContainsFunc(svc.CriticalMembers, func(p string) bool { return nameMatches(p, m.Check) }) {
				criticalDown = true
			}
		}
	}
	allUp := out.Up == out.Total
	switch {
	case out.Total == 0, unknown == out.Total:
		out.Status = "unknown" // nothing is known about any member
	case criticalDown:
		out.Status = "down"
	case svc.MinUp > 0 && out.Up < svc.MinUp:
		out.Status = "down"
	case svc.MinUp > 0:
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

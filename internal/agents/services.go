package agents

import (
	"slices"
	"strings"

	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/noise"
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

// ByName returns the service config named name, if present.
func (s *Services) ByName(name string) (config.Service, bool) {
	if s == nil {
		return config.Service{}, false
	}
	svc, ok := s.byName[name]
	return svc, ok
}

// GroupingService returns the first service (sorted by name) that has
// group_alerts enabled and includes c as a member.
func (s *Services) GroupingService(c config.Check) (config.Service, bool) {
	if s == nil {
		return config.Service{}, false
	}
	for _, svc := range s.list {
		if svc.GroupAlerts && svc.HasMember(c) {
			return svc, true
		}
	}
	return config.Service{}, false
}

// Of returns the sorted names of the services c belongs to.
func (s *Services) Of(c config.Check) []string {
	if s == nil {
		return nil
	}
	var out []string
	for _, svc := range s.list {
		if svc.HasMember(c) {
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
	ms := make([]noise.ServiceMemberStatus, len(members))
	for i, m := range members {
		ms[i] = noise.ServiceMemberStatus{Check: m.Check, Status: m.Status}
	}
	roll := noise.RollupService(svc.MinUp, svc.CriticalMembers, ms)
	return ServiceStatus{
		Name:    name,
		Display: svc.Display,
		Status:  roll.Status,
		Up:      roll.Up,
		Total:   roll.Total,
		Members: members,
	}
}

package server

import (
	"slices"
	"strings"
	"time"

	"uptight.io/uptight/internal/agents"
	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/eval"
	"uptight.io/uptight/internal/forecast"
	"uptight.io/uptight/internal/store"
)

// LiveCheck is one live check: a config check (git, ui or the synthetic
// uptight-config) or an agent check from the Registry.
type LiveCheck struct {
	Name     string
	ID       int64
	Check    config.Check
	Settings config.Settings
	// Owner is git|ui|agent|internal|central|source.
	Owner string
	// Source is config|discovered|agent_check|heartbeat|internal|vulnerability|data_source.
	Source string
	// AgentID and Host are "" for config checks.
	AgentID, Host string
	// Kind and Identity name a discovered check's inventory item, or a data
	// source check's kind and target; both are "" for every other source.
	Kind, Identity string
	File           string
	// Services are the services the check belongs to, never nil.
	Services []string
}

// liveChecksCache is the liveChecks result of one (Runtime, Registry,
// central set) triple.
type liveChecksCache struct {
	rt      *Runtime
	reg     *agents.Registry
	central *vulnCheckSet
	sources *sourceCheckSet
	checks  []LiveCheck
}

// liveChecks returns every live check: the config checks (uptight-config
// included) sorted by name, then the Registry checks the config does not
// define, sorted by name, then the central vulnerability alert checks
// neither defines, sorted by name. The result is cached for the live
// (Runtime, Registry, central set) triple and is shared: callers must not
// modify it.
func (s *Server) liveChecks() []LiveCheck {
	rt, reg, central, sources := s.runtime(), s.manager.Registry(), s.vulnChecks.Load(), s.sourceChecks.Load()
	if c := s.live.Load(); c != nil && c.rt == rt && c.reg == reg && c.central == central && c.sources == sources {
		return c.checks
	}
	out := buildLiveChecks(rt, reg, central, sources)
	s.live.Store(&liveChecksCache{rt: rt, reg: reg, central: central, sources: sources, checks: out})
	return out
}

// buildLiveChecks computes liveChecks for rt (nil: no config checks), reg
// and the central set.
func buildLiveChecks(rt *Runtime, reg *agents.Registry, central *vulnCheckSet, sources *sourceCheckSet) []LiveCheck {
	var out []LiveCheck
	var svcs *agents.Services
	if rt != nil {
		svcs = rt.Services
		names := make([]string, 0, len(rt.Checks))
		for name := range rt.Checks {
			names = append(names, name)
		}
		slices.Sort(names)
		out = make([]LiveCheck, 0, len(names))
		for _, name := range names {
			c := rt.Checks[name]
			lc := LiveCheck{Name: name, ID: rt.CheckIDs[name], Check: c, Settings: rt.Settings[name],
				Owner: "git", Source: "config", File: c.File}
			switch {
			case name == configCheck:
				lc.Owner, lc.Source, lc.File = "internal", "internal", ""
			case c.File == config.UIFile:
				lc.Owner = "ui"
			}
			out = append(out, lc)
		}
	}
	for _, name := range reg.Names() { // sorted
		if rt != nil {
			if _, ok := rt.Checks[name]; ok {
				continue // the engine's lookup prefers the config check
			}
		}
		ci, _ := reg.Get(name)
		lc := LiveCheck{Name: name, ID: ci.ID, Check: ci.Check, Settings: ci.Settings,
			Owner: "agent", Source: ci.Source, AgentID: ci.AgentID, Host: ci.Check.Tags["host"]}
		if ci.Source == "discovered" {
			lc.Kind, lc.Identity = ci.Kind, ci.Identity
		}
		out = append(out, lc)
	}
	for _, name := range central.Names() { // sorted
		if rt != nil {
			if _, ok := rt.Checks[name]; ok {
				continue
			}
		}
		if _, ok := reg.Get(name); ok {
			continue
		}
		vc, _ := central.Get(name)
		out = append(out, LiveCheck{Name: name, ID: vc.ID, Check: vc.Check, Settings: vc.Settings,
			Owner: vulnOwner, Source: vulnSource})
	}
	// The data source checks last: the engine's lookup prefers every other
	// owner's check of the same name.
	for _, name := range sources.Names() { // sorted
		if rt != nil {
			if _, ok := rt.Checks[name]; ok {
				continue
			}
		}
		if _, ok := reg.Get(name); ok {
			continue
		}
		if _, ok := central.Get(name); ok {
			continue
		}
		sc, _ := sources.Get(name)
		out = append(out, LiveCheck{Name: name, ID: sc.ID, Check: sc.Check, Settings: sc.Settings,
			Owner: sourceOwner, Source: sourceCheckSource, Host: sc.Host, Kind: sc.Kind, Identity: sc.Target})
	}
	for i := range out {
		out[i].Services = svcs.Of(out[i].Check)
		if out[i].Services == nil {
			out[i].Services = []string{}
		}
	}
	return out
}

// effectiveStatus is the status shown for lc: unknown while its agent is
// silent, except for the heartbeat, whose own state says the agent is down.
func effectiveStatus(lc LiveCheck, st eval.State, silent map[string]bool) check.Status {
	if silenced(lc, silent) {
		return check.StatusUnknown
	}
	return st.Status
}

// silenced reports whether lc's status is unknown because its agent is
// silent.
func silenced(lc LiveCheck, silent map[string]bool) bool {
	return lc.AgentID != "" && silent[lc.AgentID] && lc.Source != "heartbeat"
}

// checkRow is lc's CheckStatus from its engine snapshot. Muted, Acked, Held
// and History24h are left for the caller.
func checkRow(lc LiveCheck, snap Snapshot, silent map[string]bool) CheckStatus {
	tags := lc.Check.Tags
	if tags == nil {
		tags = map[string]string{}
	}
	status := effectiveStatus(lc, snap.State, silent)
	cs := CheckStatus{
		Name: lc.Name, Type: lc.Check.Type, Env: lc.Check.Env, Severity: lc.Check.Severity,
		Status: status, StatusLabel: alert.LevelLabel(lc.Check.Type, status), Message: snap.State.LastMessage,
		ID: lc.ID, Owner: lc.Owner, Source: lc.Source, AgentID: lc.AgentID, Host: lc.Host, File: lc.File,
		Tags: tags, Services: lc.Services, IntervalMS: lc.Settings.Interval.Milliseconds(),
		Flapping: !snap.State.FlappingSince.IsZero(), Intermittent: snap.Intermittent,
	}
	if !snap.State.Since.IsZero() {
		since := snap.State.Since
		cs.Since = &since
	}
	// An open INTERMITTENT warning shows as warning on a check that is up
	// or has never confirmed a status (not on a silent agent's check). The
	// services rollups keep the confirmed status (Judgment call h).
	if snap.Intermittent && !silenced(lc, silent) && (status == check.StatusUp ||
		(status == check.StatusUnknown && snap.State.Since.IsZero())) {
		cs.Status, cs.StatusLabel = check.StatusWarning, alert.LevelLabel(lc.Check.Type, check.StatusWarning)
		cs.Message = snap.OpenMessage
		opened := snap.OpenedAt
		cs.Since = &opened
	}
	if !snap.State.LastResultAt.IsZero() {
		at := snap.State.LastResultAt
		cs.LastResultAt = &at
	}
	if snap.OpenID != 0 {
		id := snap.OpenID
		cs.OpenIncidentID = &id
	}
	return cs
}

// liveRows returns the live checks and, in the same order, their rows at
// now: the effective status (silent maps agent ids to silence), muted from
// the live mute set and maintenance windows, and acked and held from open, the open incidents by
// check name.
func (s *Server) liveRows(silent map[string]bool, open map[string]store.Incident, now time.Time) ([]LiveCheck, []CheckStatus) {
	lcs := s.liveChecks()
	snaps := s.engine.SnapshotAll()
	rows := make([]CheckStatus, len(lcs))
	for i, lc := range lcs {
		r := checkRow(lc, snaps[lc.Name], silent)
		r.Muted = s.muted(lc.Name, lc.Check, lc.Services, now)
		if inc, ok := open[lc.Name]; ok {
			r.Acked, r.Held = inc.AckedAt != nil, inc.HeldEvent != ""
		}
		r.RunFrom = s.runFromHint(lc)
		if isDiskCheck(lc) {
			if fc, ok := s.engine.DiskForecast(lc.Name); ok && fc.State == forecast.Filling {
				r.DiskForecast = fc.Summary
			}
		}
		rows[i] = r
	}
	return lcs, rows
}

// serviceMembers maps every service to the effective statuses of its live
// members, sorted by check name.
func serviceMembers(lcs []LiveCheck, snaps map[string]Snapshot, silent map[string]bool) map[string][]agents.MemberStatus {
	members := map[string][]agents.MemberStatus{}
	for _, lc := range lcs {
		st := effectiveStatus(lc, snaps[lc.Name].State, silent)
		for _, svc := range lc.Services {
			members[svc] = append(members[svc], agents.MemberStatus{Check: lc.Name, Status: st})
		}
	}
	for _, ms := range members {
		slices.SortFunc(ms, func(a, b agents.MemberStatus) int { return strings.Compare(a.Check, b.Check) })
	}
	return members
}

// containsFold reports whether s contains the lower-cased substring lq.
func containsFold(s, lq string) bool {
	return strings.Contains(strings.ToLower(s), lq)
}

// runFromHint is lc's RunFromHint: the names of its locations, nil for a
// check without run_from.
func (s *Server) runFromHint(lc LiveCheck) *RunFromHint {
	if lc.AgentID != "" || lc.Check.RunFrom == nil {
		return nil
	}
	h := &RunFromHint{Locations: []string{}}
	set, ok, ready := s.probeLocs(lc.Name)
	if !ok || !ready {
		if lc.Check.RunFrom.Central {
			h.Locations = append(h.Locations, agents.CentralLocation)
		}
		return h
	}
	for _, l := range withCentral(set.Locations, lc.Check) {
		h.Locations = append(h.Locations, l.Name)
	}
	return h
}

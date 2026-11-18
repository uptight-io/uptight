package agents

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"time"

	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/config"
	"github.com/brandonmc21/uptight/internal/store"
)

// probeSince is the first uptight-agent release that runs probe specs. It
// must equal the release VERSION this feature ships in (0.5.0).
const probeSince = "0.5.0"

// ProbeSince is the first uptight-agent release that runs run_from probes.
const ProbeSince = probeSince

// probeKind is the CheckSpec Kind of a probe spec.
const probeKind = "probe"

// supportsProbes reports whether an agent of version runs probe specs. A
// version that does not start with a number (a "dev" build, or none) counts
// as current.
func supportsProbes(version string) bool {
	v, ok := parseVersion(version)
	if !ok {
		return true
	}
	since, _ := parseVersion(probeSince)
	return slices.Compare(v[:], since[:]) >= 0
}

// MaxProbeAgents caps the agent locations of one run_from check.
const MaxProbeAgents = 10

// CentralLocation is the key and name of the central location.
const CentralLocation = "central"

// manyProbes is the number of probe specs above which one agent's load is
// logged (once per change of the count).
const manyProbes = 100

// maxProbeCerts and maxCertHost bound the certificates kept from a probe
// result.
const (
	maxProbeCerts = 20
	maxCertHost   = 253
)

// Location is one place a run_from check runs from.
type Location struct {
	Key     string // agent id, or CentralLocation
	Name    string // display host ("central (agent)" for an agent named central), or "central"
	AgentID string // "" for central
	Version string // the agent's reported version; "" for central
	TooOld  bool   // the agent is older than probeSince and is never sent the spec
}

// LocationSet is a run_from check's locations.
type LocationSet struct {
	Locations []Location // the agents sorted by Name then Key, at most MaxProbeAgents, then central
	Matched   int        // the agents run_from.agents matched before the cap
	Quorum    int        // Quorum(run_from.quorum, len(Locations))
}

// ProbeCandidate is one live agent as location selection sees it.
type ProbeCandidate struct {
	ID, Host, Version string
	Tags              map[string]string // the agent's effective tags (Output.Tags)
}

// locName is the location name of an agent with display host host: an
// agent named like the central location is told apart from it.
func locName(host string) string {
	if host == CentralLocation {
		return CentralLocation + " (agent)"
	}
	return host
}

// SelectLocations picks rf's locations among cands. An empty rf.Agents
// selects no agent (Judgment call m).
func SelectLocations(rf config.RunFrom, cands []ProbeCandidate) LocationSet {
	var locs []Location
	if !rf.Agents.IsEmpty() {
		for _, c := range cands {
			if rf.Agents.Matches(c.Host, c.Tags) {
				locs = append(locs, Location{Key: c.ID, Name: locName(c.Host), AgentID: c.ID, Version: c.Version,
					TooOld: !supportsProbes(c.Version)})
			}
		}
	}
	slices.SortFunc(locs, func(a, b Location) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Key, b.Key))
	})
	set := LocationSet{Matched: len(locs)}
	if len(locs) > MaxProbeAgents {
		locs = locs[:MaxProbeAgents]
	}
	if rf.Central {
		locs = append(locs, Location{Key: CentralLocation, Name: CentralLocation})
	}
	set.Locations = locs
	set.Quorum = Quorum(rf.Quorum, len(locs))
	return set
}

// Quorum is 0 for n == 0, min(*explicit, n) when set, else (n+1)/2.
func Quorum(explicit *int, n int) int {
	switch {
	case n <= 0:
		return 0
	case explicit != nil:
		return max(min(*explicit, n), 1)
	default:
		return (n + 1) / 2
	}
}

// ProbeSpecFor is the probe CheckSpec of the raw (un-interpolated) check c
// with central's effective settings st. The check JSON keeps only the type
// and target fields, so central-only fields (env, severity, tags, services,
// settings, extra_channels, cert, run_from) never reach an agent and editing
// them never changes an agent's assignment version. Latency expectations
// without their own max_ms carry st.MaxMS, so a probing agent applies
// central's effective value.
func ProbeSpecFor(c config.Check, st config.Settings) (agentproto.CheckSpec, error) {
	c = c.WithMaxMS(st.MaxMS)
	p := config.Check{
		Name: c.Name, Type: c.Type,
		URL: c.URL, Method: c.Method, Headers: c.Headers, BasicAuth: c.BasicAuth, Body: c.Body, Form: c.Form,
		JSON: c.JSON, Expect: c.Expect, FollowRedirects: c.FollowRedirects, MaxRedirects: c.MaxRedirects,
		InsecureSkipVerify: c.InsecureSkipVerify, Steps: c.Steps,
		Host: c.Host, Port: c.Port, ServerName: c.ServerName, Send: c.Send, ExpectBanner: c.ExpectBanner,
		Count: c.Count, Record: c.Record, Resolver: c.Resolver,
	}
	b, err := json.Marshal(p)
	if err != nil {
		return agentproto.CheckSpec{}, fmt.Errorf("check %s: encode probe: %w", c.Name, err)
	}
	return agentproto.CheckSpec{
		Name: c.Name, Kind: probeKind,
		IntervalMS: int(st.Interval.Milliseconds()), TimeoutMS: int(st.Timeout.Milliseconds()),
		Probe: &agentproto.ProbeSpec{Check: b, MaxRedirects: st.MaxRedirects, CertWarnDays: st.CertWarnDays},
	}, nil
}

// ProbeSink receives probe results; the Manager type-asserts its Sink.
type ProbeSink interface {
	HandleProbeResult(ctx context.Context, check string, loc Location, r check.Result)
	RecordProbeHistory(ctx context.Context, check string, loc Location, r check.Result)
}

// sanitizeCerts keeps at most maxProbeCerts certificates of a probe result,
// with their hosts cleaned and cut to maxCertHost bytes.
func sanitizeCerts(certs []check.CertInfo) []check.CertInfo {
	if len(certs) == 0 {
		return nil
	}
	out := slices.Clone(certs[:min(len(certs), maxProbeCerts)])
	for i := range out {
		out[i].Host = truncate(check.CleanText(out[i].Host), maxCertHost)
	}
	return out
}

// probeTable is the run_from locations and probe specs of one config,
// Registry and generation of the agents' Outputs. It is immutable.
type probeTable struct {
	cfg     *config.Config
	reg     *Registry
	gen     uint64
	sets    map[string]LocationSet            // run_from check name -> its locations
	byAgent map[string][]agentproto.CheckSpec // agent id -> its probe specs, sorted by name
}

// probeTable returns the probe table of cfg, rebuilding it when cfg, the
// Registry or an agent's (host, tags, version) changed since it was built.
// The caller must not hold mu.
func (m *Manager) probeTable(cfg *config.Config) *probeTable {
	reg := m.Registry()
	m.mu.Lock()
	gen := m.outGen
	m.mu.Unlock()
	if t := m.ptable.Load(); t != nil && t.cfg == cfg && t.reg == reg && t.gen == gen {
		return t
	}
	t := m.buildProbeTable(cfg, reg, gen)
	m.ptable.Store(t)
	return t
}

func (m *Manager) buildProbeTable(cfg *config.Config, reg *Registry, gen uint64) *probeTable {
	t := &probeTable{cfg: cfg, reg: reg, gen: gen, sets: map[string]LocationSet{},
		byAgent: map[string][]agentproto.CheckSpec{}}
	if cfg == nil {
		return t
	}
	var checks []config.Check
	for _, c := range cfg.Checks {
		if c.RunFrom != nil {
			checks = append(checks, c)
		}
	}

	// Candidates: agents with an Output and Registry entries (live agents;
	// revoked and retired ones have no entries).
	var cands []ProbeCandidate
	if len(checks) > 0 {
		m.mu.Lock()
		for id, out := range m.outputs {
			if len(reg.agent(id)) == 0 {
				continue
			}
			cands = append(cands, ProbeCandidate{ID: id, Host: out.Tags["host"], Version: out.Version, Tags: out.Tags})
		}
		m.mu.Unlock()
	}

	var capLogs [][]any
	for _, c := range checks {
		set := SelectLocations(*c.RunFrom, cands)
		t.sets[c.Name] = set
		m.mu.Lock()
		over := set.Matched > MaxProbeAgents
		log := over && m.capLogged[c.Name] != set.Matched
		if over {
			m.capLogged[c.Name] = set.Matched
		} else {
			delete(m.capLogged, c.Name)
		}
		m.mu.Unlock()
		if log {
			capLogs = append(capLogs, []any{"check", c.Name, "matched", set.Matched, "used", MaxProbeAgents})
		}

		var spec *agentproto.CheckSpec
		for _, l := range set.Locations {
			if l.AgentID == "" || l.TooOld {
				continue
			}
			if spec == nil {
				s, err := ProbeSpecFor(c, config.Effective(cfg.Defaults, c))
				if err != nil {
					slog.Error("build probe spec", "check", c.Name, "error", err)
					break
				}
				spec = &s
			}
			t.byAgent[l.AgentID] = append(t.byAgent[l.AgentID], *spec)
		}
	}
	for _, args := range capLogs {
		slog.Warn("run_from matches more agents than are used", args...)
	}

	for _, specs := range t.byAgent {
		slices.SortFunc(specs, func(a, b agentproto.CheckSpec) int { return cmp.Compare(a.Name, b.Name) })
	}
	m.mu.Lock()
	var many [][2]any
	for id := range m.manyLogged {
		if len(t.byAgent[id]) <= manyProbes {
			delete(m.manyLogged, id)
		}
	}
	for id, specs := range t.byAgent {
		if n := len(specs); n > manyProbes && m.manyLogged[id] != n {
			m.manyLogged[id] = n
			many = append(many, [2]any{id, n})
		}
	}
	m.mu.Unlock()
	for _, a := range many {
		slog.Warn("agent runs many probes", "agent", a[0], "probes", a[1])
	}
	return t
}

// ProbeLocations returns the locations of the run_from check named check.
// ready is m.Ready(); when it is false, set is empty and ok false. ok is
// false when the live config has no such check or it has no run_from.
func (m *Manager) ProbeLocations(check string) (set LocationSet, ok, ready bool) {
	if !m.Ready() {
		return LocationSet{}, false, false
	}
	cfg := m.cfg()
	if cfg == nil || !hasRunFrom(cfg, check) {
		return LocationSet{}, false, true
	}
	set, ok = m.probeTable(cfg).sets[check]
	set.Locations = slices.Clone(set.Locations)
	return set, ok, true
}

// probeCandidacyChanged reports whether agent id's place in the probe table
// may differ from the one compute just used, now that out is its Output and
// entries its Registry entries. The table takes its candidates from the
// stored Outputs and Registry entries, so compute ran with the agent's
// previous ones: wasCand is whether it had both then, prev its previous
// Output. It is false when cfg has no run_from check.
func probeCandidacyChanged(cfg *config.Config, wasCand bool, prev, out Output, entries map[string]CheckInfo) bool {
	if !slices.ContainsFunc(cfg.Checks, func(c config.Check) bool { return c.RunFrom != nil }) {
		return false
	}
	return wasCand != (len(entries) > 0) || outputChanged(prev, out)
}

// hasRunFrom reports whether cfg has a check named name with run_from.
func hasRunFrom(cfg *config.Config, name string) bool {
	_, ok := runFromCheck(cfg, name)
	return ok
}

// runFromCheck returns cfg's check named name when it has run_from.
func runFromCheck(cfg *config.Config, name string) (config.Check, bool) {
	for _, c := range cfg.Checks {
		if c.Name == name {
			return c, c.RunFrom != nil
		}
	}
	return config.Check{}, false
}

// PushInterval is the hub's effective agents.push_interval.
func (m *Manager) PushInterval() time.Duration { return m.sc.PushInterval.Duration }

// AgentSilent reports whether agent id is silent at now: now -
// max(its last push, loadedAt) > SilentAfter. An id never seen counts from
// loadedAt.
func (m *Manager) AgentSilent(id string, now time.Time) bool {
	m.mu.Lock()
	since := m.loadedAt
	if s, ok := m.seen[id]; ok && s.After(since) {
		since = s
	}
	m.mu.Unlock()
	return now.Sub(since) > m.sc.SilentAfter.Duration
}

// ProbeRunTicket is one location's answer to QueueProbeRunNow.
type ProbeRunTicket struct {
	Location       Location
	Queued         bool
	Message        string        // the refusal when !Queued
	ExpectedWithin time.Duration // 2 × push interval + the check's timeout, when Queued
}

// QueueProbeRunNow queues Run now of the run_from check named check on each
// of its agent locations, delivered in each agent's next successful push.
// It returns one ticket per agent location, in location order; the central
// location is left to the caller. A check without agent locations is a
// *RunNowError; a Manager not loaded yet is ErrNotReady.
func (m *Manager) QueueProbeRunNow(ctx context.Context, name string) ([]ProbeRunTicket, error) {
	if !m.Ready() {
		return nil, ErrNotReady
	}
	cfg := m.cfg()
	if cfg == nil {
		return nil, ErrNotReady
	}
	noAgents := &RunNowError{"check " + name + " has no run_from agents"}
	c, ok := runFromCheck(cfg, name)
	if !ok {
		return nil, noAgents
	}
	set := m.probeTable(cfg).sets[name]
	var locs []Location
	for _, l := range set.Locations {
		if l.AgentID != "" {
			locs = append(locs, l)
		}
	}
	if len(locs) == 0 {
		return nil, noAgents
	}
	expected := 2*m.sc.PushInterval.Duration + config.Effective(cfg.Defaults, c).Timeout
	now := m.now()
	out := make([]ProbeRunTicket, 0, len(locs))
	for _, l := range locs {
		tk := ProbeRunTicket{Location: l}
		a, err := m.st.AgentByID(ctx, l.AgentID)
		switch {
		case errors.Is(err, store.ErrAgentNotFound):
			tk.Message = "agent " + l.Name + " is not enrolled; it cannot run checks now"
		case err != nil:
			return nil, fmt.Errorf("run now: %w", err)
		default:
			tk.Message = m.runNowRefusal(a, now)
			// The stored version is the agent's latest; the table's may be
			// one push older.
			if tk.Message == "" && !supportsProbes(a.Version) {
				tk.Message = "agent " + a.DisplayHost + " runs " + a.Version + "; run_from needs " + probeSince
			}
		}
		if tk.Message == "" {
			m.enqueueRunNow(l.AgentID, name, now)
			tk.Queued, tk.ExpectedWithin = true, expected
		}
		out = append(out, tk)
	}
	return out, nil
}

// probeNames returns the names of specs.
func probeNames(specs []agentproto.CheckSpec) []string {
	out := make([]string, len(specs))
	for i, s := range specs {
		out[i] = s.Name
	}
	return out
}

// outputChanged reports whether an agent's location-relevant Output fields
// (host, tags, version) differ between old and out.
func outputChanged(old, out Output) bool {
	return old.Version != out.Version || !maps.Equal(old.Tags, out.Tags)
}

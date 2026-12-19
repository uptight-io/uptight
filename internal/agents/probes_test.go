package agents

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
)

func TestSupportsProbes(t *testing.T) {
	for v, want := range map[string]bool{
		"0.5.0": true, "0.5.1": true, "1.0.0": true, "dev": true, "": true, "0.5.0-rc1": true,
		"0.4.4": false, "0.4.99": false, "v0.4": false,
	} {
		require.Equal(t, want, supportsProbes(v), v)
	}
}

func TestQuorum(t *testing.T) {
	for _, tc := range []struct {
		explicit *int
		n, want  int
	}{
		{nil, 0, 0}, {nil, 1, 1}, {nil, 2, 1}, {nil, 3, 2}, {nil, 4, 2},
		{new(5), 3, 3}, {new(1), 4, 1}, {new(2), 0, 0},
	} {
		require.Equal(t, tc.want, Quorum(tc.explicit, tc.n), "explicit %v n %d", tc.explicit, tc.n)
	}
}

func locNames(set LocationSet) []string {
	out := []string{}
	for _, l := range set.Locations {
		out = append(out, l.Name)
	}
	return out
}

func TestSelectLocations(t *testing.T) {
	qa := map[string]string{"env": "qa"}
	cands := []ProbeCandidate{
		{ID: "id-qa-02", Host: "app-qa-02", Version: "0.5.0", Tags: qa},
		{ID: "id-qa-01", Host: "app-qa-01", Version: "0.5.0", Tags: qa},
		{ID: "id-prod-01", Host: "app-prod-01", Version: "0.5.0", Tags: map[string]string{"env": "prod"}},
		{ID: "id-qa-old", Host: "app-qa-old", Version: "0.4.4", Tags: qa},
	}

	set := SelectLocations(config.RunFrom{Agents: config.Selector{Host: config.StringList{"app-qa-*"}}}, cands)
	require.Equal(t, []string{"app-qa-01", "app-qa-02", "app-qa-old"}, locNames(set))
	require.Equal(t, Location{Key: "id-qa-01", Name: "app-qa-01", AgentID: "id-qa-01", Version: "0.5.0"},
		set.Locations[0])
	require.False(t, set.Locations[1].TooOld)
	require.True(t, set.Locations[2].TooOld)
	require.Equal(t, 3, set.Matched)
	require.Equal(t, 2, set.Quorum)

	set = SelectLocations(config.RunFrom{Agents: config.Selector{Host: config.StringList{"app-*"},
		Tags: map[string]config.StringList{"env": {"prod"}}}}, cands)
	require.Equal(t, []string{"app-prod-01"}, locNames(set), "host and tags are ANDed")

	set = SelectLocations(config.RunFrom{Central: true}, cands)
	require.Equal(t, []Location{{Key: CentralLocation, Name: CentralLocation}}, set.Locations)
	require.Equal(t, 0, set.Matched)
	require.Equal(t, 1, set.Quorum)

	set = SelectLocations(config.RunFrom{}, cands)
	require.Empty(t, set.Locations, "an empty selector selects no agent")
	require.Equal(t, 0, set.Quorum)

	set = SelectLocations(config.RunFrom{Agents: config.Selector{Host: config.StringList{"app-qa-0*"}}, Central: true}, cands)
	require.Equal(t, []string{"app-qa-01", "app-qa-02", "central"}, locNames(set))
	require.Equal(t, 2, set.Quorum)

	var many []ProbeCandidate
	for i := 11; i >= 0; i-- {
		many = append(many, ProbeCandidate{ID: fmt.Sprintf("id%02d", i), Host: fmt.Sprintf("h%02d", i), Version: "0.5.0"})
	}
	set = SelectLocations(config.RunFrom{Agents: config.Selector{Host: config.StringList{"h*"}}}, many)
	require.Equal(t, []string{"h00", "h01", "h02", "h03", "h04", "h05", "h06", "h07", "h08", "h09"}, locNames(set))
	require.Equal(t, 12, set.Matched)
	require.Equal(t, 5, set.Quorum)

	set = SelectLocations(config.RunFrom{Agents: config.Selector{Host: config.StringList{"*"}}, Central: true},
		[]ProbeCandidate{{ID: "x", Host: "central", Version: "0.5.0"}})
	require.Equal(t, []string{"central (agent)", "central"}, locNames(set))
	require.Equal(t, "x", set.Locations[0].Key)
}

// billingCheck is the http run_from check the probe tests use.
func billingCheck(rf config.RunFrom) config.Check {
	return config.Check{Name: "billing-internal", Type: "http", URL: "http://billing.qa.internal:8080/health",
		RunFrom: &rf}
}

func TestProbeSpecForKeepsSecretRefs(t *testing.T) {
	c := config.Check{Name: "billing-internal", Type: "http", Env: "qa", Severity: "critical",
		Tags: map[string]string{"team": "billing"}, Services: []string{"billing"}, ExtraChannels: []string{"ops"},
		URL:     "http://billing.qa.internal:8080/health",
		Headers: map[string]string{"X-Token": "${secret:tok}"},
		Expect:  config.Expect{BodyContains: "ok"},
		RunFrom: &config.RunFrom{Agents: config.Selector{Host: config.StringList{"app-qa-*"}}},
	}
	st := config.Effective(config.Defaults{}, c)
	spec, err := ProbeSpecFor(c, st)
	require.NoError(t, err)
	require.Equal(t, "probe", spec.Kind)
	require.Equal(t, c.Name, spec.Name)
	require.Equal(t, 60000, spec.IntervalMS)
	require.Equal(t, 10000, spec.TimeoutMS)
	require.NotNil(t, spec.Probe)
	require.Contains(t, string(spec.Probe.Check), `"${secret:tok}"`)
	require.NotContains(t, string(spec.Probe.Check), `"RunFrom":{`)
	require.NotContains(t, string(spec.Probe.Check), `"Env":"qa"`)
	require.NotContains(t, string(spec.Probe.Check), `"Severity":"critical"`)

	var got config.Check
	require.NoError(t, json.Unmarshal(spec.Probe.Check, &got))
	require.Equal(t, config.Check{Name: "billing-internal", Type: "http", URL: "http://billing.qa.internal:8080/health",
		Headers: map[string]string{"X-Token": "${secret:tok}"}, Expect: config.Expect{BodyContains: "ok"}}, got)
	require.Equal(t, 10, spec.Probe.MaxRedirects)
	require.Equal(t, 5, spec.Probe.CertWarnDays)
}

func TestProbeSpecStableAcrossTagEdits(t *testing.T) {
	a := billingCheck(config.RunFrom{Agents: config.Selector{Host: config.StringList{"app-qa-*"}}})
	b := a
	a.Tags, a.Severity, a.Env = map[string]string{"team": "a"}, "warning", "qa"
	b.Tags, b.Severity, b.Env = map[string]string{"team": "b"}, "critical", "prod"
	st := config.Effective(config.Defaults{}, a)
	sa, err := ProbeSpecFor(a, st)
	require.NoError(t, err)
	sb, err := ProbeSpecFor(b, st)
	require.NoError(t, err)
	require.Equal(t, sa, sb)
}

// probeAgent is one enrolled agent in the probe tests.
type probeAgent struct{ id, host, version, key string }

// enrollProbeAgent enrolls agent n as host at version and pushes once.
func enrollProbeAgent(t *testing.T, m *Manager, clk *fakeClock, n int, host, version string) probeAgent {
	t.Helper()
	resp, err := m.Enroll(context.Background(), agentproto.EnrollRequest{Token: managerTestToken,
		AgentID: agentTestID(n), Hostname: host, Version: version})
	require.NoError(t, err)
	pa := probeAgent{id: agentTestID(n), host: host, version: version, key: resp.AgentKey}
	pa.push(t, m, clk, nil, nil)
	return pa
}

// push pushes as pa at clk's time with tags and results.
func (pa probeAgent) push(t *testing.T, m *Manager, clk *fakeClock, tags map[string]string,
	results []agentproto.ResultMsg) agentproto.PushResponse {
	t.Helper()
	resp, err := m.Push(context.Background(), pa.key, agentproto.PushRequest{AgentID: pa.id, Hostname: pa.host,
		Version: pa.version, Tags: tags, InventoryHash: agentproto.InventoryHash(nil), Results: results,
		SentAt: clk.Now()})
	require.NoError(t, err)
	return resp
}

// probeSpecs returns the probe specs of an assignment.
func probeSpecs(as *agentproto.Assignment) []agentproto.CheckSpec {
	var out []agentproto.CheckSpec
	if as == nil {
		return nil
	}
	for _, s := range as.Checks {
		if s.Kind == "probe" {
			out = append(out, s)
		}
	}
	return out
}

func qaHostsRunFrom() config.RunFrom {
	return config.RunFrom{Agents: config.Selector{Host: config.StringList{"app-qa-*"}}}
}

func TestPushAssignsProbe(t *testing.T) {
	st := openTestStore(t)
	clk := newFakeClock()
	cfg := &config.Config{Checks: []config.Check{billingCheck(qaHostsRunFrom())}}

	unloaded := NewManager(st, func() *config.Config { return cfg }, config.AgentsConfig{}, &fakeSink{}, clk.Now)
	_, ok, ready := unloaded.ProbeLocations("billing-internal")
	require.False(t, ok)
	require.False(t, ready)

	m, _ := loadTestManagerCfg(t, st, cfg, clk.Now)
	qa := enrollProbeAgent(t, m, clk, 1, "app-qa-01", "0.5.0")
	web := enrollProbeAgent(t, m, clk, 2, "web-01", "0.5.0")

	resp := qa.push(t, m, clk, nil, nil)
	specs := probeSpecs(resp.Assignment)
	require.Len(t, specs, 1)
	require.Equal(t, "billing-internal", specs[0].Name)
	require.Equal(t, resp.AssignmentVersion, resp.Assignment.ComputeVersion())
	out, ok := m.Output(qa.id)
	require.True(t, ok)
	require.Equal(t, []string{"billing-internal"}, out.Probes)
	require.Equal(t, "0.5.0", out.Version)
	for _, d := range out.Checks {
		require.NotEqual(t, "billing-internal", d.Name, "probes are not agent-owned checks")
	}
	_, isReg := m.Registry().Get("billing-internal")
	require.False(t, isReg)

	resp = web.push(t, m, clk, nil, nil)
	require.Empty(t, probeSpecs(resp.Assignment))

	set, ok, ready := m.ProbeLocations("billing-internal")
	require.True(t, ok)
	require.True(t, ready)
	require.Equal(t, []Location{{Key: qa.id, Name: "app-qa-01", AgentID: qa.id, Version: "0.5.0"}}, set.Locations)
	require.Equal(t, 1, set.Quorum)

	_, ok, ready = m.ProbeLocations("other")
	require.False(t, ok)
	require.True(t, ready)
}

func TestProbeVersionGate(t *testing.T) {
	st := openTestStore(t)
	clk := newFakeClock()
	cfg := &config.Config{Checks: []config.Check{billingCheck(qaHostsRunFrom())}}
	m, _ := loadTestManagerCfg(t, st, cfg, clk.Now)
	qa := enrollProbeAgent(t, m, clk, 1, "app-qa-01", "0.4.4")

	resp := qa.push(t, m, clk, nil, nil)
	require.Empty(t, probeSpecs(resp.Assignment))
	set, ok, _ := m.ProbeLocations("billing-internal")
	require.True(t, ok)
	require.Len(t, set.Locations, 1)
	require.True(t, set.Locations[0].TooOld)
	require.Equal(t, "0.4.4", set.Locations[0].Version)
}

func TestPushRoutesProbeResults(t *testing.T) {
	st := openTestStore(t)
	clk := newFakeClock()
	cfg := &config.Config{Checks: []config.Check{billingCheck(qaHostsRunFrom())}}
	m, sink := loadTestManagerCfg(t, st, cfg, clk.Now)
	qa := enrollProbeAgent(t, m, clk, 1, "app-qa-01", "0.5.0")
	web := enrollProbeAgent(t, m, clk, 2, "web-01", "0.5.0")
	qa.push(t, m, clk, nil, nil)

	certs := make([]check.CertInfo, 25)
	for i := range certs {
		certs[i] = check.CertInfo{Host: "h\x01" + strings.Repeat("x", 300), DaysLeft: i}
	}
	res := agentproto.ResultMsg{Check: "billing-internal", Status: check.StatusDown, Message: "503",
		At: clk.Now(), Certs: certs}
	qa.push(t, m, clk, nil, []agentproto.ResultMsg{res})
	calls := callsOf(sink, "probe")
	require.Len(t, calls, 1)
	c := calls[0]
	require.Equal(t, "billing-internal", c.Name)
	require.Equal(t, Location{Key: qa.id, Name: "app-qa-01", AgentID: qa.id, Version: "0.5.0"}, c.Loc)
	require.Equal(t, check.StatusDown, c.Result.Status)
	require.Equal(t, "503", c.Result.Message)
	require.Len(t, c.Result.Certs, 20)
	require.LessOrEqual(t, len(c.Result.Certs[0].Host), 253)
	require.NotContains(t, c.Result.Certs[0].Host, "\x01")
	require.Nil(t, c.Result.Disk)

	web.push(t, m, clk, nil, []agentproto.ResultMsg{res})
	require.Len(t, callsOf(sink, "probe"), 1, "a non-location's result is dropped")
	for _, c := range sink.Calls() {
		if c.Name == "billing-internal" {
			require.Contains(t, []string{"probe"}, c.Op)
		}
	}

	late := res
	late.At = clk.Now().Add(-10 * time.Minute)
	qa.push(t, m, clk, nil, []agentproto.ResultMsg{late})
	hist := callsOf(sink, "probe-history")
	require.Len(t, hist, 1)
	require.Equal(t, qa.id, hist[0].Loc.Key)
	require.Len(t, callsOf(sink, "probe"), 1)
}

func TestProbeLocationsFollowTags(t *testing.T) {
	st := openTestStore(t)
	clk := newFakeClock()
	cfg := &config.Config{Checks: []config.Check{billingCheck(config.RunFrom{Agents: config.Selector{
		Tags: map[string]config.StringList{"env": {"qa"}}}})}}
	m, _ := loadTestManagerCfg(t, st, cfg, clk.Now)
	a := enrollProbeAgent(t, m, clk, 1, "app-01", "0.5.0")
	resp := a.push(t, m, clk, nil, nil)
	require.Empty(t, probeSpecs(resp.Assignment))
	set, ok, _ := m.ProbeLocations("billing-internal")
	require.True(t, ok)
	require.Empty(t, set.Locations)

	qa := map[string]string{"env": "qa"}
	resp = a.push(t, m, clk, qa, nil)
	require.Len(t, probeSpecs(resp.Assignment), 1, "the push that adds the tag gets the probe")
	set, _, _ = m.ProbeLocations("billing-internal")
	require.Equal(t, []string{"app-01"}, locNames(set))
	resp = a.push(t, m, clk, qa, nil)
	require.Len(t, probeSpecs(resp.Assignment), 1)

	resp = a.push(t, m, clk, nil, nil)
	require.Empty(t, probeSpecs(resp.Assignment), "the push that drops the tag drops the probe")
	set, _, _ = m.ProbeLocations("billing-internal")
	require.Empty(t, set.Locations, "the tag went away")
}

// TestProbeAssignedOnFirstPush: a new agent, and an agent upgraded to a
// release that runs probes, get their probe specs with that very push.
func TestProbeAssignedOnFirstPush(t *testing.T) {
	st := openTestStore(t)
	clk := newFakeClock()
	cfg := &config.Config{Checks: []config.Check{billingCheck(qaHostsRunFrom())}}
	m, _ := loadTestManagerCfg(t, st, cfg, clk.Now)

	resp, err := m.Enroll(context.Background(), agentproto.EnrollRequest{Token: managerTestToken,
		AgentID: agentTestID(1), Hostname: "app-qa-01", Version: "0.5.0"})
	require.NoError(t, err)
	qa := probeAgent{id: agentTestID(1), host: "app-qa-01", version: "0.5.0", key: resp.AgentKey}
	pr := qa.push(t, m, clk, nil, nil)
	require.Len(t, probeSpecs(pr.Assignment), 1, "the first push already carries the probe")
	require.Equal(t, pr.AssignmentVersion, pr.Assignment.ComputeVersion())
	out, _ := m.Output(qa.id)
	require.Equal(t, []string{"billing-internal"}, out.Probes)
	a, err := st.AgentByID(context.Background(), qa.id)
	require.NoError(t, err)
	require.Equal(t, pr.AssignmentVersion, a.AssignmentVersion)

	old := enrollProbeAgent(t, m, clk, 2, "app-qa-02", "0.4.4")
	set, _, _ := m.ProbeLocations("billing-internal")
	require.Len(t, set.Locations, 2)
	require.True(t, set.Locations[1].TooOld)
	old.version = "0.5.0"
	pr = old.push(t, m, clk, nil, nil)
	require.Len(t, probeSpecs(pr.Assignment), 1, "the push of the upgraded agent carries the probe")
	set, _, _ = m.ProbeLocations("billing-internal")
	require.False(t, set.Locations[1].TooOld)
}

func TestProbeLocationsDropRetiredAndRevoked(t *testing.T) {
	st := openTestStore(t)
	clk := newFakeClock()
	cfg := &config.Config{Checks: []config.Check{billingCheck(qaHostsRunFrom())}}
	m, _ := loadTestManagerCfg(t, st, cfg, clk.Now)
	a1 := enrollProbeAgent(t, m, clk, 1, "app-qa-01", "0.5.0")
	a2 := enrollProbeAgent(t, m, clk, 2, "app-qa-02", "0.5.0")
	set, _, _ := m.ProbeLocations("billing-internal")
	require.Equal(t, []string{"app-qa-01", "app-qa-02"}, locNames(set))

	ctx := context.Background()
	require.NoError(t, m.Revoke(ctx, a1.id))
	set, _, _ = m.ProbeLocations("billing-internal")
	require.Equal(t, []string{"app-qa-02"}, locNames(set))
	require.NoError(t, m.Retire(ctx, a2.id))
	set, ok, _ := m.ProbeLocations("billing-internal")
	require.True(t, ok)
	require.Empty(t, set.Locations)
	require.Equal(t, 0, set.Quorum)
}

func TestProbeLocationsCapLogsOnce(t *testing.T) {
	st := openTestStore(t)
	clk := newFakeClock()
	cfg := &config.Config{Checks: []config.Check{billingCheck(config.RunFrom{
		Agents: config.Selector{Host: config.StringList{"h*"}}})}}
	m, _ := loadTestManagerCfg(t, st, cfg, clk.Now)
	var as []probeAgent
	for i := range 12 {
		as = append(as, enrollProbeAgent(t, m, clk, i+1, fmt.Sprintf("h%02d", i), "0.5.0"))
	}

	// A restarted central sees all 12 at once: it logs once, then never
	// again while the count stays the same.
	logs := captureLogs(t)
	m2, _ := loadTestManagerCfg(t, st, cfg, clk.Now)
	for range 3 {
		for _, a := range as {
			a.push(t, m2, clk, nil, nil)
		}
		_, _, _ = m2.ProbeLocations("billing-internal")
	}
	require.Equal(t, 1, strings.Count(logs.String(), "run_from matches more agents than are used"), logs.String())
	require.Contains(t, logs.String(), "matched=12")
	set, _, _ := m2.ProbeLocations("billing-internal")
	require.Equal(t, 12, set.Matched)
	require.Len(t, set.Locations, MaxProbeAgents)
}

func TestProbeManyProbesWarnsOnce(t *testing.T) {
	st := openTestStore(t)
	clk := newFakeClock()
	cfg := &config.Config{}
	for i := range 101 {
		c := billingCheck(qaHostsRunFrom())
		c.Name = fmt.Sprintf("probe-%03d", i)
		cfg.Checks = append(cfg.Checks, c)
	}
	logs := captureLogs(t)
	m, _ := loadTestManagerCfg(t, st, cfg, clk.Now)
	qa := enrollProbeAgent(t, m, clk, 1, "app-qa-01", "0.5.0")
	for range 3 {
		resp := qa.push(t, m, clk, nil, nil)
		require.Len(t, probeSpecs(resp.Assignment), 101)
	}
	require.Equal(t, 1, strings.Count(logs.String(), "agent runs many probes"), logs.String())
	require.Contains(t, logs.String(), "probes=101")
}

func TestQueueProbeRunNow(t *testing.T) {
	st := openTestStore(t)
	clk := newFakeClock()
	cfg := &config.Config{Checks: []config.Check{billingCheck(qaHostsRunFrom()),
		{Name: "plain", Type: "http", URL: "http://x"}}}
	m, _ := loadTestManagerCfg(t, st, cfg, clk.Now)
	ctx := context.Background()

	_, err := m.QueueProbeRunNow(ctx, "plain")
	var rne *RunNowError
	require.ErrorAs(t, err, &rne)
	require.Equal(t, "check plain has no run_from agents", rne.Msg)

	q1 := enrollProbeAgent(t, m, clk, 1, "app-qa-01", "0.5.0")
	enrollProbeAgent(t, m, clk, 2, "app-qa-02", "0.5.0")
	old := enrollProbeAgent(t, m, clk, 3, "app-qa-old", "0.4.4")
	clk.Set(clk.Now().Add(50 * time.Second))
	q1.push(t, m, clk, nil, nil)
	old.push(t, m, clk, nil, nil)

	tickets, err := m.QueueProbeRunNow(ctx, "billing-internal")
	require.NoError(t, err)
	require.Len(t, tickets, 3)
	require.Equal(t, "app-qa-01", tickets[0].Location.Name)
	require.True(t, tickets[0].Queued)
	require.Empty(t, tickets[0].Message)
	require.Equal(t, 2*15*time.Second+10*time.Second, tickets[0].ExpectedWithin)
	require.Equal(t, "app-qa-02", tickets[1].Location.Name)
	require.False(t, tickets[1].Queued)
	require.True(t, strings.HasPrefix(tickets[1].Message, "agent app-qa-02 is silent (last seen"), tickets[1].Message)
	require.Equal(t, "app-qa-old", tickets[2].Location.Name)
	require.False(t, tickets[2].Queued)
	require.Equal(t, "agent app-qa-old runs 0.4.4; run_from needs 0.5.0", tickets[2].Message)

	resp := q1.push(t, m, clk, nil, nil)
	require.Equal(t, []string{"billing-internal"}, resp.RunNow)

	unloaded := NewManager(st, func() *config.Config { return cfg }, config.AgentsConfig{}, &fakeSink{}, clk.Now)
	_, err = unloaded.QueueProbeRunNow(ctx, "billing-internal")
	require.ErrorIs(t, err, ErrNotReady)
}

func TestLoadAssignmentVersionIncludesProbes(t *testing.T) {
	st := openTestStore(t)
	clk := newFakeClock()
	cfg := &config.Config{Checks: []config.Check{billingCheck(qaHostsRunFrom())}}
	m, _ := loadTestManagerCfg(t, st, cfg, clk.Now)
	qa := enrollProbeAgent(t, m, clk, 1, "app-qa-01", "0.5.0")
	resp := qa.push(t, m, clk, nil, nil)
	require.Len(t, probeSpecs(resp.Assignment), 1)
	before := resp.AssignmentVersion

	m2, _ := loadTestManagerCfg(t, st, cfg, clk.Now)
	a, err := st.AgentByID(context.Background(), qa.id)
	require.NoError(t, err)
	require.Equal(t, before, a.AssignmentVersion, "Load stores the version with the probe")
	resp = qa.push(t, m2, clk, nil, nil)
	require.Equal(t, before, resp.AssignmentVersion)
}

func TestAgentSilent(t *testing.T) {
	st := openTestStore(t)
	clk := newFakeClock()
	t0 := clk.Now()
	m, _ := loadTestManager(t, st, clk.Now)
	id := agentTestID(1)
	resp, err := m.Enroll(context.Background(), agentproto.EnrollRequest{Token: managerTestToken, AgentID: id,
		Hostname: "h1", Version: "0.5.0"})
	require.NoError(t, err)
	require.True(t, m.AgentSilent(id, t0.Add(46*time.Second)))
	require.False(t, m.AgentSilent(id, t0.Add(44*time.Second)))
	require.False(t, m.AgentSilent("never-seen", t0.Add(44*time.Second)))

	t1 := t0.Add(100 * time.Second)
	clk.Set(t1)
	pa := probeAgent{id: id, host: "h1", version: "0.5.0", key: resp.AgentKey}
	pa.push(t, m, clk, nil, nil)
	require.False(t, m.AgentSilent(id, t1.Add(44*time.Second)))
	require.True(t, m.AgentSilent(id, t1.Add(46*time.Second)))

	require.Equal(t, 15*time.Second, m.PushInterval())
}

func TestProbeSpecForMaxMS(t *testing.T) {
	c := config.Check{Name: "f", Type: "http-flow", Steps: []config.Step{
		{Method: "GET", URL: "https://a/"},
		{Method: "GET", URL: "https://b/", Expect: config.Expect{MaxMS: 300}},
	}}
	spec, err := ProbeSpecFor(c, config.Settings{Timeout: 10 * time.Second, MaxMS: 16000})
	require.NoError(t, err)
	var got config.Check
	require.NoError(t, json.Unmarshal(spec.Probe.Check, &got))
	require.Equal(t, 16000, got.Steps[0].Expect.MaxMS)
	require.Equal(t, 300, got.Steps[1].Expect.MaxMS)
	require.Equal(t, 0, c.Steps[0].Expect.MaxMS, "the caller's steps are not modified")

	tc := config.Check{Name: "t", Type: "tcp", Host: "x", Port: 1}
	spec, err = ProbeSpecFor(tc, config.Settings{Timeout: 10 * time.Second, MaxMS: 900})
	require.NoError(t, err)
	got = config.Check{}
	require.NoError(t, json.Unmarshal(spec.Probe.Check, &got))
	require.Equal(t, 900, got.Expect.MaxMS)

	tc.Expect.MaxMS = 50
	spec, err = ProbeSpecFor(tc, config.Settings{Timeout: 10 * time.Second, MaxMS: 900})
	require.NoError(t, err)
	got = config.Check{}
	require.NoError(t, json.Unmarshal(spec.Probe.Check, &got))
	require.Equal(t, 50, got.Expect.MaxMS)
}

// With no max_ms configured, the probe check JSON is byte-identical to
// 0.6.0, so assignment versions do not move on upgrade.
func TestProbeSpecForWithoutMaxMSUnchanged(t *testing.T) {
	c := config.Check{Name: "p", Type: "http", URL: "https://a/"}
	spec, err := ProbeSpecFor(c, config.Effective(config.Defaults{}, c))
	require.NoError(t, err)
	const want = `{"Name":"p","Type":"http","Env":"","Severity":"","Tags":null,"Services":null,"Interval":null,"Timeout":null,"FailThreshold":null,"RecoveryThreshold":null,"CertWarnDays":null,"ExtraChannels":null,"URL":"https://a/","Method":"","Headers":null,"BasicAuth":null,"Body":"","Form":null,"JSON":null,"Expect":{"Status":null,"BodyContains":"","BodyNotContains":"","BodyRegex":"","JSON":null,"Headers":null,"MaxMS":0,"Values":null},"FollowRedirects":null,"MaxRedirects":null,"InsecureSkipVerify":false,"Steps":null,"Cert":null,"Host":"","Port":0,"ServerName":"","Send":"","ExpectBanner":"","Count":0,"Record":"","Resolver":"","RunFrom":null,"File":""}`
	require.Equal(t, want, string(spec.Probe.Check))
	require.NotContains(t, string(spec.Probe.Check), `"MaxMS":null`)
	require.NotContains(t, string(spec.Probe.Check), `"Zip"`)
	require.Zero(t, spec.RetryIntervalMS)

	c2 := config.Check{Name: "p", Type: "http", URL: "https://a/",
		SettingsPatch: config.SettingsPatch{RetryInterval: &config.Duration{Duration: 15 * time.Second}}}
	spec2, err := ProbeSpecFor(c2, config.Effective(config.Defaults{}, c2))
	require.NoError(t, err)
	require.Equal(t, 15000, spec2.RetryIntervalMS)
	require.Equal(t, want, string(spec2.Probe.Check), "probe JSON strips settings including retry_interval")

	zc := config.Check{Name: "z", Type: "http", URL: "https://a/bundle.zip", Expect: config.Expect{Zip: true}}
	zspec, err := ProbeSpecFor(zc, config.Effective(config.Defaults{}, zc))
	require.NoError(t, err)
	var got config.Check
	require.NoError(t, json.Unmarshal(zspec.Probe.Check, &got))
	require.True(t, got.Expect.Zip)
}

func TestProbeResultCarriesAndSanitizesHTTPTiming(t *testing.T) {
	st := openTestStore(t)
	clk := newFakeClock()
	cfg := &config.Config{Checks: []config.Check{billingCheck(qaHostsRunFrom())}}
	m, sink := loadTestManagerCfg(t, st, cfg, clk.Now)
	qa := enrollProbeAgent(t, m, clk, 1, "app-qa-01", "0.5.0")

	qa.push(t, m, clk, nil, []agentproto.ResultMsg{{
		Check: "billing-internal", Status: check.StatusUp, Message: "200 · 40ms", LatencyMS: 40, At: clk.Now(),
		Timing: &check.HTTPTiming{DNSMS: -1, ConnectMS: 8, TLSMS: 12, WaitMS: 16, DownloadMS: 4, Bytes: 512},
		Steps: []check.StepResult{{
			Index: 1, Method: "GET", URL: "https://a/", HTTPStatus: 200, Status: check.StatusUp, Latency: 40 * time.Millisecond,
			Timing: &check.HTTPTiming{DNSMS: 2, ConnectMS: 8, TLSMS: 12, WaitMS: 16, DownloadMS: -3, Bytes: 512},
		}},
	}})
	calls := callsOf(sink, "probe")
	require.Len(t, calls, 1)
	require.Equal(t, &check.HTTPTiming{DNSMS: 0, ConnectMS: 8, TLSMS: 12, WaitMS: 16, DownloadMS: 4, Bytes: 512}, calls[0].Result.Timing)
	require.Equal(t, &check.HTTPTiming{DNSMS: 2, ConnectMS: 8, TLSMS: 12, WaitMS: 16, DownloadMS: 0, Bytes: 512}, calls[0].Result.Steps[0].Timing)
}

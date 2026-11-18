package server

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agents"
	"github.com/brandonmc21/uptight/internal/alert"
	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/config"
	"github.com/brandonmc21/uptight/internal/configsrc"
	"github.com/brandonmc21/uptight/internal/eval"
	"github.com/brandonmc21/uptight/internal/store"
	"github.com/brandonmc21/uptight/internal/testutil"
)

const probeName = "billing-internal"

// probeRuntimeN syncs one http check per name, each with run_from rf,
// interval 60s, timeout 10s, cert warn days 14 and thresholds fail/rec,
// routed to channel "hook".
func probeRuntimeN(t *testing.T, st *store.Store, names []string, rf config.RunFrom, fail, rec int) *Runtime {
	t.Helper()
	rt := &Runtime{
		Config:   &config.Config{},
		Checks:   map[string]config.Check{},
		Settings: map[string]config.Settings{},
		Router:   alert.NewRouter([]config.AlertRule{{Name: "all", Channels: []string{"hook"}}}, []string{"hook"}),
	}
	var rows []store.CheckRow
	for _, name := range names {
		r := rf
		rt.Checks[name] = config.Check{Name: name, Type: "http", Env: "qa", Severity: "critical",
			URL: "https://billing.qa.internal/health", RunFrom: &r}
		rt.Settings[name] = config.Settings{Interval: 60 * time.Second, Timeout: 10 * time.Second,
			FailThreshold: fail, RecoveryThreshold: rec, CertWarnDays: 14}
		rows = append(rows, store.CheckRow{Name: name, Type: "http", Env: "qa", Severity: "critical",
			Spec: json.RawMessage(`{}`)})
	}
	res, err := st.SyncChecks(context.Background(), rows, time.Now())
	require.NoError(t, err)
	rt.CheckIDs = res.IDs
	return rt
}

// probeRuntime is probeRuntimeN with the single check billing-internal.
func probeRuntime(t *testing.T, st *store.Store, rf config.RunFrom, fail, rec int) *Runtime {
	t.Helper()
	return probeRuntimeN(t, st, []string{probeName}, rf, fail, rec)
}

var qaAgents = config.RunFrom{Agents: config.Selector{Host: config.StringList{"app-qa-*"}}}

// probeEnv is an Engine with a fake location set, silence, push interval,
// clock and leadership.
type probeEnv struct {
	t  *testing.T
	st *store.Store
	e  *Engine
	rt atomic.Pointer[Runtime]

	mu      sync.Mutex
	locs    []agents.Location
	matched int
	ready   bool
	silent  map[string]bool
	now     time.Time
	leader  bool
}

func newProbeEnv(t *testing.T, rt func(st *store.Store) *Runtime, names ...string) *probeEnv {
	t.Helper()
	st := openStore(t, testutil.NewDB(t))
	p := &probeEnv{t: t, st: st, ready: true, silent: map[string]bool{}, leader: true,
		now: time.Now().UTC().Truncate(time.Second)}
	p.rt.Store(rt(st))
	p.e = NewEngine(st, p.rt.Load, nil, "")
	p.e.fence = func() (*store.Fence, bool) {
		p.mu.Lock()
		defer p.mu.Unlock()
		return nil, p.leader
	}
	p.e.locs = func(string) (agents.LocationSet, bool, bool) {
		p.mu.Lock()
		defer p.mu.Unlock()
		if !p.ready {
			return agents.LocationSet{}, false, false
		}
		m := p.matched
		if m == 0 {
			m = len(p.locs)
		}
		return agents.LocationSet{Locations: slices.Clone(p.locs), Matched: m}, true, true
	}
	p.e.silent = func(id string, _ time.Time) bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.silent[id]
	}
	p.e.pushInterval = func() time.Duration { return 15 * time.Second }
	p.e.now = p.clock
	p.setLocs(names...)
	require.NoError(t, p.e.Load(context.Background()))
	return p
}

func (p *probeEnv) clock() time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.now
}

func (p *probeEnv) advance(d time.Duration) time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.now = p.now.Add(d)
	return p.now
}

func agentLoc(name string) agents.Location {
	return agents.Location{Key: "id-" + name, Name: name, AgentID: "id-" + name, Version: "1.0.0"}
}

func (p *probeEnv) setLocs(names ...string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.locs = nil
	for _, n := range names {
		p.locs = append(p.locs, agentLoc(n))
	}
}

func (p *probeEnv) set(f func(p *probeEnv)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	f(p)
}

func probeResult(status check.Status, at time.Time) check.Result {
	r := check.Result{Status: status, At: at, Latency: 5 * time.Millisecond, Message: "200 · 5ms"}
	if status != check.StatusUp {
		r.Message = "connect timeout"
	}
	return r
}

// feed delivers a result of status from loc at the engine clock, then
// advances the clock 10s.
func (p *probeEnv) feed(loc string, status check.Status) {
	p.feedTo(probeName, loc, status)
}

func (p *probeEnv) feedTo(name, loc string, status check.Status) {
	p.e.HandleProbeResult(context.Background(), name, agentLoc(loc), probeResult(status, p.clock()))
	p.advance(10 * time.Second)
}

func (p *probeEnv) sweep() { p.e.SweepProbes(context.Background()) }

func (p *probeEnv) state() eval.State {
	p.t.Helper()
	return snapshot(p.t, p.e, probeName)
}

func (p *probeEnv) openID() int64 {
	_, id, _ := p.e.Snapshot(probeName)
	return id
}

func (p *probeEnv) outboxCount() int {
	p.t.Helper()
	var n int
	require.NoError(p.t, p.st.Pool().QueryRow(context.Background(),
		`SELECT count(*) FROM outbox WHERE payload->>'check' = $1`, probeName).Scan(&n))
	return n
}

func (p *probeEnv) locations() ([]LocationView, int, string) {
	p.t.Helper()
	rt := p.rt.Load()
	views, q, note, ok := p.e.Locations(probeName, rt.Checks[probeName], rt.Settings[probeName])
	require.True(p.t, ok)
	return views, q, note
}

func (p *probeEnv) view(name string) LocationView {
	p.t.Helper()
	views, _, _ := p.locations()
	for _, v := range views {
		if v.Name == name {
			return v
		}
	}
	p.t.Fatalf("no location %s in %+v", name, views)
	return LocationView{}
}

func requirePending(t *testing.T, v LocationView) {
	t.Helper()
	require.Equal(t, check.StatusUnknown, v.Status, v)
	require.False(t, v.Stale, v)
	require.Equal(t, "waiting for the first result", v.Message, v)
}

func TestProbeQuorumDown(t *testing.T) {
	p := newProbeEnv(t, func(st *store.Store) *Runtime { return probeRuntime(t, st, qaAgents, 2, 2) }, "a", "b", "c")
	for range 2 {
		for _, l := range []string{"a", "b", "c"} {
			p.feed(l, check.StatusUp)
		}
	}
	require.Equal(t, check.StatusUp, p.state().Status)

	p.feed("a", check.StatusDown)
	p.feed("a", check.StatusDown)
	st := p.state()
	require.Equal(t, check.StatusUp, st.Status)
	require.Equal(t, "up from 2 of 3 locations; a: connect timeout", st.LastMessage)
	require.Zero(t, p.openID())

	p.feed("b", check.StatusDown)
	p.feed("b", check.StatusDown)
	st = p.state()
	require.Equal(t, check.StatusDown, st.Status)
	require.Equal(t, "down from 2 of 3 locations: a: connect timeout; b: connect timeout", st.LastMessage)
	require.NotZero(t, p.openID())
	require.Len(t, outboxEvents(t, p.st, probeName, alert.EventOpened), 1)

	p.feed("a", check.StatusUp)
	p.feed("a", check.StatusUp)
	require.Equal(t, check.StatusUp, p.state().Status)
	require.Zero(t, p.openID())
	require.Len(t, outboxEvents(t, p.st, probeName, alert.EventResolved), 1)
}

func TestProbeSilentAgentNeverDown(t *testing.T) {
	t.Run("from up", func(t *testing.T) {
		p := newProbeEnv(t, func(st *store.Store) *Runtime { return probeRuntime(t, st, qaAgents, 1, 1) }, "a")
		p.feed("a", check.StatusUp)
		require.Equal(t, check.StatusUp, p.state().Status)
		p.set(func(p *probeEnv) { p.silent["id-a"] = true })
		p.sweep()
		st := p.state()
		require.Equal(t, check.StatusUnknown, st.Status)
		require.Equal(t, "a: agent a is silent", st.LastMessage)
		require.Zero(t, p.openID())
		require.Zero(t, p.outboxCount())
	})
	t.Run("from down", func(t *testing.T) {
		p := newProbeEnv(t, func(st *store.Store) *Runtime { return probeRuntime(t, st, qaAgents, 1, 1) }, "a")
		p.feed("a", check.StatusDown)
		id := p.openID()
		require.NotZero(t, id)
		before := p.outboxCount()
		p.set(func(p *probeEnv) { p.silent["id-a"] = true })
		p.sweep()
		require.Equal(t, check.StatusUnknown, p.state().Status)
		require.Equal(t, id, p.openID())
		require.Equal(t, before, p.outboxCount())
	})
}

func TestProbeSilentEpisodesDoNotFlap(t *testing.T) {
	newEnv := func(t *testing.T) *probeEnv {
		return newProbeEnv(t, func(st *store.Store) *Runtime { return probeRuntime(t, st, qaAgents, 1, 1) }, "a")
	}
	episode := func(p *probeEnv, status check.Status) {
		p.set(func(p *probeEnv) { p.silent["id-a"] = true })
		p.sweep()
		require.Equal(t, check.StatusUnknown, p.state().Status)
		p.set(func(p *probeEnv) { p.silent["id-a"] = false })
		p.feed("a", status)
		require.Equal(t, status, p.state().Status)
	}
	flappingGroups := func(p *probeEnv) int {
		var n int
		require.NoError(t, p.st.Pool().QueryRow(context.Background(),
			`SELECT count(*) FROM alert_groups WHERE kind = 'flapping'`).Scan(&n))
		return n
	}

	t.Run("from up", func(t *testing.T) {
		p := newEnv(t)
		p.feed("a", check.StatusUp)
		for range 3 {
			episode(p, check.StatusUp)
		}
		require.True(t, p.state().FlappingSince.IsZero())
		require.Zero(t, flappingGroups(p))
		require.Zero(t, p.outboxCount())
	})
	t.Run("from down", func(t *testing.T) {
		p := newEnv(t)
		p.feed("a", check.StatusDown)
		id := p.openID()
		require.NotZero(t, id)
		before := p.outboxCount()
		for range 5 {
			episode(p, check.StatusDown)
		}
		require.True(t, p.state().FlappingSince.IsZero())
		require.Equal(t, before, p.outboxCount())
		require.Equal(t, id, p.openID())
	})
	t.Run("real churn flaps", func(t *testing.T) {
		p := newEnv(t)
		p.feed("a", check.StatusUp)
		for _, s := range []check.Status{check.StatusDown, check.StatusUp, check.StatusDown, check.StatusUp,
			check.StatusDown} {
			p.feed("a", s)
		}
		require.False(t, p.state().FlappingSince.IsZero())
	})
}

func TestProbePendingAfterLoad(t *testing.T) {
	p := newProbeEnv(t, func(st *store.Store) *Runtime { return probeRuntime(t, st, qaAgents, 2, 2) }, "a", "b")
	for range 2 {
		p.feed("a", check.StatusDown)
		p.feed("b", check.StatusDown)
	}
	require.Equal(t, check.StatusDown, p.state().Status)
	id := p.openID()
	require.NotZero(t, id)
	outbox := p.outboxCount()

	require.NoError(t, p.e.Load(context.Background()))
	loaded := p.state()
	require.Equal(t, check.StatusDown, loaded.Status)
	p.advance(time.Minute)
	p.sweep()
	got := p.state()
	require.Equal(t, check.StatusDown, got.Status)
	require.True(t, loaded.LastResultAt.Equal(got.LastResultAt))
	requirePending(t, p.view("a"))
	requirePending(t, p.view("b"))

	p.feed("a", check.StatusDown)
	got = p.state()
	require.True(t, loaded.LastResultAt.Equal(got.LastResultAt), "no commit while a is unconfirmed")
	require.Equal(t, outbox, p.outboxCount())

	p.feed("a", check.StatusDown)
	got = p.state()
	require.Equal(t, check.StatusDown, got.Status)
	require.False(t, loaded.LastResultAt.Equal(got.LastResultAt), "committed")
	require.Equal(t, id, p.openID())
	require.Equal(t, outbox, p.outboxCount())
}

func TestProbeNewLocationDoesNotDelayQuorum(t *testing.T) {
	p := newProbeEnv(t, func(st *store.Store) *Runtime { return probeRuntime(t, st, qaAgents, 1, 1) }, "a", "b", "c")
	p.feed("a", check.StatusDown)
	p.feed("b", check.StatusDown)
	require.Equal(t, check.StatusDown, p.state().Status)
	outbox := p.outboxCount()

	p.setLocs("a", "b", "c", "d")
	p.feed("a", check.StatusDown)
	st := p.state()
	require.Equal(t, check.StatusDown, st.Status)
	require.Equal(t, "down from 2 of 4 locations: a: connect timeout; b: connect timeout", st.LastMessage)
	require.Equal(t, outbox, p.outboxCount())
	p.sweep()
	require.Equal(t, st.LastResultAt, p.state().LastResultAt)
	require.Equal(t, check.StatusDown, p.state().Status)
}

// feedMsg delivers a result of status with msg from loc at the engine
// clock, then advances the clock 10s.
func (p *probeEnv) feedMsg(loc string, status check.Status, msg string) {
	r := probeResult(status, p.clock())
	r.Message = msg
	p.e.HandleProbeResult(context.Background(), probeName, agentLoc(loc), r)
	p.advance(10 * time.Second)
}

func TestProbeUnknownOnlyLocation(t *testing.T) {
	p := newProbeEnv(t, func(st *store.Store) *Runtime { return probeRuntime(t, st, qaAgents, 2, 2) }, "a")
	p.feedMsg("a", check.StatusUnknown, "secret api_token not set on this agent")
	v := p.view("a")
	require.Equal(t, check.StatusUnknown, v.Status, v)
	require.False(t, v.Stale, v)
	require.Equal(t, "secret api_token not set on this agent", v.Message)
	require.NotNil(t, v.Since)
	st := p.state()
	require.Equal(t, check.StatusUnknown, st.Status)
	require.Equal(t, "a: secret api_token not set on this agent", st.LastMessage)
	require.Zero(t, p.openID())

	// Still unknown 30 minutes on, never pending.
	for range 30 {
		p.advance(50 * time.Second)
		p.feedMsg("a", check.StatusUnknown, "secret api_token not set on this agent")
		p.sweep()
	}
	require.Equal(t, "secret api_token not set on this agent", p.view("a").Message)
	require.Equal(t, check.StatusUnknown, p.state().Status)

	// It still debounces into a real status with the check's thresholds.
	p.feed("a", check.StatusDown)
	require.Equal(t, check.StatusUnknown, p.state().Status)
	p.feed("a", check.StatusDown)
	require.Equal(t, check.StatusDown, p.state().Status)
}

func TestProbeUnknownLocationDoesNotBlockRecovery(t *testing.T) {
	p := newProbeEnv(t, func(st *store.Store) *Runtime { return probeRuntime(t, st, qaAgents, 2, 2) }, "a", "b")
	for range 2 {
		p.feed("a", check.StatusDown)
		p.feed("b", check.StatusDown)
	}
	require.Equal(t, check.StatusDown, p.state().Status)
	require.NotZero(t, p.openID())

	require.NoError(t, p.e.Load(context.Background()))
	p.feedMsg("a", check.StatusUnknown, "probes policy: billing.qa.internal is not in allow_hosts")
	p.feed("b", check.StatusUp)
	require.Equal(t, check.StatusDown, p.state().Status, "b not yet confirmed up")
	p.feed("b", check.StatusUp)
	st := p.state()
	require.Equal(t, check.StatusUp, st.Status)
	require.Equal(t, "up from 1 of 2 locations; a: probes policy: billing.qa.internal is not in allow_hosts",
		st.LastMessage)
	require.Zero(t, p.openID())
	require.Len(t, outboxEvents(t, p.st, probeName, alert.EventResolved), 1)
}

func TestProbeUnsettledLocationStopsBlockingAfterWindow(t *testing.T) {
	p := newProbeEnv(t, func(st *store.Store) *Runtime { return probeRuntime(t, st, qaAgents, 3, 3) }, "a", "b")
	for range 3 {
		p.feed("a", check.StatusDown)
		p.feed("b", check.StatusDown)
	}
	require.Equal(t, check.StatusDown, p.state().Status)
	require.NotZero(t, p.openID())

	require.NoError(t, p.e.Load(context.Background()))
	start := p.clock()
	// window = 3*60s + 10s + 2*15s + 3*60s = 400s.
	window := 400 * time.Second
	statuses := []check.Status{check.StatusUp, check.StatusDown}
	for i := 0; p.clock().Before(start.Add(window - 30*time.Second)); i++ {
		p.feed("a", statuses[i%2]) // flaps under its thresholds: never confirmed
		p.feed("b", check.StatusUp)
		requirePending(t, p.view("a"))
		require.Equal(t, check.StatusDown, p.state().Status, "a is pending: no commit")
	}
	for i := 0; p.clock().Before(start.Add(window + 30*time.Second)); i++ {
		p.feed("a", statuses[i%2])
		p.feed("b", check.StatusUp)
	}
	v := p.view("a")
	require.Equal(t, check.StatusUnknown, v.Status, v)
	require.False(t, v.Stale, v)
	require.True(t, strings.HasPrefix(v.Message, "no steady status yet; latest: "), v.Message)
	require.Equal(t, check.StatusUp, p.state().Status)
	require.Zero(t, p.openID())
}

func TestProbeManagerNotReadyNoCommit(t *testing.T) {
	rf := qaAgents
	rf.Central = true
	p := newProbeEnv(t, func(st *store.Store) *Runtime { return probeRuntime(t, st, rf, 1, 1) }, "a", "b")
	p.feed("a", check.StatusUp)
	p.feed("b", check.StatusUp)
	before := p.state()
	require.Equal(t, check.StatusUp, before.Status)

	p.set(func(p *probeEnv) { p.ready = false })
	p.e.HandleResult(context.Background(), probeName, probeResult(check.StatusDown, p.advance(10*time.Second)))
	p.sweep()
	require.Equal(t, before, p.state())
	p.e.mu.Lock()
	ps := p.e.probes[probeName]
	p.e.mu.Unlock()
	require.NotNil(t, ps)
	require.Contains(t, ps.locs, "id-a")
	require.Contains(t, ps.locs, "id-b")

	views, _, note := p.locations()
	require.Equal(t, "agents not loaded yet", note)
	names := map[string]LocationView{}
	for _, v := range views {
		names[v.Name] = v
	}
	for _, n := range []string{"a", "b"} {
		v, ok := names[n]
		require.True(t, ok, n)
		require.Equal(t, check.StatusUnknown, v.Status)
		require.False(t, v.Stale)
		require.Equal(t, "waiting for agents to load", v.Message)
	}
}

func TestProbeShortIntervalNotStale(t *testing.T) {
	p := newProbeEnv(t, func(st *store.Store) *Runtime {
		rt := probeRuntime(t, st, qaAgents, 1, 1)
		set := rt.Settings[probeName]
		set.Interval, set.Timeout = 2*time.Second, time.Second
		rt.Settings[probeName] = set
		return rt
	}, "a")
	for batch := range 8 {
		now := p.clock()
		// Results every 2s, the newest 17s old on arrival.
		for at := now.Add(-31 * time.Second); !at.After(now.Add(-17 * time.Second)); at = at.Add(2 * time.Second) {
			p.e.HandleProbeResult(context.Background(), probeName, agentLoc("a"), probeResult(check.StatusUp, at))
		}
		require.Equal(t, check.StatusUp, p.state().Status, "batch %d", batch)
		for range 3 {
			p.advance(5 * time.Second)
			p.sweep()
			require.Equal(t, check.StatusUp, p.state().Status, "batch %d", batch)
			require.False(t, p.view("a").Stale)
		}
	}
}

func TestProbeLastLocationRetiredResolves(t *testing.T) {
	setup := func(t *testing.T) *probeEnv {
		p := newProbeEnv(t, func(st *store.Store) *Runtime { return probeRuntime(t, st, qaAgents, 1, 1) }, "a")
		p.feed("a", check.StatusDown)
		require.NotZero(t, p.openID())
		return p
	}
	t.Run("ready", func(t *testing.T) {
		p := setup(t)
		p.setLocs()
		p.sweep()
		require.Zero(t, p.openID())
		resolved := outboxEvents(t, p.st, probeName, alert.EventResolved)
		require.Len(t, resolved, 1)
		require.Equal(t, "no location: run_from matches no live agent", resolved[0].Message)
		st := p.state()
		require.Equal(t, check.StatusUnknown, st.Status)
		require.Equal(t, "no location: no live agent matches run_from.agents", st.LastMessage)
	})
	t.Run("not ready", func(t *testing.T) {
		p := setup(t)
		before := p.state()
		id := p.openID()
		p.set(func(p *probeEnv) { p.ready, p.locs = false, nil })
		p.sweep()
		require.Equal(t, id, p.openID())
		require.Equal(t, before, p.state())
		require.Empty(t, outboxEvents(t, p.st, probeName, alert.EventResolved))
	})
}

func TestProbeConcurrentChecks(t *testing.T) {
	names := []string{"p1", "p2", "p3", "p4", "p5"}
	p := newProbeEnv(t, func(st *store.Store) *Runtime { return probeRuntimeN(t, st, names, qaAgents, 1, 1) },
		"a", "b", "c")
	rt := p.rt.Load()
	var wg sync.WaitGroup
	for g := range 20 {
		wg.Go(func() {
			for i := range 5 {
				name := names[(g+i)%len(names)]
				status := check.StatusUp
				if (g+i)%3 == 0 {
					status = check.StatusDown
				}
				loc := []string{"a", "b", "c"}[g%3]
				p.e.HandleProbeResult(context.Background(), name, agentLoc(loc), probeResult(status, p.clock()))
				p.e.Locations(name, rt.Checks[name], rt.Settings[name])
				if g%5 == 0 {
					p.sweep()
				}
			}
		})
	}
	wg.Wait()
}

func TestProbeStaleWindow(t *testing.T) {
	p := newProbeEnv(t, func(st *store.Store) *Runtime { return probeRuntime(t, st, qaAgents, 1, 1) }, "a")
	last := p.clock()
	p.e.HandleProbeResult(context.Background(), probeName, agentLoc("a"), probeResult(check.StatusUp, last))
	require.Equal(t, check.StatusUp, p.state().Status)

	p.advance(3*60*time.Second + 10*time.Second + 2*15*time.Second + time.Second)
	p.sweep()
	want := "no result since " + last.UTC().Format(time.RFC3339)
	st := p.state()
	require.Equal(t, check.StatusUnknown, st.Status)
	require.Equal(t, "a: "+want, st.LastMessage)
	v := p.view("a")
	require.True(t, v.Stale)
	require.Equal(t, want, v.Message)

	p.advance(time.Minute)
	p.sweep()
	require.Equal(t, st.LastResultAt, p.state().LastResultAt, "a stable message commits nothing")
}

func TestProbeTooOld(t *testing.T) {
	run := func(t *testing.T, quorum *int) *probeEnv {
		rf := qaAgents
		rf.Quorum = quorum
		p := newProbeEnv(t, func(st *store.Store) *Runtime { return probeRuntime(t, st, rf, 1, 1) })
		p.set(func(p *probeEnv) {
			p.locs = []agents.Location{
				{Key: "id-b", Name: "b", AgentID: "id-b", Version: "1.0.0"},
				{Key: "id-old", Name: "old", AgentID: "id-old", Version: "0.4.4", TooOld: true},
			}
		})
		return p
	}
	t.Run("default quorum", func(t *testing.T) {
		p := run(t, nil)
		p.feed("b", check.StatusDown)
		require.Equal(t, check.StatusDown, p.state().Status)
		v := p.view("old")
		require.Equal(t, check.StatusUnknown, v.Status)
		require.True(t, v.Stale)
		require.Equal(t, "agent old runs 0.4.4; run_from needs 0.5.0", v.Message)
		_, q, note := p.locations()
		require.Equal(t, 1, q)
		require.Empty(t, note)
	})
	t.Run("quorum 2", func(t *testing.T) {
		p := run(t, new(2))
		p.feed("b", check.StatusDown)
		_, q, note := p.locations()
		require.Equal(t, 2, q)
		require.Equal(t, "quorum 2 cannot be reached: only 1 of 2 locations are reporting", note)
		require.Equal(t, check.StatusUnknown, p.state().Status)
	})
}

func TestProbeStoresPrefixedRows(t *testing.T) {
	p := newProbeEnv(t, func(st *store.Store) *Runtime { return probeRuntime(t, st, qaAgents, 1, 1) }, "app-qa-01")
	newest := func() (*string, []byte) {
		var msg *string
		var detail []byte
		require.NoError(t, p.st.Pool().QueryRow(context.Background(),
			`SELECT message, detail FROM results ORDER BY time DESC LIMIT 1`).Scan(&msg, &detail))
		return msg, detail
	}
	p.feed("app-qa-01", check.StatusDown)
	msg, detail := newest()
	require.NotNil(t, msg)
	require.Equal(t, "[app-qa-01] connect timeout", *msg)
	var d struct {
		Location string `json:"location"`
	}
	require.NoError(t, json.Unmarshal(detail, &d))
	require.Equal(t, "app-qa-01", d.Location)
	require.Equal(t, "app-qa-01: connect timeout", p.state().LastMessage)

	p.feed("app-qa-01", check.StatusUp)
	msg, _ = newest()
	require.Nil(t, msg)
}

func TestProbeCertHoldPerLocation(t *testing.T) {
	run := func(t *testing.T, quorum int) *probeEnv {
		rf := qaAgents
		rf.Quorum = new(quorum)
		p := newProbeEnv(t, func(st *store.Store) *Runtime { return probeRuntime(t, st, rf, 1, 1) }, "a", "b")
		at := p.clock()
		warn := check.Result{Status: check.StatusWarning, At: at, Latency: 5 * time.Millisecond,
			Message: "certificate for h expires in 3 days",
			Certs:   []check.CertInfo{{Host: "h", DaysLeft: 3, NotAfter: at.Add(72 * time.Hour)}}}
		p.e.HandleProbeResult(context.Background(), probeName, agentLoc("a"), warn)
		p.advance(10 * time.Second)
		p.feed("b", check.StatusUp)
		p.feed("a", check.StatusUp)
		p.feed("b", check.StatusUp)
		require.Equal(t, check.StatusWarning, p.view("a").Status)
		require.Equal(t, check.StatusUp, p.view("b").Status)
		return p
	}
	t.Run("quorum 1", func(t *testing.T) {
		require.Equal(t, check.StatusWarning, run(t, 1).state().Status)
	})
	t.Run("quorum 2", func(t *testing.T) {
		require.Equal(t, check.StatusUp, run(t, 2).state().Status)
	})
}

func TestProbeCentralLocation(t *testing.T) {
	rf := qaAgents
	rf.Central = true
	p := newProbeEnv(t, func(st *store.Store) *Runtime { return probeRuntime(t, st, rf, 2, 2) }, "a")
	for range 2 {
		p.e.HandleResult(context.Background(), probeName, probeResult(check.StatusDown, p.advance(10*time.Second)))
	}
	v := p.view("central")
	require.Equal(t, check.StatusDown, v.Status)
	require.Equal(t, "connect timeout", v.Message)
	requirePending(t, p.view("a"))
	require.Equal(t, check.StatusDown, p.state().Status)
	var msg string
	require.NoError(t, p.st.Pool().QueryRow(context.Background(),
		`SELECT message FROM results ORDER BY time DESC LIMIT 1`).Scan(&msg))
	require.Equal(t, "[central] connect timeout", msg)
}

func TestProbeNotLeaderStoresOnly(t *testing.T) {
	p := newProbeEnv(t, func(st *store.Store) *Runtime { return probeRuntime(t, st, qaAgents, 1, 1) }, "a", "b")
	p.set(func(p *probeEnv) { p.leader = false })
	p.feed("a", check.StatusDown)
	require.Equal(t, 1, resultCount(t, p.st, probeName))
	_, _, ok := p.e.Snapshot(probeName)
	require.False(t, ok)
	requirePending(t, p.view("a"))
	requirePending(t, p.view("b"))
	p.sweep()
	_, _, ok = p.e.Snapshot(probeName)
	require.False(t, ok)
}

func TestProbeResolveAndLoadClear(t *testing.T) {
	p := newProbeEnv(t, func(st *store.Store) *Runtime { return probeRuntime(t, st, qaAgents, 1, 1) }, "a")
	p.feed("a", check.StatusDown)
	require.Equal(t, check.StatusDown, p.view("a").Status)
	require.NoError(t, p.e.Resolve(context.Background(), probeName, "check removed from config", p.clock(), nil))
	requirePending(t, p.view("a"))

	p.feed("a", check.StatusDown)
	require.Equal(t, check.StatusDown, p.view("a").Status)
	require.NoError(t, p.e.Load(context.Background()))
	requirePending(t, p.view("a"))
}

func TestProbeRunFromRemoved(t *testing.T) {
	p := newProbeEnv(t, func(st *store.Store) *Runtime { return probeRuntime(t, st, qaAgents, 1, 1) }, "a")
	p.feed("a", check.StatusUp)
	require.Equal(t, check.StatusUp, p.state().Status)

	rt := p.rt.Load()
	c := rt.Checks[probeName]
	c.RunFrom = nil
	p.rt.Store(withCheck(rt, probeName, c))
	r := probeResult(check.StatusDown, p.advance(10*time.Second))
	r.Message = "plain down"
	p.e.HandleResult(context.Background(), probeName, r)
	st := p.state()
	require.Equal(t, check.StatusDown, st.Status)
	require.Equal(t, "plain down", st.LastMessage)
	p.e.mu.Lock()
	_, ok := p.e.probes[probeName]
	p.e.mu.Unlock()
	require.False(t, ok)

}

// probeCheckYAML is the run_from http check billing-internal against url,
// run from app-qa-* agents, plus the extra run_from lines.
func probeCheckYAML(url, extra string) string {
	return `  - name: billing-internal
    type: http
    env: qa
    severity: critical
    url: ` + url + `
    interval: 1h
    run_from:
      agents: { host: ["app-qa-*"] }
` + extra
}

// startProbeServer runs a Server with agentServerConfig and a config of
// checks, after prep (nil: nothing) has adjusted it, and waits until it
// serves. now (nil: the real clock) is the Manager's clock.
func startProbeServer(t *testing.T, checks []string, now func() time.Time, prep func(s *Server)) *agentEnv {
	t.Helper()
	st := openStore(t, testutil.NewDB(t))
	rc := newReceiver(t)
	dir := t.TempDir()
	writeConfig(t, dir, configYAML(checks, rc.URL, catchAll))
	sc := agentServerConfig()
	s := New(sc, st, configsrc.Dir{Path: dir})
	s.DispatchInterval = 50 * time.Millisecond
	s.SweepInterval = time.Hour
	if now != nil {
		s.manager = agents.NewManager(st, s.rawConfig, sc.Agents, s.engine, now)
	}
	if prep != nil {
		prep(s)
	}
	stop := startRun(t, s)
	require.Eventually(t, s.serving, waitFor, tick)
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)
	return &agentEnv{s: s, st: st, url: hs.URL, stop: stop}
}

// fakeQALocs fakes the location set of every run_from check as app-qa-01
// and app-qa-02 of 12 matched agents, with app-qa-02 silent.
func fakeQALocs(s *Server) {
	s.probeLocs = func(string) (agents.LocationSet, bool, bool) {
		return agents.LocationSet{Locations: []agents.Location{agentLoc("app-qa-01"), agentLoc("app-qa-02")},
			Matched: 12, Quorum: 1}, true, true
	}
	s.engine.silent = func(id string, _ time.Time) bool { return id == "id-app-qa-02" }
}

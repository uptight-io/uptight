package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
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

// it0 has sub-microsecond nanoseconds, so the µs truncation of seed bounds
// and window times (Judgment call t) is exercised.
var it0 = time.Date(2026, 11, 10, 12, 0, 0, 123456789, time.UTC)

// flowSet is the settings of the intermittent engine tests: the interval
// equals feed's step, so the never-confirmed seed bound is 20s.
func flowSet() config.Settings {
	return config.Settings{Interval: time.Second, Timeout: time.Second, FailThreshold: 4, RecoveryThreshold: 2,
		Intermittent: config.Intermittent{Enabled: true, Failures: 3, Of: 10}}
}

// intermittentRuntime syncs one check "flow" (env prod) of type typ with
// set and returns a Runtime routing everything to channel "hook".
func intermittentRuntime(t *testing.T, st *store.Store, typ string, set config.Settings) *Runtime {
	t.Helper()
	res, err := st.SyncChecks(context.Background(), []store.CheckRow{
		{Name: "flow", Type: typ, Env: "prod", Severity: "critical", Spec: json.RawMessage(`{}`)},
	}, time.Now())
	require.NoError(t, err)
	return &Runtime{
		Config:   &config.Config{},
		Checks:   map[string]config.Check{"flow": {Name: "flow", Type: typ, Env: "prod", Severity: "critical"}},
		Settings: map[string]config.Settings{"flow": set},
		CheckIDs: res.IDs,
		Router:   alert.NewRouter([]config.AlertRule{{Name: "all", Channels: []string{"hook"}}}, []string{"hook"}),
	}
}

// feed sends one result of name per pattern character, one second apart
// from at (d down, u up, w warning, ? unknown), and returns the next time.
func feed(e *Engine, name, pattern string, at time.Time) time.Time {
	for _, c := range pattern {
		var r check.Result
		switch c {
		case 'd':
			r = result(check.StatusDown, at)
		case 'u':
			r = result(check.StatusUp, at)
		case 'w':
			r = check.Result{Status: check.StatusWarning, At: at, Message: "slow: 900ms"}
		case '?':
			r = check.Result{Status: check.StatusUnknown, At: at, Message: "observation stale"}
		default:
			panic("feed: bad pattern " + string(c))
		}
		e.HandleResult(context.Background(), name, r)
		at = at.Add(time.Second)
	}
	return at
}

// imIn is name's last evaluated IntermittentInput.
func imIn(e *Engine, name string) eval.IntermittentInput {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.intermittentIn[name]
}

// imEnv is one store with one "flow" check and engine factory.
type imEnv struct {
	t  *testing.T
	st *store.Store
	rt *Runtime
}

func newIMEnv(t *testing.T, typ string, set config.Settings) *imEnv {
	t.Helper()
	st := openStore(t, testutil.NewDB(t))
	return &imEnv{t: t, st: st, rt: intermittentRuntime(t, st, typ, set)}
}

// engine is a new, loaded Engine on the env's store: a new leader term.
func (v *imEnv) engine() *Engine {
	v.t.Helper()
	e := NewEngine(v.st, func() *Runtime { return v.rt }, nil, "")
	require.NoError(v.t, e.Load(context.Background()))
	return e
}

func (v *imEnv) events(ev alert.Event) []alert.Notification {
	v.t.Helper()
	return outboxEvents(v.t, v.st, "flow", ev)
}

// intermittentOpened is the intermittent "opened" payloads.
func (v *imEnv) intermittentOpened() []alert.Notification {
	v.t.Helper()
	var out []alert.Notification
	for _, n := range v.events(alert.EventOpened) {
		if n.Intermittent {
			out = append(out, n)
		}
	}
	return out
}

func (v *imEnv) open() (store.Incident, bool) {
	v.t.Helper()
	open, err := v.st.OpenIncidents(context.Background())
	require.NoError(v.t, err)
	inc, ok := open["flow"]
	return inc, ok
}

const imFail = "step 1 GET / returned 500 (expected 2xx)"

func TestEngineIntermittentOpensOnce(t *testing.T) {
	v := newIMEnv(t, "http-flow", flowSet())
	e := v.engine()
	at := feed(e, "flow", "dudud", it0)
	_, ok := v.open()
	require.False(t, ok, "a streak is in progress")
	at = feed(e, "flow", "u", at)
	op := v.events(alert.EventOpened)
	require.Len(t, op, 1)
	require.True(t, op[0].Intermittent)
	require.Equal(t, check.StatusWarning, op[0].Level)
	require.Equal(t, "INTERMITTENT: flow [prod] 3 of the last 6 runs failed ("+imFail+")", op[0].Message)

	feed(e, "flow", "dudududududu", at)
	require.Len(t, v.events(alert.EventOpened), 1)
	require.Empty(t, v.events(alert.EventEscalated))
	inc, ok := v.open()
	require.True(t, ok)
	require.Equal(t, check.StatusWarning, inc.Level)
	require.True(t, inc.Intermittent)
	sn := e.SnapshotAll()["flow"]
	require.True(t, sn.Intermittent)
	require.Equal(t, inc.ID, sn.OpenID)
}

func TestEngineIntermittentOpensWhenConfirmedUp(t *testing.T) {
	v := newIMEnv(t, "http-flow", flowSet())
	e := v.engine()
	feed(e, "flow", "uu"+"dududu", it0)
	op := v.events(alert.EventOpened)
	require.Len(t, op, 1)
	require.Equal(t, "INTERMITTENT: flow [prod] 3 of the last 7 runs failed ("+imFail+")", op[0].Message)
}

func TestEngineIntermittentNotOnTwoOfTen(t *testing.T) {
	v := newIMEnv(t, "http-flow", flowSet())
	e := v.engine()
	feed(e, "flow", "uu"+"uduuuuduuuuduuuu", it0)
	_, ok := v.open()
	require.False(t, ok)
	require.Empty(t, v.events(alert.EventOpened))
}

func TestEngineIntermittentIgnoresDegraded(t *testing.T) {
	v := newIMEnv(t, "http-flow", flowSet())
	e := v.engine()
	feed(e, "flow", "uu"+"wuwuwuwuwuwu", it0)
	_, ok := v.open()
	require.False(t, ok)
}

func TestEngineHardDownNoIntermittent(t *testing.T) {
	for _, pre := range []string{"uu", ""} {
		t.Run("pre="+pre, func(t *testing.T) {
			v := newIMEnv(t, "http-flow", flowSet())
			e := v.engine()
			at := feed(e, "flow", pre+"ddd", it0)
			_, ok := v.open()
			require.False(t, ok, "no incident before fail_threshold")
			feed(e, "flow", "d", at)
			op := v.events(alert.EventOpened)
			require.Len(t, op, 1)
			require.Equal(t, check.StatusDown, op[0].Level)
			require.False(t, op[0].Intermittent)
			require.Zero(t, op[0].Supersedes)
		})
	}
}

func TestEngineIntermittentResolvesAfterExactlyTenClean(t *testing.T) {
	v := newIMEnv(t, "http-flow", flowSet())
	e := v.engine()
	at := feed(e, "flow", "uu"+"dddu", it0)
	require.Len(t, v.intermittentOpened(), 1)
	at = feed(e, "flow", "uuuuuuuu", at)
	_, ok := v.open()
	require.True(t, ok)
	require.Empty(t, v.events(alert.EventResolved))
	feed(e, "flow", "u", at)
	res := v.events(alert.EventResolved)
	require.Len(t, res, 1)
	require.True(t, res[0].Intermittent)
	require.Equal(t, "INTERMITTENT: flow [prod] cleared: the last 10 runs passed", res[0].Message)
	_, ok = v.open()
	require.False(t, ok)
	require.False(t, e.SnapshotAll()["flow"].Intermittent)
}

// TestEngineIntermittentNeverConfirmedResolvesAfterExactlyTenClean: a check
// that was flaky from its first run never confirmed a status; its clean runs
// confirm it up (recovery_threshold 2) part way through the resolve window.
// That confirmation is not a recovery from down, so the clean run before it
// still counts: the incident resolves at exactly the 10th clean run, in one
// term and across a leader restart (0.9.1 e2e found it resolving at the 11th).
func TestEngineIntermittentNeverConfirmedResolvesAfterExactlyTenClean(t *testing.T) {
	for _, restart := range []bool{false, true} {
		t.Run(map[bool]string{false: "one term", true: "restart after 4 clean"}[restart], func(t *testing.T) {
			v := newIMEnv(t, "http-flow", flowSet())
			e := v.engine()
			at := feed(e, "flow", "dudud"+"u", it0)
			require.Len(t, v.intermittentOpened(), 1)
			require.True(t, snapshot(t, e, "flow").Since.IsZero(), "never confirmed")
			at = feed(e, "flow", "d", at)
			at = feed(e, "flow", "uuuu", at)
			require.Equal(t, check.StatusUp, snapshot(t, e, "flow").Status, "the clean runs confirmed it up")
			if restart {
				e = v.engine()
			}
			at = feed(e, "flow", "uuuuu", at)
			_, ok := v.open()
			require.True(t, ok, "9 clean runs")
			require.Empty(t, v.events(alert.EventResolved))
			feed(e, "flow", "u", at)
			res := v.events(alert.EventResolved)
			require.Len(t, res, 1, "resolved at the 10th clean run")
			require.Equal(t, "INTERMITTENT: flow [prod] cleared: the last 10 runs passed", res[0].Message)
			require.Len(t, v.events(alert.EventOpened), 1)
		})
	}
}

// supersededByDown runs the supersede sequence and returns the next time,
// A's and B's ids.
func supersededByDown(t *testing.T, v *imEnv, e *Engine) (time.Time, int64, int64) {
	t.Helper()
	at := feed(e, "flow", "uu"+"dududu", it0)
	a, ok := v.open()
	require.True(t, ok)
	require.True(t, a.Intermittent)

	at = feed(e, "flow", "dddd", at)
	b, ok := v.open()
	require.True(t, ok)
	require.NotEqual(t, a.ID, b.ID)
	require.False(t, b.Intermittent)
	require.Equal(t, check.StatusDown, b.Level)
	require.Empty(t, v.events(alert.EventResolved), "A resolves quietly")
	op := v.events(alert.EventOpened)
	require.Len(t, op, 2)
	require.Equal(t, a.ID, op[1].Supersedes)
	require.Equal(t, b.ID, op[1].IncidentID)
	sn := e.SnapshotAll()["flow"]
	require.Equal(t, b.ID, sn.OpenID)
	require.False(t, sn.Intermittent)

	at = feed(e, "flow", "uu", at)
	_, ok = v.open()
	require.False(t, ok)
	res := v.events(alert.EventResolved)
	require.Len(t, res, 1)
	require.Equal(t, b.ID, res[0].IncidentID)
	return at, a.ID, b.ID
}

func TestEngineIntermittentSupersededByDown(t *testing.T) {
	v := newIMEnv(t, "http-flow", flowSet())
	supersededByDown(t, v, v.engine())
}

func TestEngineIntermittentFreshWindowAfterRecovery(t *testing.T) {
	v := newIMEnv(t, "http-flow", flowSet())
	e := v.engine()
	at, _, _ := supersededByDown(t, v, e)
	at = feed(e, "flow", "dud", at)
	_, ok := v.open()
	require.False(t, ok, "only 2 failures since the recovery")
	at = feed(e, "flow", "d", at)
	_, ok = v.open()
	require.False(t, ok, "a streak is in progress")
	feed(e, "flow", "u", at)
	inc, ok := v.open()
	require.True(t, ok)
	require.Equal(t, "INTERMITTENT: flow [prod] 3 of the last 6 runs failed ("+imFail+")", inc.Message)
}

func TestEngineIntermittentSuppressedWhileFlapping(t *testing.T) {
	set := flowSet()
	set.FailThreshold, set.RecoveryThreshold = 1, 1
	v := newIMEnv(t, "http-flow", set)
	e := v.engine()
	at := feed(e, "flow", "dudud", it0)
	require.False(t, snapshot(t, e, "flow").FlappingSince.IsZero())

	v.rt.Settings["flow"] = flowSet()
	at = feed(e, "flow", "uu", at)
	st := snapshot(t, e, "flow")
	require.Equal(t, check.StatusUp, st.Status)
	require.False(t, st.FlappingSince.IsZero())
	_, ok := v.open()
	require.False(t, ok)
	lastChange := st.Since

	feed(e, "flow", "dududu", at)
	_, ok = v.open()
	require.False(t, ok, "flapping holds it back")
	require.Empty(t, v.intermittentOpened())

	feed(e, "flow", "u", lastChange.Add(31*time.Minute))
	require.True(t, snapshot(t, e, "flow").FlappingSince.IsZero())
	inc, ok := v.open()
	require.True(t, ok)
	require.True(t, inc.Intermittent)
	require.Equal(t, "INTERMITTENT: flow [prod] 3 of the last 8 runs failed ("+imFail+")", inc.Message)
}

func TestEngineIntermittentSurvivesRestart(t *testing.T) {
	v := newIMEnv(t, "http-flow", flowSet())
	a := v.engine()
	at := feed(a, "flow", "uu"+"dud", it0)
	_, ok := v.open()
	require.False(t, ok)

	b := v.engine()
	at = feed(b, "flow", "ud", at)
	_, ok = v.open()
	require.False(t, ok)
	at = feed(b, "flow", "u", at)
	inc, ok := v.open()
	require.True(t, ok)
	require.Equal(t, "INTERMITTENT: flow [prod] 3 of the last 7 runs failed ("+imFail+")", inc.Message)

	c := v.engine()
	sn := c.SnapshotAll()["flow"]
	require.True(t, sn.Intermittent)
	require.True(t, strings.HasPrefix(sn.OpenMessage, eval.IntermittentPrefix), sn.OpenMessage)
	require.True(t, inc.OpenedAt.Equal(sn.OpenedAt))
	at = feed(c, "flow", "uuuuuuuu", at)
	require.Empty(t, v.events(alert.EventResolved))
	feed(c, "flow", "u", at)
	require.Len(t, v.events(alert.EventResolved), 1)
	require.Len(t, v.events(alert.EventOpened), 1)
}

func TestEngineIntermittentSeedNoDoubleCount(t *testing.T) {
	v := newIMEnv(t, "http-flow", flowSet())
	e := v.engine()
	feed(e, "flow", "d", it0)
	in := imIn(e, "flow")
	require.Equal(t, 1, in.Tally.Runs)
	require.Equal(t, 1, in.Tally.Failures)

	w := newIMEnv(t, "http-flow", flowSet())
	a := w.engine()
	at := feed(a, "flow", "uu"+"dud", it0)
	b := w.engine()
	at = feed(b, "flow", "u", at)
	in = imIn(b, "flow")
	require.Equal(t, 5, in.Tally.Runs)
	require.Equal(t, 2, in.Tally.Failures)
	feed(b, "flow", "du", at)
	op := w.events(alert.EventOpened)
	require.Len(t, op, 1)
	require.Equal(t, "INTERMITTENT: flow [prod] 3 of the last 7 runs failed ("+imFail+")", op[0].Message)
}

func TestEngineIntermittentResetIgnoresOldHistory(t *testing.T) {
	ctx := context.Background()
	v := newIMEnv(t, "http-flow", flowSet())
	e := v.engine()
	at := feed(e, "flow", "dudud", it0)
	_, ok := v.open()
	require.False(t, ok)
	require.NoError(t, e.Resolve(ctx, "flow", "config removed", at, nil))
	at = feed(e, "flow", "u", at.Add(time.Second))
	require.Empty(t, v.events(alert.EventOpened), "the window restarted at the reset")
	feed(e, "flow", "dududu", at)
	op := v.events(alert.EventOpened)
	require.Len(t, op, 1)
	require.Equal(t, "INTERMITTENT: flow [prod] 3 of the last 7 runs failed ("+imFail+")", op[0].Message)

	// Failover: the new leader has no reset time; the never-confirmed seed
	// reaches back only 2 × of × interval.
	w := newIMEnv(t, "http-flow", flowSet())
	a := w.engine()
	at = feed(a, "flow", "ddd", it0)
	require.NoError(t, a.Resolve(ctx, "flow", "config removed", at, nil))
	b := w.engine()
	feed(b, "flow", "u", it0.Add(time.Hour))
	require.Empty(t, w.events(alert.EventOpened))
	in := imIn(b, "flow")
	require.Equal(t, 1, in.Tally.Runs)
	require.Zero(t, in.Tally.Failures)
}

func TestEngineIntermittentSeedFailureIsSafe(t *testing.T) {
	v := newIMEnv(t, "http-flow", flowSet())
	a := v.engine()
	at := feed(a, "flow", "uu"+"dddu", it0)
	require.Len(t, v.intermittentOpened(), 1)

	orig := seedResults
	t.Cleanup(func() { seedResults = orig })
	seedResults = func(*store.Store, context.Context, int64, store.ResultQuery) ([]store.ResultRecord, error) {
		return nil, errors.New("seed failed")
	}
	b := v.engine()
	at = feed(b, "flow", "uuuuuuuuu", at)
	require.Empty(t, v.events(alert.EventResolved), "a 9-run window is never clean")
	feed(b, "flow", "u", at)
	require.Len(t, v.events(alert.EventResolved), 1)
}

func TestEngineIntermittentOffResolves(t *testing.T) {
	v := newIMEnv(t, "http-flow", flowSet())
	e := v.engine()
	at := feed(e, "flow", "uu"+"dddu", it0)
	require.Len(t, v.intermittentOpened(), 1)
	set := flowSet()
	set.Intermittent.Enabled = false
	v.rt.Settings["flow"] = set
	feed(e, "flow", "u", at)
	res := v.events(alert.EventResolved)
	require.Len(t, res, 1)
	require.Equal(t, "INTERMITTENT: flow [prod] cleared: intermittent detection is off for this check", res[0].Message)
}

func TestEngineIntermittentDefaultOffForHTTP(t *testing.T) {
	for _, tc := range []struct {
		typ  string
		open bool
	}{{"http", false}, {"http-flow", true}} {
		t.Run(tc.typ, func(t *testing.T) {
			set := config.Effective(config.Defaults{}, config.Check{Type: tc.typ})
			set.FailThreshold = 4
			v := newIMEnv(t, tc.typ, set)
			e := v.engine()
			at := feed(e, "flow", "uu"+"dudud", it0)
			_, ok := v.open()
			require.False(t, ok)
			at = feed(e, "flow", "u", at)
			_, ok = v.open()
			require.Equal(t, tc.open, ok)
			feed(e, "flow", "dud", at)
			require.Len(t, v.events(alert.EventOpened), map[bool]int{false: 0, true: 1}[tc.open])
		})
	}
}

func TestEngineIntermittentMutedIsHeld(t *testing.T) {
	v := newIMEnv(t, "http-flow", flowSet())
	e := v.engine()
	e.muted = func(string, config.Check, []string, time.Time) bool { return true }
	feed(e, "flow", "uu"+"dddu", it0)
	inc, ok := v.open()
	require.True(t, ok)
	require.True(t, inc.Intermittent)
	require.Equal(t, string(alert.EventOpened), inc.HeldEvent)
	require.Empty(t, v.events(alert.EventOpened))
}

func TestEngineNoDataSupersedesIntermittent(t *testing.T) {
	v := newIMEnv(t, "http-flow", flowSet())
	e := v.engine()
	at := feed(e, "flow", "uu"+"dddu", it0)
	a, ok := v.open()
	require.True(t, ok)
	require.True(t, a.Intermittent)
	feed(e, "flow", "????", at)
	b, ok := v.open()
	require.True(t, ok)
	require.NotEqual(t, a.ID, b.ID)
	require.False(t, b.Intermittent)
	require.Equal(t, check.StatusWarning, b.Level)
	require.True(t, strings.HasPrefix(b.Message, "no data:"), b.Message)
	op := v.events(alert.EventOpened)
	require.Len(t, op, 2)
	require.Equal(t, a.ID, op[1].Supersedes)
}

// imProbeEnv is a probe env with locations a, b, c (quorum 2), interval
// 10s, thresholds 4/2 and detection on (the probe check is type http).
func imProbeEnv(t *testing.T) *probeEnv {
	t.Helper()
	p := newProbeEnv(t, func(st *store.Store) *Runtime {
		rt := probeRuntime(t, st, qaAgents, 4, 2)
		set := rt.Settings[probeName]
		set.Interval = 10 * time.Second
		set.Intermittent = config.Intermittent{Enabled: true, Failures: 3, Of: 10}
		rt.Settings[probeName] = set
		return rt
	}, "a", "b", "c")
	p.set(func(p *probeEnv) { p.now = it0 })
	return p
}

func (p *probeEnv) round(a, b, c check.Status) {
	p.feed("a", a)
	p.feed("b", b)
	p.feed("c", c)
}

func probeEvents(t *testing.T, p *probeEnv, ev alert.Event) []alert.Notification {
	t.Helper()
	return outboxEvents(t, p.st, probeName, ev)
}

// probeIntermittentOpen confirms up, lets a alternate for 6 rounds, then
// a and b, and returns the opened intermittent incident.
func probeIntermittentOpen(t *testing.T, p *probeEnv) store.Incident {
	t.Helper()
	up, down := check.StatusUp, check.StatusDown
	for range 2 {
		p.round(up, up, up)
	}
	require.Equal(t, check.StatusUp, p.state().Status)
	for i := range 6 {
		p.round(map[bool]check.Status{true: down, false: up}[i%2 == 0], up, up)
	}
	require.Zero(t, p.openID(), "one tripped location is below quorum")
	for i := range 6 {
		s := map[bool]check.Status{true: down, false: up}[i%2 == 0]
		p.round(s, s, up)
	}
	op := probeEvents(t, p, alert.EventOpened)
	require.Len(t, op, 1)
	require.True(t, op[0].Intermittent)
	require.Contains(t, op[0].Message, " at 2 of 3 locations (")
	require.True(t, strings.Contains(op[0].Message, "a: ") || strings.Contains(op[0].Message, "b: "), op[0].Message)
	open, err := p.st.OpenIncidents(context.Background())
	require.NoError(t, err)
	inc, ok := open[probeName]
	require.True(t, ok)
	require.True(t, inc.Intermittent)
	return inc
}

func TestEngineProbeIntermittentQuorum(t *testing.T) {
	p := imProbeEnv(t)
	probeIntermittentOpen(t, p)
	for range 10 {
		p.round(check.StatusUp, check.StatusUp, check.StatusUp)
	}
	require.Len(t, probeEvents(t, p, alert.EventResolved), 1)
	require.Zero(t, p.openID())
	require.Len(t, probeEvents(t, p, alert.EventOpened), 1)
}

func TestEngineProbeIntermittentStaleLocationsDoNotClear(t *testing.T) {
	p := imProbeEnv(t)
	probeIntermittentOpen(t, p)
	for range 12 {
		p.feed("c", check.StatusUp)
	}
	views, _, _ := p.locations()
	stale := 0
	for _, v := range views {
		if v.Stale {
			stale++
		}
	}
	require.Equal(t, 2, stale)
	require.NotZero(t, p.openID())
	require.Empty(t, probeEvents(t, p, alert.EventResolved))
}

func TestEngineProbeIntermittentAfterFailover(t *testing.T) {
	p := imProbeEnv(t)
	probeIntermittentOpen(t, p)
	up := check.StatusUp
	for range 4 {
		p.round(up, up, up)
	}
	require.Empty(t, probeEvents(t, p, alert.EventResolved))

	a := p.e
	b := NewEngine(p.st, p.rt.Load, nil, "")
	b.fence, b.locs, b.silent, b.pushInterval, b.now = a.fence, a.locs, a.silent, a.pushInterval, a.now
	require.NoError(t, b.Load(context.Background()))
	p.e = b
	resolvedAt := 0
	for i := 5; i <= 12; i++ {
		p.round(up, up, up)
		if resolvedAt == 0 && len(probeEvents(t, p, alert.EventResolved)) > 0 {
			resolvedAt = i
		}
	}
	require.Contains(t, []int{9, 10}, resolvedAt, "the seed counted A's rounds")
	require.Len(t, probeEvents(t, p, alert.EventOpened), 1)
	require.Len(t, probeEvents(t, p, alert.EventResolved), 1)
}

// TestEngineProbeIntermittentIgnores090History: 0.9.0 stored a run_from
// check's down rows with detail.location but its up rows with no detail.
// A 0.9.1 leader seeding from that history must not file only the old
// failures under the location (a window of [d,d,d,u,u] would open a false
// INTERMITTENT); it ignores everything up to the newest location-less row.
func TestEngineProbeIntermittentIgnores090History(t *testing.T) {
	ctx := context.Background()
	p := newProbeEnv(t, func(st *store.Store) *Runtime {
		rt := probeRuntime(t, st, qaAgents, 4, 2)
		set := rt.Settings[probeName]
		set.Interval = 10 * time.Second
		set.Intermittent = config.Intermittent{Enabled: true, Failures: 3, Of: 10}
		rt.Settings[probeName] = set
		return rt
	}, "a")
	p.set(func(p *probeEnv) { p.now = it0 })
	for range 3 {
		p.feed("a", check.StatusUp)
	}
	require.Equal(t, check.StatusUp, p.state().Status)

	// 50 runs as 0.9.0 wrote them: 3 isolated 502s (6%) among up rows.
	id := p.rt.Load().CheckIDs[probeName]
	for i := range 50 {
		row := store.ResultRow{Time: p.clock(), CheckID: id, Status: check.StatusUp, LatencyMS: 5,
			Message: "[a] 200 · 5ms"}
		if i == 5 || i == 22 || i == 40 {
			row.Status, row.Message = check.StatusDown, "[a] status 502, expected 200"
			row.Detail = json.RawMessage(`{"steps":[],"certs":[],"location":"a"}`)
		}
		require.NoError(t, p.st.InsertResult(ctx, row))
		p.advance(10 * time.Second)
	}

	// Upgrade: a 0.9.1 leader loads and the location reports again.
	a := p.e
	b := NewEngine(p.st, p.rt.Load, nil, "")
	b.fence, b.locs, b.silent, b.pushInterval, b.now = a.fence, a.locs, a.silent, a.pushInterval, a.now
	require.NoError(t, b.Load(ctx))
	p.e = b
	for range 8 {
		p.feed("a", check.StatusUp)
	}
	require.Equal(t, check.StatusUp, p.state().Status)
	require.Zero(t, p.openID())
	require.Empty(t, probeEvents(t, p, alert.EventOpened))

	// History written by 0.9.1 still counts: 3 failures in the next runs open.
	for i := range 6 {
		p.feed("a", map[bool]check.Status{true: check.StatusDown, false: check.StatusUp}[i%2 == 0])
	}
	op := probeEvents(t, p, alert.EventOpened)
	require.Len(t, op, 1)
	require.True(t, op[0].Intermittent)
}

func TestProbeUpRowKeepsLocationOnly(t *testing.T) {
	ctx := context.Background()
	p := newProbeEnv(t, func(st *store.Store) *Runtime { return probeRuntime(t, st, qaAgents, 1, 1) }, "a")
	p.feed("a", check.StatusUp)
	id := p.rt.Load().CheckIDs[probeName]
	recs, err := p.st.QueryResults(ctx, id, store.ResultQuery{Limit: 1, To: time.Now().Add(time.Hour)})
	require.NoError(t, err)
	require.Len(t, recs, 1)
	require.JSONEq(t, `{"location":"a"}`, string(recs[0].Detail))
	require.Empty(t, recs[0].Message)
	b, err := json.Marshal(resultView(recs[0], "http"))
	require.NoError(t, err)
	var got map[string]any
	require.NoError(t, json.Unmarshal(b, &got))
	require.Equal(t, []any{}, got["steps"])
	require.Equal(t, []any{}, got["certs"])
	require.Nil(t, got["disk"])
	require.Nil(t, got["host"])
	require.Equal(t, "", got["message"])
	require.NotContains(t, got, "location")

	// A plain check's up row still has no detail.
	v := newIMEnv(t, "http", flowSet())
	e := v.engine()
	feed(e, "flow", "u", it0)
	var detail []byte
	require.NoError(t, v.st.Pool().QueryRow(ctx, `SELECT detail FROM results ORDER BY time DESC LIMIT 1`).Scan(&detail))
	require.Nil(t, detail)
}

func TestIntermittentLimitsMatchEval(t *testing.T) {
	require.Equal(t, config.MaxIntermittentOf, eval.MaxIntermittentOf)
	require.Equal(t, eval.IntermittentSpec{Enabled: true, Failures: 3, Of: 10},
		eval.IntermittentSpec(config.Intermittent{Enabled: true, Failures: 3, Of: 10}))
}

func TestJobVersionIgnoresIntermittent(t *testing.T) {
	c := config.Check{Name: "flow", Type: "http-flow", URL: "http://x/"}
	set := flowSet()
	base, err := jobVersion(c, set)
	require.NoError(t, err)

	c2 := c
	c2.Intermittent = &config.IntermittentPatch{Enabled: new(false), Of: new(20)}
	set2 := set
	set2.Intermittent = config.Intermittent{Enabled: false, Failures: 5, Of: 20}
	got, err := jobVersion(c2, set2)
	require.NoError(t, err)
	require.Equal(t, base, got)

	set3 := set
	set3.Interval = 2 * time.Second
	got, err = jobVersion(c, set3)
	require.NoError(t, err)
	require.NotEqual(t, base, got)
}

// intermittentServer runs a server with an hourly http check "site"
// (intermittent on, fail_threshold 4) in service "web", waits for the
// scheduler's first result and returns it with its API server.
func intermittentServer(t *testing.T) (*Server, *httptest.Server, *store.Store) {
	t.Helper()
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusOK)
	rc := newReceiver(t)
	dir := t.TempDir()
	c := strings.NewReplacer("interval: 200ms", "interval: 1h",
		"fail_threshold: 2", "fail_threshold: 4\n    intermittent: {enabled: true}").Replace(checkYAML("site", tg.URL))
	writeConfig(t, dir, configYAML([]string{c}, rc.URL, catchAll)+`services:
  - name: web
    display: Web
    members:
      checks: [site]
`)
	s := New(serverConfig(), st, configsrc.Dir{Path: dir})
	s.DispatchInterval = time.Hour
	startRun(t, s)
	require.Eventually(t, s.serving, waitFor, tick)
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)
	require.Eventually(t, func() bool {
		st, _, ok := s.engine.Snapshot("site")
		return ok && !st.LastResultAt.IsZero()
	}, waitFor, tick)
	return s, hs, st
}

// feedSite sends site one result per pattern character (u/d), one minute
// apart from at, with message x on down results.
func feedSite(s *Server, pattern string, at time.Time) time.Time {
	for _, c := range pattern {
		r := check.Result{Status: check.StatusUp, At: at}
		if c == 'd' {
			r = check.Result{Status: check.StatusDown, At: at, Message: "x"}
		}
		s.engine.HandleResult(context.Background(), "site", r)
		at = at.Add(time.Minute)
	}
	return at
}

func TestCheckStatusIntermittent(t *testing.T) {
	s, hs, st := intermittentServer(t)

	var raw map[string]any
	getJSON(t, hs.URL, "/api/v1/checks/site", &raw)
	require.Contains(t, raw, "intermittent")
	require.Nil(t, raw["intermittent"])
	require.Equal(t, false, raw["check"].(map[string]any)["intermittent"])

	feedSite(s, "u"+"dududu", time.Now().Add(time.Minute))
	open, err := st.OpenIncidents(context.Background())
	require.NoError(t, err)
	inc, ok := open["site"]
	require.True(t, ok)
	require.True(t, inc.Intermittent)

	var rows []CheckStatus
	getJSON(t, hs.URL, "/api/v1/checks", &rows)
	var row CheckStatus
	for _, r := range rows {
		if r.Name == "site" {
			row = r
		}
	}
	require.Equal(t, check.StatusWarning, row.Status)
	require.Equal(t, "warning", row.StatusLabel)
	require.True(t, row.Intermittent)
	require.True(t, strings.HasPrefix(row.Message, "INTERMITTENT: site ["), row.Message)
	require.NotNil(t, row.Since)
	require.True(t, inc.OpenedAt.Equal(*row.Since), "since %v, opened %v", *row.Since, inc.OpenedAt)

	var d CheckDetail
	getJSON(t, hs.URL, "/api/v1/checks/site", &d)
	require.NotNil(t, d.Intermittent)
	require.Equal(t, 3, d.Intermittent.Failures)
	require.Equal(t, 7, d.Intermittent.Runs)
	require.Equal(t, 10, d.Intermittent.Of)
	require.Equal(t, "x", d.Intermittent.LastFailure)
	require.NotNil(t, d.Intermittent.LastFailureAt)
	require.NotNil(t, d.Check.OpenIncidentID)
	require.Equal(t, *d.Check.OpenIncidentID, d.Intermittent.IncidentID)
	require.Equal(t, inc.Message, d.Intermittent.Message)
	require.Equal(t, CheckIntermittent{Enabled: true, Failures: 3, Of: 10}, d.Settings.Intermittent)
	require.Equal(t, check.StatusWarning, d.Check.Status)

	var svcs []ServiceStatus
	getJSON(t, hs.URL, "/api/v1/services", &svcs)
	require.Len(t, svcs, 1)
	require.Equal(t, "up", svcs[0].Status)
	require.Equal(t, []MemberStatus{{Check: "site", Status: check.StatusUp}}, svcs[0].Members)

	var dash DashboardView
	getJSON(t, hs.URL, "/api/v1/dashboard?view=service", &dash)
	var g *DashboardGroup
	for i := range dash.Groups {
		if dash.Groups[i].Key == "service:web" {
			g = &dash.Groups[i]
		}
	}
	require.NotNil(t, g, "%+v", dash.Groups)
	// The operator's dashboard rolls the service up from its rows: one
	// member in warning makes it degraded (Judgment call h).
	require.Equal(t, "degraded", g.Status)

	var sum SummaryView
	getJSON(t, hs.URL, "/api/v1/summary", &sum)
	require.Equal(t, 1, sum.Warning)
}

func TestIncidentKind(t *testing.T) {
	s, hs, st := intermittentServer(t)
	at := feedSite(s, "u"+"dududu", time.Now().Add(time.Minute))
	open, err := st.OpenIncidents(context.Background())
	require.NoError(t, err)
	a := open["site"]
	require.True(t, a.Intermittent)
	feedSite(s, "dddd", at)
	open, err = st.OpenIncidents(context.Background())
	require.NoError(t, err)
	b := open["site"]
	require.False(t, b.Intermittent)
	require.NotEqual(t, a.ID, b.ID)

	want := map[int64]string{a.ID: "intermittent", b.ID: "status"}
	for _, url := range []string{"/api/v1/incidents?state=all", "/api/v1/checks/site/incidents"} {
		var list listResponse[IncidentView]
		getJSON(t, hs.URL, url, &list)
		got := map[int64]string{}
		for _, v := range list.Items {
			got[v.ID] = v.Kind
		}
		require.Equal(t, want, got, url)
	}
	for id, kind := range want {
		var det struct {
			Incident IncidentView `json:"incident"`
		}
		getJSON(t, hs.URL, "/api/v1/incidents/"+strconvI(id), &det)
		require.Equal(t, kind, det.Incident.Kind)
	}
}

func strconvI(id int64) string {
	b, _ := json.Marshal(id)
	return string(b)
}

// TestEngineProbeIntermittentRejoinKeepsLiveWindow: a location that leaves
// the set and comes back in the same term, under its key or re-enrolled
// under a new one, continues from its live window, not from the term-start
// seed (which would bring back failures that had already left the window).
// The re-enrolled key may also replace the old one within a single combine
// pass (samePass), or send its first result before any combine dropped the
// old key (resultFirst).
func TestEngineProbeIntermittentRejoinKeepsLiveWindow(t *testing.T) {
	for _, tc := range []struct {
		name, key             string
		samePass, resultFirst bool
	}{
		{name: "id-a", key: "id-a"},
		{name: "id-a2", key: "id-a2"},
		{name: "id-a2-same-pass", key: "id-a2", samePass: true},
		{name: "id-a2-result-first", key: "id-a2", resultFirst: true},
	} {
		key := tc.key
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			p := newProbeEnv(t, func(st *store.Store) *Runtime {
				rf := qaAgents
				rf.Quorum = new(1)
				rt := probeRuntime(t, st, rf, 4, 2)
				set := rt.Settings[probeName]
				set.Interval = 10 * time.Second
				set.Intermittent = config.Intermittent{Enabled: true, Failures: 3, Of: 10}
				rt.Settings[probeName] = set
				return rt
			}, "a", "b")
			p.set(func(p *probeEnv) { p.now = it0 })
			up, down := check.StatusUp, check.StatusDown
			for range 2 {
				p.feed("a", up)
				p.feed("b", up)
			}
			require.Equal(t, check.StatusUp, p.state().Status)
			for _, s := range []check.Status{down, up, up, down, up, up} {
				p.feed("a", s)
				p.feed("b", up)
			}
			require.Zero(t, p.openID())

			// Failover: B seeds a's 2 failures, then 20 clean rounds push
			// them out of a's window.
			a := p.e
			b := NewEngine(p.st, p.rt.Load, nil, "")
			b.fence, b.locs, b.silent, b.pushInterval, b.now = a.fence, a.locs, a.silent, a.pushInterval, a.now
			require.NoError(t, b.Load(ctx))
			p.e = b
			for range 20 {
				p.feed("a", up)
				p.feed("b", up)
			}

			// a leaves the set for a round and comes back as key, or is
			// replaced by key directly.
			if !tc.samePass && !tc.resultFirst {
				p.setLocs("b")
				p.feed("b", up)
				p.sweep()
			}
			back := agentLoc("a")
			back.Key, back.AgentID = key, key
			p.set(func(p *probeEnv) { p.locs = []agents.Location{back, agentLoc("b")} })
			if !tc.resultFirst {
				p.sweep()
			}
			for _, s := range []check.Status{up, up, down, up} {
				p.e.HandleProbeResult(ctx, probeName, back, probeResult(s, p.clock()))
				p.advance(10 * time.Second)
				p.feed("b", up)
			}
			require.Zero(t, p.openID(), "a's last 10 runs hold 1 failure")
			require.Empty(t, probeEvents(t, p, alert.EventOpened))
		})
	}
}

package server

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/agents"
	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/eval"
	"uptight.io/uptight/internal/secrets"
	"uptight.io/uptight/internal/store"
	"uptight.io/uptight/internal/testutil"
)

// engineRuntime syncs one http check "site" (fail 2, recovery 2) and returns
// a Runtime routing everything to channel "hook".
func engineRuntime(t *testing.T, st *store.Store, scrub *secrets.Scrubber) *Runtime {
	t.Helper()
	site := config.Check{Name: "site", Type: "http", Env: "prod", Severity: "critical"}
	res, err := st.SyncChecks(context.Background(), []store.CheckRow{
		{Name: "site", Type: "http", Env: "prod", Severity: "critical", Spec: json.RawMessage(`{}`)},
	}, time.Now())
	require.NoError(t, err)
	return &Runtime{
		Config:   &config.Config{},
		Checks:   map[string]config.Check{"site": site},
		Settings: map[string]config.Settings{"site": {FailThreshold: 2, RecoveryThreshold: 2}},
		CheckIDs: res.IDs,
		Router:   alert.NewRouter([]config.AlertRule{{Name: "all", Channels: []string{"hook"}}}, []string{"hook"}),
		Scrubber: scrub,
	}
}

func result(status check.Status, at time.Time) check.Result {
	r := check.Result{Status: status, At: at, Latency: 5 * time.Millisecond}
	if status != check.StatusUp {
		r.Message = "step 1 GET / returned 500 (expected 2xx)"
		r.Steps = []check.StepResult{{Index: 1, Method: "GET", URL: "http://x/", HTTPStatus: 500, Status: status}}
	}
	return r
}

func TestEngineRestartKeepsIncidentAndStreak(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	rt := engineRuntime(t, st, nil)
	getRT := func() *Runtime { return rt }
	ctx := context.Background()

	a := NewEngine(st, getRT, nil, "")
	require.NoError(t, a.Load(ctx))
	t0 := time.Now().Truncate(time.Millisecond)
	a.HandleResult(context.Background(), "site", result(check.StatusDown, t0))
	a.HandleResult(context.Background(), "site", result(check.StatusDown, t0.Add(time.Second)))
	requireExactlyOne(t, func() int { return len(outboxEvents(t, st, "site", alert.EventOpened)) }, "opened")
	a.HandleResult(context.Background(), "site", result(check.StatusUp, t0.Add(2*time.Second)))
	require.Empty(t, outboxEvents(t, st, "site", alert.EventResolved))

	open, err := st.OpenIncidents(ctx)
	require.NoError(t, err)
	inc, ok := open["site"]
	require.True(t, ok)

	b := NewEngine(st, getRT, nil, "")
	require.NoError(t, b.Load(ctx))
	state, openID, ok := b.Snapshot("site")
	require.True(t, ok)
	require.Equal(t, check.StatusDown, state.Status)
	require.True(t, inc.OpenedAt.Equal(state.Since), "since %v, opened %v", state.Since, inc.OpenedAt)
	require.Equal(t, inc.ID, openID)

	b.HandleResult(context.Background(), "site", result(check.StatusUp, t0.Add(3*time.Second)))
	requireExactlyOne(t, func() int { return len(outboxEvents(t, st, "site", alert.EventResolved)) }, "resolved")
	require.Len(t, outboxEvents(t, st, "site", alert.EventOpened), 1)
}

func TestEngineDropsUnknownCheckAndScrubs(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	rt := engineRuntime(t, st, secrets.NewScrubber([]string{"hunter22"}))
	var live *Runtime
	e := NewEngine(st, func() *Runtime { return live }, nil, "https://uptight.example.com")
	require.NoError(t, e.Load(context.Background()))
	now := time.Now()

	// No runtime yet, then a check the runtime does not know: both dropped.
	e.HandleResult(context.Background(), "site", result(check.StatusDown, now))
	live = rt
	e.HandleResult(context.Background(), "ghost", result(check.StatusDown, now))
	_, _, ok := e.Snapshot("ghost")
	require.False(t, ok)
	_, _, ok = e.Snapshot("site")
	require.False(t, ok)

	r := result(check.StatusDown, now)
	r.Message = "token hunter22 rejected"
	r.Steps[0].URL = "http://x/?k=hunter22"
	r.Steps[0].Body = "echo hunter22"
	e.HandleResult(context.Background(), "site", r)

	var msg, detail string
	require.NoError(t, st.Pool().QueryRow(context.Background(),
		`SELECT message, detail::text FROM results`).Scan(&msg, &detail))
	require.Equal(t, "token [redacted] rejected", msg)
	require.NotContains(t, detail, "hunter22")
	require.Contains(t, detail, `"steps"`)
	require.Contains(t, detail, `"certs"`)
	state, _, ok := e.Snapshot("site")
	require.True(t, ok)
	require.Equal(t, "token [redacted] rejected", state.LastMessage)
}

func TestEngineNULBodyStillOpensIncident(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	rt := engineRuntime(t, st, nil)
	e := NewEngine(st, func() *Runtime { return rt }, nil, "")
	require.NoError(t, e.Load(context.Background()))
	t0 := time.Now()
	for i := range 2 {
		r := result(check.StatusDown, t0.Add(time.Duration(i)*time.Second))
		r.Message = "step 1 GET / returned 500\x00 (expected 2xx)"
		r.Steps[0].Body = "bin\x00ary\x01"
		r.Steps[0].Message = "m\x00"
		r.Steps[0].URL = "http://x/\x00"
		e.HandleResult(context.Background(), "site", r)
	}
	requireExactlyOne(t, func() int { return len(outboxEvents(t, st, "site", alert.EventOpened)) }, "opened")
	n := outboxEvents(t, st, "site", alert.EventOpened)[0]
	require.Equal(t, "step 1 GET / returned 500� (expected 2xx)", n.Message)
	require.Equal(t, "bin�ary�", n.Steps[0].Body)
	var stored int
	require.NoError(t, st.Pool().QueryRow(context.Background(), `SELECT count(*) FROM results`).Scan(&stored))
	require.Equal(t, 2, stored)
}

func TestEngineRetriesEvaluationWithoutSteps(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	rt := engineRuntime(t, st, nil)
	e := NewEngine(st, func() *Runtime { return rt }, nil, "")
	ctx := context.Background()
	require.NoError(t, e.Load(ctx))
	// Any outbox payload carrying steps is rejected by the database.
	_, err := st.Pool().Exec(ctx, `CREATE FUNCTION fail_steps() RETURNS trigger LANGUAGE plpgsql AS
		$$ BEGIN RAISE EXCEPTION 'injected steps failure'; END $$`)
	require.NoError(t, err)
	_, err = st.Pool().Exec(ctx, `CREATE TRIGGER fail_steps BEFORE INSERT ON outbox FOR EACH ROW
		WHEN (NEW.payload ? 'steps') EXECUTE FUNCTION fail_steps()`)
	require.NoError(t, err)

	t0 := time.Now()
	e.HandleResult(context.Background(), "site", result(check.StatusDown, t0))
	e.HandleResult(context.Background(), "site", result(check.StatusDown, t0.Add(time.Second)))
	opened := outboxEvents(t, st, "site", alert.EventOpened)
	require.Len(t, opened, 1)
	require.Empty(t, opened[0].Steps)
	_, openID, _ := e.Snapshot("site")
	require.NotZero(t, openID)
}

func TestEngineDBCallsTimeOut(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	rt := engineRuntime(t, st, nil)
	e := NewEngine(st, func() *Runtime { return rt }, nil, "")
	ctx := context.Background()
	require.NoError(t, e.Load(ctx))
	old := dbTimeout
	dbTimeout = 300 * time.Millisecond
	t.Cleanup(func() { dbTimeout = old })

	// Hold a lock that blocks every check_state write.
	tx, err := st.Pool().Begin(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback(ctx) })
	_, err = tx.Exec(ctx, `LOCK TABLE check_state IN ACCESS EXCLUSIVE MODE`)
	require.NoError(t, err)

	done := make(chan struct{})
	go func() {
		e.HandleResult(context.Background(), "site", result(check.StatusDown, time.Now()))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		_ = tx.Rollback(ctx)
		<-done
		t.Fatal("HandleResult blocked on a hung database")
	}
}

// registryFixture syncs one agent check "web1:pm2:worker-queue" and returns a
// Runtime that does not know it, with services and a service-routed rule, plus
// a Registry that does.
func registryFixture(t *testing.T, st *store.Store) (*Runtime, *agents.Registry) {
	t.Helper()
	const name = "web1:pm2:worker-queue"
	res, err := st.SyncAgentChecks(context.Background(), "A", []store.AgentCheckRow{
		{Name: name, Type: "pm2", Env: "prod", Severity: "critical", Spec: json.RawMessage(`{}`)},
	}, time.Now())
	require.NoError(t, err)
	c := config.Check{Name: name, Type: "pm2", Env: "prod", Severity: "critical",
		Tags: map[string]string{"host": "web1", "agent": "A"}}
	reg := agents.NewRegistry(map[string]agents.CheckInfo{name: {
		Check: c, Settings: config.Effective(config.Defaults{}, c), ID: res.IDs[name], AgentID: "A",
		Source: "discovered", Kind: "pm2", Identity: "worker-queue",
	}})
	rt := engineRuntime(t, st, nil)
	rt.Services = agents.CompileServices([]config.Service{{Name: "order-processing", Display: "Orders",
		Members: config.ServiceMembers{Checks: config.StringList{"*:pm2:worker-queue"}}}})
	rt.Router = alert.NewRouter([]config.AlertRule{
		{Name: "orders", Match: config.Match{Service: config.StringList{"order-processing"}}, Channels: []string{"orders"}},
		{Name: "web1", Match: config.Match{Tags: map[string]config.StringList{"host": {"web1"}}}, Channels: []string{"web1"}},
	}, []string{"orders", "web1"})
	return rt, reg
}

func TestEngineHandlesRegistryCheck(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	rt, reg := registryFixture(t, st)
	e := NewEngine(st, func() *Runtime { return rt }, func() *agents.Registry { return reg }, "")
	ctx := context.Background()
	require.NoError(t, e.Load(ctx))
	const name = "web1:pm2:worker-queue"

	t0 := time.Now()
	for i := range 2 {
		e.HandleResult(context.Background(), name, result(check.StatusDown, t0.Add(time.Duration(i)*time.Second)))
	}
	require.Empty(t, outboxEvents(t, st, name, alert.EventOpened), "opened before the third down")
	e.HandleResult(context.Background(), name, result(check.StatusDown, t0.Add(2*time.Second)))
	opened := outboxEvents(t, st, name, alert.EventOpened)
	require.Len(t, opened, 2) // one per routed channel
	require.Equal(t, name, opened[0].Check)
	require.Equal(t, "pm2", opened[0].Type)

	var channels []string
	rows, err := st.Pool().Query(ctx, `SELECT channel FROM outbox WHERE payload->>'check' = $1 ORDER BY channel`, name)
	require.NoError(t, err)
	for rows.Next() {
		var ch string
		require.NoError(t, rows.Scan(&ch))
		channels = append(channels, ch)
	}
	require.NoError(t, rows.Err())
	require.Equal(t, []string{"orders", "web1"}, channels, "routed by service and tags")

	var stored int
	require.NoError(t, st.Pool().QueryRow(ctx, `SELECT count(*) FROM results r JOIN checks c ON c.id = r.check_id
		WHERE c.name = $1`, name).Scan(&stored))
	require.Equal(t, 3, stored)
	_, openID, ok := e.Snapshot(name)
	require.True(t, ok)
	require.NotZero(t, openID)
}

func TestEngineRecordHistoryNoIncident(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	rt, reg := registryFixture(t, st)
	e := NewEngine(st, func() *Runtime { return rt }, func() *agents.Registry { return reg }, "")
	ctx := context.Background()
	require.NoError(t, e.Load(ctx))
	const name = "web1:pm2:worker-queue"

	t0 := time.Now()
	for i := range 5 {
		r := result(check.StatusDown, t0.Add(time.Duration(i)*time.Second))
		r.Message = "worker-queue stopped\x00"
		e.RecordHistory(context.Background(), name, r)
	}
	e.RecordHistory(context.Background(), "ghost", result(check.StatusDown, t0))

	var stored int
	var msg string
	require.NoError(t, st.Pool().QueryRow(ctx, `SELECT count(*), min(message) FROM results r JOIN checks c ON c.id = r.check_id
		WHERE c.name = $1`, name).Scan(&stored, &msg))
	require.Equal(t, 5, stored)
	require.Equal(t, "worker-queue stopped�", msg)
	var total int
	require.NoError(t, st.Pool().QueryRow(ctx, `SELECT count(*) FROM results`).Scan(&total))
	require.Equal(t, 5, total)

	open, err := st.OpenIncidents(ctx)
	require.NoError(t, err)
	require.Empty(t, open)
	_, _, ok := e.Snapshot(name)
	require.False(t, ok)
	var outbox int
	require.NoError(t, st.Pool().QueryRow(ctx, `SELECT count(*) FROM outbox`).Scan(&outbox))
	require.Zero(t, outbox)
}

func TestEngineDBCallsHonourDeadlineNotCancel(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	rt := engineRuntime(t, st, nil)
	e := NewEngine(st, func() *Runtime { return rt }, nil, "")
	ctx := context.Background()
	require.NoError(t, e.Load(ctx))

	// A cancelled (not expired) context still stores: a client going away
	// must not leave a push half applied.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	e.HandleResult(cctx, "site", result(check.StatusDown, time.Now()))
	state, _, ok := e.Snapshot("site")
	require.True(t, ok)
	require.Equal(t, 1, state.Streak)

	// Hold a lock that blocks every check_state write.
	tx, err := st.Pool().Begin(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback(ctx) })
	_, err = tx.Exec(ctx, `LOCK TABLE check_state IN ACCESS EXCLUSIVE MODE`)
	require.NoError(t, err)

	// The request deadline bounds the work, well before dbTimeout (10s).
	dctx, dcancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer dcancel()
	done := make(chan struct{})
	go func() {
		e.HandleResult(dctx, "site", result(check.StatusDown, time.Now()))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		_ = tx.Rollback(ctx)
		<-done
		t.Fatal("HandleResult ignored the request deadline")
	}
}

func TestEngineFlappingAlertsOnce(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	rt := engineRuntime(t, st, nil)
	rt.Settings["site"] = config.Settings{FailThreshold: 1, RecoveryThreshold: 1}
	e := NewEngine(st, func() *Runtime { return rt }, nil, "")
	ctx := context.Background()
	require.NoError(t, e.Load(ctx))

	counts := func() map[alert.Event]int {
		out := map[alert.Event]int{}
		for _, ev := range []alert.Event{alert.EventOpened, alert.EventResolved, alert.EventFlapping, alert.EventStable,
			alert.EventEscalated} {
			out[ev] = len(outboxEvents(t, st, "site", ev))
		}
		return out
	}
	flappingSince := func() time.Time {
		state, _, ok := e.Snapshot("site")
		require.True(t, ok)
		return state.FlappingSince
	}
	t0 := time.Now().UTC().Truncate(time.Second)
	at := t0
	alternate := func(n int) {
		for range n {
			status := check.StatusDown
			if _, open, _ := e.Snapshot("site"); open != 0 {
				status = check.StatusUp
			}
			e.HandleResult(ctx, "site", result(status, at))
			at = at.Add(time.Minute)
		}
	}

	alternate(4)
	require.True(t, flappingSince().IsZero())
	alternate(1)
	require.Equal(t, map[alert.Event]int{alert.EventOpened: 2, alert.EventResolved: 2, alert.EventFlapping: 1},
		nonZero(counts()))
	require.False(t, flappingSince().IsZero())

	alternate(10)
	require.Equal(t, map[alert.Event]int{alert.EventOpened: 2, alert.EventResolved: 2, alert.EventFlapping: 1},
		nonZero(counts()))
	require.False(t, flappingSince().IsZero())

	// The last change (the 15th, a DOWN) was at at-1m; a down result 31
	// minutes after it ends the flap with one "stable" at DOWN.
	_, open, _ := e.Snapshot("site")
	require.NotZero(t, open)
	e.HandleResult(ctx, "site", result(check.StatusDown, at.Add(-time.Minute).Add(31*time.Minute)))
	require.Equal(t, map[alert.Event]int{alert.EventOpened: 2, alert.EventResolved: 2, alert.EventFlapping: 1,
		alert.EventStable: 1}, nonZero(counts()))
	stable := outboxEvents(t, st, "site", alert.EventStable)
	require.Equal(t, check.StatusDown, stable[0].Level)
	require.Equal(t, open, stable[0].IncidentID)
	require.True(t, flappingSince().IsZero())

	// Restart: the persisted flap fields come back.
	b := NewEngine(st, func() *Runtime { return rt }, nil, "")
	require.NoError(t, b.Load(ctx))
	state, _, _ := b.Snapshot("site")
	require.True(t, state.FlappingSince.IsZero())
	require.Empty(t, state.Changes)
}

func TestEngineFlapEndLevelScopedRulesSendStable(t *testing.T) {
	t.Run("after recovery under level down rule", func(t *testing.T) {
		st := openStore(t, testutil.NewDB(t))
		rt := engineRuntime(t, st, nil)
		rt.Router = alert.NewRouter([]config.AlertRule{{
			Name:     "prod-down",
			Match:    config.Match{Env: []string{"prod"}, Level: []string{"down"}},
			Channels: []string{"hook"},
		}}, []string{"hook"})
		rt.Settings["site"] = config.Settings{FailThreshold: 1, RecoveryThreshold: 1}
		e := NewEngine(st, func() *Runtime { return rt }, nil, "")
		ctx := context.Background()
		require.NoError(t, e.Load(ctx))

		t0 := time.Now().UTC().Truncate(time.Second)
		statuses := []check.Status{
			check.StatusDown, check.StatusUp, check.StatusDown, check.StatusUp,
			check.StatusDown, check.StatusUp,
		}
		for i, status := range statuses {
			e.HandleResult(ctx, "site", result(status, t0.Add(time.Duration(i)*time.Minute)))
		}
		state, open, ok := e.Snapshot("site")
		require.True(t, ok)
		require.Zero(t, open)
		require.False(t, state.FlappingSince.IsZero())
		require.Len(t, outboxEvents(t, st, "site", alert.EventFlapping), 1)

		// Stay UP past FlapQuiet (30m): FlapEnd fires with open.id == 0 and ActNone.
		e.HandleResult(ctx, "site", result(check.StatusUp, t0.Add(36*time.Minute)))
		stable := outboxEvents(t, st, "site", alert.EventStable)
		require.Len(t, stable, 1)
		require.Equal(t, check.StatusUp, stable[0].Level)
	})

	t.Run("while still down under level down rule", func(t *testing.T) {
		st := openStore(t, testutil.NewDB(t))
		rt := engineRuntime(t, st, nil)
		rt.Router = alert.NewRouter([]config.AlertRule{{
			Name:     "prod-down",
			Match:    config.Match{Env: []string{"prod"}, Level: []string{"down"}},
			Channels: []string{"hook"},
		}}, []string{"hook"})
		rt.Settings["site"] = config.Settings{FailThreshold: 1, RecoveryThreshold: 1}
		e := NewEngine(st, func() *Runtime { return rt }, nil, "")
		ctx := context.Background()
		require.NoError(t, e.Load(ctx))

		t0 := time.Now().UTC().Truncate(time.Second)
		statuses := []check.Status{
			check.StatusDown, check.StatusUp, check.StatusDown, check.StatusUp,
			check.StatusDown,
		}
		for i, status := range statuses {
			e.HandleResult(ctx, "site", result(status, t0.Add(time.Duration(i)*time.Minute)))
		}
		state, open, ok := e.Snapshot("site")
		require.True(t, ok)
		require.NotZero(t, open)
		require.Equal(t, check.StatusDown, state.Status)
		require.False(t, state.FlappingSince.IsZero())
		require.Len(t, outboxEvents(t, st, "site", alert.EventFlapping), 1)

		// Stay DOWN past FlapQuiet: FlapEnd fires with open.id != 0 and sends stable at DOWN.
		e.HandleResult(ctx, "site", result(check.StatusDown, t0.Add(35*time.Minute)))
		stable := outboxEvents(t, st, "site", alert.EventStable)
		require.Len(t, stable, 1)
		require.Equal(t, check.StatusDown, stable[0].Level)
	})
}

func nonZero(m map[alert.Event]int) map[alert.Event]int {
	for k, v := range m {
		if v == 0 {
			delete(m, k)
		}
	}
	return m
}

func TestEngineFlapStatePersists(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	rt := engineRuntime(t, st, nil)
	rt.Settings["site"] = config.Settings{FailThreshold: 1, RecoveryThreshold: 1}
	a := NewEngine(st, func() *Runtime { return rt }, nil, "")
	ctx := context.Background()
	require.NoError(t, a.Load(ctx))
	t0 := time.Now().UTC().Truncate(time.Second)
	for i, status := range []check.Status{check.StatusDown, check.StatusUp, check.StatusDown, check.StatusUp, check.StatusDown} {
		a.HandleResult(ctx, "site", result(status, t0.Add(time.Duration(i)*time.Minute)))
	}
	want, _, _ := a.Snapshot("site")
	require.False(t, want.FlappingSince.IsZero())

	b := NewEngine(st, func() *Runtime { return rt }, nil, "")
	require.NoError(t, b.Load(ctx))
	got, _, _ := b.Snapshot("site")
	require.True(t, want.FlappingSince.Equal(got.FlappingSince))
	require.Len(t, got.Changes, 5)
	for i := range got.Changes {
		require.True(t, want.Changes[i].Equal(got.Changes[i]))
	}
}

func TestEngineResolveEndsFlapping(t *testing.T) {
	// Retiring a check while it flaps ends its flapping group: receivers
	// that heard "flapping" get one "stable" carrying the retire reason.
	st := openStore(t, testutil.NewDB(t))
	rt := engineRuntime(t, st, nil)
	rt.Settings["site"] = config.Settings{FailThreshold: 1, RecoveryThreshold: 1}
	e := NewEngine(st, func() *Runtime { return rt }, nil, "")
	ctx := context.Background()
	require.NoError(t, e.Load(ctx))
	t0 := time.Now().UTC().Truncate(time.Second)
	statuses := []check.Status{check.StatusDown, check.StatusUp, check.StatusDown, check.StatusUp, check.StatusDown,
		check.StatusUp, check.StatusDown}
	for i, status := range statuses {
		e.HandleResult(ctx, "site", result(status, t0.Add(time.Duration(i)*time.Minute)))
	}
	state, open, _ := e.Snapshot("site")
	require.False(t, state.FlappingSince.IsZero())
	require.NotZero(t, open)
	require.Len(t, outboxEvents(t, st, "site", alert.EventFlapping), 1)
	resolvedBefore := len(outboxEvents(t, st, "site", alert.EventResolved))

	require.NoError(t, e.Resolve(ctx, "site", "check removed from config", t0.Add(10*time.Minute), nil))
	stable := outboxEvents(t, st, "site", alert.EventStable)
	require.Len(t, stable, 1)
	require.Equal(t, check.StatusUp, stable[0].Level)
	require.Equal(t, "check removed from config", stable[0].Message)
	require.Len(t, outboxEvents(t, st, "site", alert.EventResolved), resolvedBefore)
	var unresolved int
	require.NoError(t, st.Pool().QueryRow(ctx,
		`SELECT count(*) FROM alert_groups WHERE kind = 'flapping' AND resolved_at IS NULL`).Scan(&unresolved))
	require.Zero(t, unresolved)
}

func TestEngineKeepsLatestDisk(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	ctx := context.Background()
	const name = "app-01:disk:var"
	res, err := st.SyncAgentChecks(ctx, "A", []store.AgentCheckRow{
		{Name: name, Type: "disk", Env: "prod", Severity: "critical", Spec: json.RawMessage(`{}`)},
	}, time.Now())
	require.NoError(t, err)
	c := config.Check{Name: name, Type: "disk", Env: "prod", Severity: "critical",
		Tags: map[string]string{"host": "app-01", "agent": "A"}}
	reg := agents.NewRegistry(map[string]agents.CheckInfo{name: {
		Check: c, Settings: config.Effective(config.Defaults{}, c), ID: res.IDs[name], AgentID: "A",
		Source: "discovered", Kind: "disk", Identity: "/var",
	}})
	rt := engineRuntime(t, st, nil)
	e := NewEngine(st, func() *Runtime { return rt }, func() *agents.Registry { return reg }, "")
	require.NoError(t, e.Load(ctx))

	t0 := time.Now()
	e.HandleResult(ctx, name, check.Result{Status: check.StatusWarning, Message: "/var 91% used", At: t0,
		Disk: &check.DiskInfo{Mount: "/var\x00", FSType: "xfs", Device: "/dev/sda2", UsedPct: 91}})
	var mount string
	require.NoError(t, st.Pool().QueryRow(ctx, `SELECT detail->'disk'->>'mount' FROM results
		WHERE check_id = $1 ORDER BY time DESC LIMIT 1`, res.IDs[name]).Scan(&mount))
	require.Equal(t, "/var�", mount)
	d, ok := e.LatestDisk(name)
	require.True(t, ok)
	require.Equal(t, "/var�", d.Mount)
	require.Equal(t, 91, d.UsedPct)

	t1 := t0.Add(time.Second)
	e.HandleResult(ctx, name, check.Result{Status: check.StatusUp, Message: "/var 40% used", At: t1,
		Disk: &check.DiskInfo{Mount: "/var", UsedPct: 40}})
	d, ok = e.LatestDisk(name)
	require.True(t, ok)
	require.Equal(t, 40, d.UsedPct)
	var detail []byte
	require.NoError(t, st.Pool().QueryRow(ctx, `SELECT detail FROM results WHERE check_id = $1 ORDER BY time DESC LIMIT 1`,
		res.IDs[name]).Scan(&detail))
	require.Nil(t, detail, "an up result stores no detail")

	e.HandleResult(ctx, name, check.Result{Status: check.StatusUnknown, Message: "statfs timed out",
		At: t1.Add(time.Second)})
	_, ok = e.LatestDisk(name)
	require.False(t, ok, "a result without a measurement forgets the last one")

	e.HandleResult(ctx, name, check.Result{Status: check.StatusUp, At: t1.Add(2 * time.Second),
		Disk: &check.DiskInfo{Mount: "/var", UsedPct: 41}})
	_, ok = e.LatestDisk(name)
	require.True(t, ok)
	require.NoError(t, e.Resolve(ctx, name, "gone", t1.Add(3*time.Second), nil))
	_, ok = e.LatestDisk(name)
	require.False(t, ok)
}

const certHost = "app.qa.example.com"

// certRuntime syncs one http check "lb" (url https://app.qa.example.com/,
// no cert block, effective warn days 14, interval 30s, timeout 10s, fail 1,
// recovery 1) routed to channel "hook".
func certRuntime(t *testing.T, st *store.Store, scrub *secrets.Scrubber) *Runtime {
	t.Helper()
	lb := config.Check{Name: "lb", Type: "http", Env: "prod", Severity: "critical",
		URL: "https://" + certHost + "/"}
	res, err := st.SyncChecks(context.Background(), []store.CheckRow{
		{Name: "lb", Type: "http", Env: "prod", Severity: "critical", Spec: json.RawMessage(`{}`)},
	}, time.Now())
	require.NoError(t, err)
	return &Runtime{
		Config: &config.Config{},
		Checks: map[string]config.Check{"lb": lb},
		Settings: map[string]config.Settings{"lb": {Interval: 30 * time.Second, Timeout: 10 * time.Second,
			FailThreshold: 1, RecoveryThreshold: 1, CertWarnDays: 14}},
		CheckIDs: res.IDs,
		Router:   alert.NewRouter([]config.AlertRule{{Name: "all", Channels: []string{"hook"}}}, []string{"hook"}),
		Scrubber: scrub,
	}
}

// withCheck returns a copy of rt whose check name is c, with the same IDs
// and settings.
func withCheck(rt *Runtime, name string, c config.Check) *Runtime {
	next := *rt
	next.Checks = map[string]config.Check{}
	for k, v := range rt.Checks {
		next.Checks[k] = v
	}
	next.Checks[name] = c
	return &next
}

// withCertWarnDays returns a copy of rt whose check name has effective warn
// days days.
func withCertWarnDays(rt *Runtime, name string, days int) *Runtime {
	next := *rt
	next.Settings = map[string]config.Settings{}
	for k, v := range rt.Settings {
		next.Settings[k] = v
	}
	set := next.Settings[name]
	set.CertWarnDays = days
	next.Settings[name] = set
	return &next
}

// certHoldOf returns name's hold under e.mu; ok is false without one.
func (e *Engine) certHoldOf(name string) (eval.CertHold, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	ent, ok := e.certHolds[name]
	return ent.hold, ok
}

func warnAt(at time.Time, days int) check.Result {
	return check.Result{
		Status: check.StatusWarning, At: at, Latency: 5 * time.Millisecond,
		Message: "certificate for " + certHost + " expires in " + strconv.Itoa(days) + " days",
		Certs: []check.CertInfo{{Host: certHost, DaysLeft: days,
			NotAfter: at.Add(time.Duration(days) * 24 * time.Hour)}},
	}
}

func upAt(at time.Time) check.Result {
	return check.Result{
		Status: check.StatusUp, At: at, Latency: 5 * time.Millisecond, Message: "200 · 5ms",
		Certs: []check.CertInfo{{Host: certHost, DaysLeft: 90, NotAfter: at.Add(90 * 24 * time.Hour)}},
	}
}

// heldSuffix is the end of a held message whose warning was seen at seen
// (the date prefix only appears across UTC midnight, so it is not checked).
func heldSuffix(seen time.Time) string {
	return seen.UTC().Format("15:04") + " UTC; another connection served a newer certificate)"
}

func requireHeld(t *testing.T, msg, base string, seen time.Time) {
	t.Helper()
	require.True(t, strings.HasPrefix(msg, base+" (last seen "), "message %q", msg)
	require.True(t, strings.HasSuffix(msg, heldSuffix(seen)), "message %q", msg)
}

func snapshot(t *testing.T, e *Engine, name string) eval.State {
	t.Helper()
	state, _, ok := e.Snapshot(name)
	require.True(t, ok)
	return state
}

func TestEngineCertHoldOneIncident(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	rt := certRuntime(t, st, nil)
	e := NewEngine(st, func() *Runtime { return rt }, nil, "")
	ctx := context.Background()
	require.NoError(t, e.Load(ctx))
	t0 := time.Now().UTC().Truncate(time.Second)

	e.HandleResult(ctx, "lb", warnAt(t0, 11))
	for i := 1; i <= 20; i++ {
		at := t0.Add(time.Duration(i) * 30 * time.Second)
		if i%2 == 1 {
			e.HandleResult(ctx, "lb", upAt(at))
		} else {
			e.HandleResult(ctx, "lb", warnAt(at, 11))
		}
	}
	last := t0.Add(10 * time.Minute)
	opened := outboxEvents(t, st, "lb", alert.EventOpened)
	require.Len(t, opened, 1)
	require.Equal(t, check.StatusWarning, opened[0].Level)
	require.Empty(t, outboxEvents(t, st, "lb", alert.EventResolved))
	state := snapshot(t, e, "lb")
	require.Equal(t, check.StatusWarning, state.Status)
	require.Equal(t, "certificate for "+certHost+" expires in 11 days", state.LastMessage)
	var ups int
	require.NoError(t, st.Pool().QueryRow(ctx, `SELECT count(*) FROM results WHERE check_id = $1 AND status = $2`,
		rt.CheckIDs["lb"], int16(check.StatusUp)).Scan(&ups))
	require.Equal(t, 10, ups, "raw up results are stored")

	e.HandleResult(ctx, "lb", upAt(last.Add(59*time.Minute)))
	require.Empty(t, outboxEvents(t, st, "lb", alert.EventResolved))
	state = snapshot(t, e, "lb")
	require.Equal(t, check.StatusWarning, state.Status)
	requireHeld(t, state.LastMessage, "certificate for "+certHost+" expires in 11 days", last)

	e.HandleResult(ctx, "lb", upAt(last.Add(60*time.Minute)))
	require.Len(t, outboxEvents(t, st, "lb", alert.EventResolved), 1)
	require.Equal(t, check.StatusUp, snapshot(t, e, "lb").Status)
	_, ok := e.certHoldOf("lb")
	require.False(t, ok)

	e.HandleResult(ctx, "lb", upAt(last.Add(61*time.Minute)))
	require.Len(t, outboxEvents(t, st, "lb", alert.EventOpened), 1)
	require.Len(t, outboxEvents(t, st, "lb", alert.EventResolved), 1)
}

func TestEngineCertHoldClearedByResolveAndLoad(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	rt := certRuntime(t, st, nil)
	getRT := func() *Runtime { return rt }
	e := NewEngine(st, getRT, nil, "")
	ctx := context.Background()
	require.NoError(t, e.Load(ctx))
	t0 := time.Now().UTC().Truncate(time.Second)

	e.HandleResult(ctx, "lb", warnAt(t0, 11))
	require.Len(t, outboxEvents(t, st, "lb", alert.EventOpened), 1)
	_, ok := e.certHoldOf("lb")
	require.True(t, ok)
	require.NoError(t, e.Resolve(ctx, "lb", "gone", t0.Add(time.Minute), nil))
	_, ok = e.certHoldOf("lb")
	require.False(t, ok, "Resolve drops the hold")
	e.HandleResult(ctx, "lb", upAt(t0.Add(2*time.Minute)))
	require.Equal(t, check.StatusUp, snapshot(t, e, "lb").Status)
	require.Len(t, outboxEvents(t, st, "lb", alert.EventOpened), 1)

	b := NewEngine(st, getRT, nil, "")
	require.NoError(t, b.Load(ctx))
	b.HandleResult(ctx, "lb", warnAt(t0.Add(3*time.Minute), 11))
	_, ok = b.certHoldOf("lb")
	require.True(t, ok)
	require.NoError(t, b.Load(ctx))
	_, ok = b.certHoldOf("lb")
	require.False(t, ok, "Load drops every hold")
}

func TestEngineCertHoldUsesEffectiveWarnDays(t *testing.T) {
	ctx := context.Background()
	t0 := time.Now().UTC().Truncate(time.Second)

	// lb has no cert block: its warn days (14) come only from the settings.
	st := openStore(t, testutil.NewDB(t))
	rt := certRuntime(t, st, nil)
	e := NewEngine(st, func() *Runtime { return rt }, nil, "")
	require.NoError(t, e.Load(ctx))
	e.HandleResult(ctx, "lb", warnAt(t0, 11))
	e.HandleResult(ctx, "lb", upAt(t0.Add(30*time.Second)))
	require.Equal(t, check.StatusWarning, snapshot(t, e, "lb").Status, "held under warn days 14")
	require.Empty(t, outboxEvents(t, st, "lb", alert.EventResolved))
	hold, ok := e.certHoldOf("lb")
	require.True(t, ok)
	require.Equal(t, 14, hold.WarnDays)

	// With effective warn days 5, 11 days left is no cert warning: no hold.
	st5 := openStore(t, testutil.NewDB(t))
	rt5 := withCertWarnDays(certRuntime(t, st5, nil), "lb", 5)
	e5 := NewEngine(st5, func() *Runtime { return rt5 }, nil, "")
	require.NoError(t, e5.Load(ctx))
	e5.HandleResult(ctx, "lb", warnAt(t0, 11))
	require.Len(t, outboxEvents(t, st5, "lb", alert.EventOpened), 1)
	e5.HandleResult(ctx, "lb", upAt(t0.Add(30*time.Second)))
	require.Len(t, outboxEvents(t, st5, "lb", alert.EventResolved), 1)
	_, ok = e5.certHoldOf("lb")
	require.False(t, ok)
}

func TestEngineCertHoldDroppedOnWarnDaysChange(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	rt := certRuntime(t, st, nil)
	e := NewEngine(st, func() *Runtime { return rt }, nil, "")
	ctx := context.Background()
	require.NoError(t, e.Load(ctx))
	t0 := time.Now().UTC().Truncate(time.Second)

	e.HandleResult(ctx, "lb", warnAt(t0, 11))
	require.Len(t, outboxEvents(t, st, "lb", alert.EventOpened), 1)
	rt = withCertWarnDays(rt, "lb", 7)

	e.HandleResult(ctx, "lb", upAt(t0.Add(time.Minute)))
	require.Len(t, outboxEvents(t, st, "lb", alert.EventResolved), 1)
	_, ok := e.certHoldOf("lb")
	require.False(t, ok)
}

func TestEngineCertHoldDroppedOnTargetChange(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	rt := certRuntime(t, st, nil)
	e := NewEngine(st, func() *Runtime { return rt }, nil, "")
	ctx := context.Background()
	require.NoError(t, e.Load(ctx))
	t0 := time.Now().UTC().Truncate(time.Second)

	e.HandleResult(ctx, "lb", warnAt(t0, 11))
	require.Len(t, outboxEvents(t, st, "lb", alert.EventOpened), 1)
	_, ok := e.certHoldOf("lb")
	require.True(t, ok)
	c := rt.Checks["lb"]
	c.URL = "https://app-new.qa.example.com/"
	rt = withCheck(rt, "lb", c)

	e.HandleResult(ctx, "lb", upAt(t0.Add(time.Minute)))
	require.Len(t, outboxEvents(t, st, "lb", alert.EventResolved), 1)
	_, ok = e.certHoldOf("lb")
	require.False(t, ok)
}

func TestEngineCertHoldScrubsBuiltMessage(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	rt := certRuntime(t, st, secrets.NewScrubber([]string{"secret-lb.internal"}))
	e := NewEngine(st, func() *Runtime { return rt }, nil, "")
	ctx := context.Background()
	require.NoError(t, e.Load(ctx))
	t0 := time.Now().UTC().Truncate(time.Second)

	e.HandleResult(ctx, "lb", check.Result{Status: check.StatusWarning, At: t0,
		Message: "step 1 GET https://x/ slow: 2100ms",
		Certs:   []check.CertInfo{{Host: "secret-lb.internal", DaysLeft: 5}}})
	require.Len(t, outboxEvents(t, st, "lb", alert.EventOpened), 1)

	e.HandleResult(ctx, "lb", upAt(t0.Add(30*time.Second)))
	state := snapshot(t, e, "lb")
	require.Equal(t, check.StatusWarning, state.Status)
	requireHeld(t, state.LastMessage, "certificate for [redacted] expires in 5 days", t0)
	require.NotContains(t, state.LastMessage, "secret-lb.internal")
}

func TestEngineCertHoldAgentResultWithoutCerts(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	ctx := context.Background()
	const name = "web1:pm2:api"
	res, err := st.SyncAgentChecks(ctx, "A", []store.AgentCheckRow{
		{Name: name, Type: "pm2", Env: "prod", Severity: "critical", Spec: json.RawMessage(`{}`)},
	}, time.Now())
	require.NoError(t, err)
	c := config.Check{Name: name, Type: "pm2", Env: "prod", Severity: "critical",
		Tags: map[string]string{"host": "web1", "agent": "A"}}
	reg := agents.NewRegistry(map[string]agents.CheckInfo{name: {
		Check: c, ID: res.IDs[name], AgentID: "A", Source: "discovered", Kind: "pm2", Identity: "api",
		Settings: config.Settings{Interval: 30 * time.Second, Timeout: 10 * time.Second,
			FailThreshold: 1, RecoveryThreshold: 1, CertWarnDays: 21},
	}})
	rt := engineRuntime(t, st, nil)
	e := NewEngine(st, func() *Runtime { return rt }, func() *agents.Registry { return reg }, "")
	require.NoError(t, e.Load(ctx))
	t0 := time.Now().UTC().Truncate(time.Second)

	e.HandleResult(ctx, name, check.Result{Status: check.StatusWarning, At: t0,
		Message: "online · certificate for api.example.com:8443 expires in 11 days"})
	e.HandleResult(ctx, name, check.Result{Status: check.StatusUp, At: t0.Add(30 * time.Second),
		Message: "online · 200 · 9ms"})
	require.Len(t, outboxEvents(t, st, name, alert.EventOpened), 1)
	require.Empty(t, outboxEvents(t, st, name, alert.EventResolved))
	state := snapshot(t, e, name)
	require.Equal(t, check.StatusWarning, state.Status)
	requireHeld(t, state.LastMessage, "certificate for api.example.com:8443 expires in 11 days", t0)
}

func TestEngineCertHoldNotForSlowWarning(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	rt := certRuntime(t, st, nil)
	e := NewEngine(st, func() *Runtime { return rt }, nil, "")
	ctx := context.Background()
	require.NoError(t, e.Load(ctx))
	t0 := time.Now().UTC().Truncate(time.Second)

	e.HandleResult(ctx, "lb", check.Result{Status: check.StatusWarning, At: t0, Message: "200 · 2400ms (slow)",
		Certs: []check.CertInfo{{Host: certHost, DaysLeft: 90}}})
	require.Len(t, outboxEvents(t, st, "lb", alert.EventOpened), 1)
	e.HandleResult(ctx, "lb", upAt(t0.Add(30*time.Second)))
	require.Len(t, outboxEvents(t, st, "lb", alert.EventResolved), 1)
	_, ok := e.certHoldOf("lb")
	require.False(t, ok)
}

func TestEngineCertHoldIgnoresRecordHistory(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	rt := certRuntime(t, st, nil)
	e := NewEngine(st, func() *Runtime { return rt }, nil, "")
	ctx := context.Background()
	require.NoError(t, e.Load(ctx))
	t0 := time.Now().UTC().Truncate(time.Second)

	e.RecordHistory(ctx, "lb", warnAt(t0, 11))
	_, ok := e.certHoldOf("lb")
	require.False(t, ok)
	require.Empty(t, outboxEvents(t, st, "lb", alert.EventOpened))
	e.HandleResult(ctx, "lb", upAt(t0.Add(30*time.Second)))
	require.Equal(t, check.StatusUp, snapshot(t, e, "lb").Status)
}

// When an incident write commits but the engine never learns of it (a
// deadline during COMMIT, a dropped connection), memory and database
// disagree. The engine must notice on the next failed write and take the
// database's view, or the check's next real failure raises nothing.
func TestEngineResyncsAfterFailedWrite(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	rt := engineRuntime(t, st, nil)
	e := NewEngine(st, func() *Runtime { return rt }, nil, "")
	ctx := context.Background()
	require.NoError(t, e.Load(ctx))
	t0 := time.Now().Truncate(time.Millisecond)
	e.HandleResult(ctx, "site", result(check.StatusDown, t0))
	e.HandleResult(ctx, "site", result(check.StatusDown, t0.Add(time.Second)))
	require.Len(t, outboxEvents(t, st, "site", alert.EventOpened), 1)

	e.HandleResult(ctx, "site", result(check.StatusUp, t0.Add(2*time.Second)))

	// The second up resolved the incident and committed, but the engine
	// never saw the answer: it still holds "down, one up so far".
	_, err := st.Pool().Exec(ctx, `UPDATE incidents SET resolved_at = $1 WHERE check_name = 'site'`, t0.Add(3*time.Second))
	require.NoError(t, err)
	_, err = st.Pool().Exec(ctx, `UPDATE check_state SET status = $1, candidate = $1, streak = 0 WHERE check_name = 'site'`,
		int16(check.StatusUp))
	require.NoError(t, err)

	// Its next resolve fails: there is no open incident to resolve.
	e.HandleResult(ctx, "site", result(check.StatusUp, t0.Add(4*time.Second)))
	state, openID, _ := e.Snapshot("site")
	require.Equal(t, check.StatusUp, state.Status, "the engine took the database's state")
	require.Zero(t, openID)

	// The next real failure opens a new incident.
	e.HandleResult(ctx, "site", result(check.StatusDown, t0.Add(5*time.Second)))
	e.HandleResult(ctx, "site", result(check.StatusDown, t0.Add(6*time.Second)))
	require.Len(t, outboxEvents(t, st, "site", alert.EventOpened), 2)
}

// A check that keeps reporting unknown (a hung mount, a stale observation, a
// missing secret) is not being watched. That must raise a warning, not stay
// silent.
func TestEnginePersistentUnknownOpensWarning(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	rt, reg := registryFixture(t, st)
	e := NewEngine(st, func() *Runtime { return rt }, func() *agents.Registry { return reg }, "")
	ctx := context.Background()
	require.NoError(t, e.Load(ctx))
	const name = "web1:pm2:worker-queue"
	unknown := func(at time.Time) check.Result {
		return check.Result{Status: check.StatusUnknown, Message: "observation stale", At: at}
	}

	t0 := time.Now().Truncate(time.Millisecond)
	e.HandleResult(ctx, name, unknown(t0))
	e.HandleResult(ctx, name, unknown(t0.Add(time.Second)))
	require.Empty(t, outboxEvents(t, st, name, alert.EventOpened), "before fail_threshold")
	e.HandleResult(ctx, name, unknown(t0.Add(2*time.Second)))
	opened := outboxEvents(t, st, name, alert.EventOpened)
	require.NotEmpty(t, opened)
	require.Equal(t, check.StatusWarning, opened[0].Level)
	require.Equal(t, "no data: observation stale", opened[0].Message)

	// It stays one incident while the check stays unknown, and resolves on up.
	for i := 3; i < 8; i++ {
		e.HandleResult(ctx, name, unknown(t0.Add(time.Duration(i)*time.Second)))
	}
	require.Len(t, outboxEvents(t, st, name, alert.EventOpened), len(opened))
	e.HandleResult(ctx, name, result(check.StatusUp, t0.Add(8*time.Second)))
	e.HandleResult(ctx, name, result(check.StatusUp, t0.Add(9*time.Second)))
	require.NotEmpty(t, outboxEvents(t, st, name, alert.EventResolved))
}

// Unknown results never soften an incident that is already open.
func TestEngineUnknownKeepsOpenDownIncident(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	rt, reg := registryFixture(t, st)
	e := NewEngine(st, func() *Runtime { return rt }, func() *agents.Registry { return reg }, "")
	ctx := context.Background()
	require.NoError(t, e.Load(ctx))
	const name = "web1:pm2:worker-queue"
	t0 := time.Now().Truncate(time.Millisecond)
	for i := range 3 {
		e.HandleResult(ctx, name, result(check.StatusDown, t0.Add(time.Duration(i)*time.Second)))
	}
	require.NotEmpty(t, outboxEvents(t, st, name, alert.EventOpened))
	for i := 3; i < 10; i++ {
		e.HandleResult(ctx, name, check.Result{Status: check.StatusUnknown, Message: "observation stale",
			At: t0.Add(time.Duration(i) * time.Second)})
	}
	open, err := st.OpenIncidents(ctx)
	require.NoError(t, err)
	require.Equal(t, check.StatusDown, open[name].Level, "still a down incident")
	require.Empty(t, outboxEvents(t, st, name, alert.EventResolved))
}

// hostEngine is a loaded Engine with one registry check app-01:<kind> of
// that kind (fail 2, recovery 2). It returns the engine, store, check name
// and check id.
func hostEngine(t *testing.T, kind string) (*Engine, *store.Store, string, int64) {
	t.Helper()
	st := openStore(t, testutil.NewDB(t))
	ctx := context.Background()
	name := "app-01:" + kind
	res, err := st.SyncAgentChecks(ctx, "A", []store.AgentCheckRow{
		{Name: name, Type: kind, Env: "prod", Severity: "critical", Spec: json.RawMessage(`{}`)},
	}, time.Now())
	require.NoError(t, err)
	c := config.Check{Name: name, Type: kind, Env: "prod", Severity: "critical",
		Tags: map[string]string{"host": "app-01", "agent": "A"}}
	reg := agents.NewRegistry(map[string]agents.CheckInfo{name: {
		Check: c, Settings: config.Settings{Interval: time.Minute, Timeout: 10 * time.Second, FailThreshold: 2,
			RecoveryThreshold: 2},
		ID: res.IDs[name], AgentID: "A", Source: "discovered", Kind: kind, Identity: kind,
	}})
	rt := engineRuntime(t, st, nil)
	e := NewEngine(st, func() *Runtime { return rt }, func() *agents.Registry { return reg }, "")
	require.NoError(t, e.Load(ctx))
	return e, st, name, res.IDs[name]
}

func TestStoreResultValuesForHost(t *testing.T) {
	e, st, name, _ := hostEngine(t, "cpu")
	ctx := context.Background()
	t0 := time.Now().Truncate(time.Millisecond)
	host := func(covered int) *check.HostInfo {
		return &check.HostInfo{Kind: "cpu", Source: "host", Pct: new(40), PressurePct: new(7), WindowS: 300,
			CoveredS: covered, CPUs: 4}
	}
	e.HandleResult(ctx, name, check.Result{Status: check.StatusUp, Message: "cpu 40% busy (5m avg, 4 CPUs)",
		At: t0, Host: host(300)})
	e.HandleResult(ctx, name, check.Result{Status: check.StatusWarning, Message: "cpu 40% busy",
		At: t0.Add(time.Second), Host: host(300)})
	e.HandleResult(ctx, name, check.Result{Status: check.StatusUp, Message: "cpu 40% busy",
		At: t0.Add(2 * time.Second), Host: host(60)})
	rows := diskValueRows(t, st, name)
	require.Len(t, rows, 3)
	require.Equal(t, new(40), rows[0].Value)
	require.Equal(t, new(7), rows[0].Value2)
	require.Nil(t, rows[0].Detail, "an up result stores no detail")
	require.Equal(t, new(40), rows[1].Value)
	var d struct {
		Steps []any          `json:"steps"`
		Certs []any          `json:"certs"`
		Host  map[string]any `json:"host"`
		Disk  any            `json:"disk"`
	}
	require.NoError(t, json.Unmarshal(rows[1].Detail, &d))
	require.NotNil(t, d.Steps)
	require.NotNil(t, d.Certs)
	require.Nil(t, d.Disk)
	require.Equal(t, "cpu", d.Host["kind"])
	require.EqualValues(t, 40, d.Host["pct"])
	require.EqualValues(t, 4, d.Host["cpus"])
	require.Nil(t, rows[2].Value, "a partial window stores no value")
	require.Nil(t, rows[2].Value2)
}

func TestEngineKeepsLatestHost(t *testing.T) {
	e, st, name, id := hostEngine(t, "io")
	ctx := context.Background()
	t0 := time.Now()
	e.HandleResult(ctx, name, check.Result{Status: check.StatusWarning, Message: "disk sda 96% busy (5m avg)",
		At: t0, Host: &check.HostInfo{Kind: "io", Source: "cgroup v2\x00", Pct: new(96), WindowS: 300,
			CoveredS: 300, Device: "sda\x00", HostDevice: true}})
	var device string
	require.NoError(t, st.Pool().QueryRow(ctx, `SELECT detail->'host'->>'device' FROM results
		WHERE check_id = $1 ORDER BY time DESC LIMIT 1`, id).Scan(&device))
	require.Equal(t, "sda�", device)
	h, ok := e.LatestHost(name)
	require.True(t, ok)
	require.Equal(t, "sda�", h.Device)
	require.Equal(t, "cgroup v2�", h.Source)
	require.Equal(t, 96, *h.Pct)
	_, ok = e.LatestDisk(name)
	require.False(t, ok)

	t1 := t0.Add(time.Second)
	e.HandleResult(ctx, name, check.Result{Status: check.StatusUp, At: t1,
		Host: &check.HostInfo{Kind: "io", Pct: new(12), WindowS: 300, CoveredS: 300}})
	h, ok = e.LatestHost(name)
	require.True(t, ok)
	require.Equal(t, 12, *h.Pct)

	e.HandleResult(ctx, name, check.Result{Status: check.StatusUnknown, Message: "io: read /proc/diskstats: x",
		At: t1.Add(time.Second)})
	_, ok = e.LatestHost(name)
	require.False(t, ok, "a result without a measurement forgets the last one")

	e.HandleResult(ctx, name, check.Result{Status: check.StatusUp, At: t1.Add(2 * time.Second),
		Host: &check.HostInfo{Kind: "io", Pct: new(13), WindowS: 300, CoveredS: 300}})
	_, ok = e.LatestHost(name)
	require.True(t, ok)
	require.NoError(t, e.Resolve(ctx, name, "gone", t1.Add(3*time.Second), nil))
	_, ok = e.LatestHost(name)
	require.False(t, ok)

	e.HandleResult(ctx, name, check.Result{Status: check.StatusUp, At: t1.Add(4 * time.Second),
		Host: &check.HostInfo{Kind: "io", Pct: new(14), WindowS: 300, CoveredS: 300}})
	require.NoError(t, e.Load(ctx))
	_, ok = e.LatestHost(name)
	require.False(t, ok, "Load forgets the measurements")
}

func TestEngineWarmUpNotEvaluated(t *testing.T) {
	e, st, name, _ := hostEngine(t, "cpu")
	ctx := context.Background()
	t0 := time.Now().Truncate(time.Millisecond)
	warm := func(i int) check.Result {
		return check.Result{Status: check.StatusUnknown, Message: "collecting samples: 1m of the 5m window",
			At:   t0.Add(time.Duration(i) * time.Second),
			Host: &check.HostInfo{Kind: "cpu", Pct: new(99), WindowS: 300, CoveredS: 10 * (i + 1), WarmingUp: true}}
	}
	for i := range 5 {
		e.HandleResult(ctx, name, warm(i))
	}
	_, _, ok := e.Snapshot(name)
	require.False(t, ok, "no state change")
	open, err := st.OpenIncidents(ctx)
	require.NoError(t, err)
	require.Empty(t, open)
	require.Empty(t, diskValueRows(t, st, name), "warm-up results are not stored, so they never dent the up %")
	h, ok := e.LatestHost(name)
	require.True(t, ok)
	require.Equal(t, 50, h.CoveredS, "the latest warm-up measurement")

	for i := 5; i < 7; i++ {
		e.HandleResult(ctx, name, check.Result{Status: check.StatusDown, Message: "cpu 99% busy (5m avg, 4 CPUs)",
			At:   t0.Add(time.Duration(i) * time.Second),
			Host: &check.HostInfo{Kind: "cpu", Pct: new(99), WindowS: 300, CoveredS: 300}})
	}
	require.Contains(t, e.OpenChecks(), name)
	for i := 7; i < 12; i++ {
		e.HandleResult(ctx, name, warm(i))
	}
	require.Contains(t, e.OpenChecks(), name, "warm-up never resolves")
	state, _, ok := e.Snapshot(name)
	require.True(t, ok)
	require.Equal(t, check.StatusDown, state.Status)
	require.Empty(t, outboxEvents(t, st, name, alert.EventResolved))
}

func TestEngineOOMAfterWarmUp(t *testing.T) {
	e, st, name, _ := hostEngine(t, "memory")
	ctx := context.Background()
	t0 := time.Now().Truncate(time.Millisecond)
	for i := range 2 {
		e.HandleResult(ctx, name, check.Result{Status: check.StatusWarning,
			Message: "collecting samples: 1m of the 5m window; OOM killer ran 1 time since 14:00:00 UTC",
			At:      t0.Add(time.Duration(i) * time.Second),
			Host:    &check.HostInfo{Kind: "memory", WindowS: 300, CoveredS: 60 + i, OOMKills: new(1)}})
	}
	open, err := st.OpenIncidents(ctx)
	require.NoError(t, err)
	require.Contains(t, open, name)
	require.Equal(t, check.StatusWarning, open[name].Level)
}

func TestEngineUpZipKeepsMessagePlainDoesNot(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	ctx := context.Background()
	now := time.Now().Truncate(time.Millisecond)
	plain := config.Check{Name: "plain", Type: "http", Env: "prod", Severity: "info", URL: "https://example.com/"}
	zipChk := config.Check{Name: "bundle", Type: "http", Env: "prod", Severity: "info", URL: "https://example.com/b.zip",
		Expect: config.Expect{Zip: true}}
	synced, err := st.SyncChecks(ctx, []store.CheckRow{
		{Name: "plain", Type: "http", Env: "prod", Severity: "info", Spec: json.RawMessage(`{}`)},
		{Name: "bundle", Type: "http", Env: "prod", Severity: "info", Spec: json.RawMessage(`{}`)},
	}, now)
	require.NoError(t, err)
	rt := &Runtime{
		Config: &config.Config{},
		Checks: map[string]config.Check{"plain": plain, "bundle": zipChk},
		Settings: map[string]config.Settings{
			"plain":  {FailThreshold: 2, RecoveryThreshold: 2},
			"bundle": {FailThreshold: 2, RecoveryThreshold: 2},
		},
		CheckIDs: synced.IDs,
		Router:   alert.NewRouter(nil, nil),
	}
	e := NewEngine(st, func() *Runtime { return rt }, nil, "")
	require.NoError(t, e.Load(ctx))

	e.HandleResult(ctx, "plain", check.Result{Status: check.StatusUp, Message: "200 · 10ms", Latency: 10 * time.Millisecond, At: now})
	e.HandleResult(ctx, "bundle", check.Result{Status: check.StatusUp, Message: "200 · 18ms · 3 files, 1.4 KiB", Latency: 18 * time.Millisecond, At: now})

	plainRows, err := st.RecentResults(ctx, synced.IDs["plain"], time.Time{}, 10, false)
	require.NoError(t, err)
	require.Len(t, plainRows, 1)
	require.Empty(t, plainRows[0].Message)

	zipRows, err := st.RecentResults(ctx, synced.IDs["bundle"], time.Time{}, 10, false)
	require.NoError(t, err)
	require.Len(t, zipRows, 1)
	require.Equal(t, "200 · 18ms · 3 files, 1.4 KiB", zipRows[0].Message)
}

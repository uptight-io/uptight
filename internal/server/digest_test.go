package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/configsrc"
	"uptight.io/uptight/internal/eval"
	"uptight.io/uptight/internal/noise"
	"uptight.io/uptight/internal/notify"
	"uptight.io/uptight/internal/secrets"
	"uptight.io/uptight/internal/store"
	"uptight.io/uptight/internal/testutil"
)

func openDigestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), testutil.NewDB(t))
	require.NoError(t, err)
	t.Cleanup(st.Close)
	require.NoError(t, st.Migrate(context.Background()))
	return st
}

func TestDailyDigestCollectsDownIncidentsAndSourceErrors(t *testing.T) {
	ctx := context.Background()
	st := openDigestStore(t)
	rc := newReceiver(t)
	dir := t.TempDir()

	yaml := noQuiet + `
checks:
  - name: api-down
    type: http
    env: prod
    severity: critical
    url: http://127.0.0.1:9/health
  - name: api-warn
    type: http
    env: prod
    severity: warning
    url: http://127.0.0.1:9/warn
  - name: api-muted
    type: http
    env: prod
    severity: critical
    url: http://127.0.0.1:9/muted
  - name: api-silenced
    type: http
    env: dev
    severity: info
    url: http://127.0.0.1:9/silenced
  - name: api-flapping
    type: http
    env: prod
    severity: critical
    url: http://127.0.0.1:9/flap
  - name: api-acked
    type: http
    env: prod
    severity: critical
    url: http://127.0.0.1:9/acked
channels:
  - name: hook
    type: webhook
    url: ` + rc.URL + `
  - name: digest-hook
    type: webhook
    url: ` + rc.URL + `
alert_rules:
  - name: dev-silence
    match: { env: [dev] }
    channels: []
    replace: true
  - name: all
    channels: [hook]
sources:
  - name: telegraf
    type: push
    env: prod
    token: ` + pushToken + `
  - name: prom
    type: prometheus
    env: prod
    url: http://127.0.0.1:9090
daily_digest:
  at: "09:00"
  timezone: America/Los_Angeles
  channels: [digest-hook]
`
	writeConfig(t, dir, yaml)
	cfg, err := config.LoadDir(dir)
	require.NoError(t, err)
	_, err = config.Validate(cfg, config.ValidateOptions{})
	require.NoError(t, err)

	s := New(serverConfig(), st, configsrc.Dir{Path: dir})

	senders, err := alert.BuildSenders(cfg.Channels, http.DefaultClient, s.sc.PublicURL)
	require.NoError(t, err)
	rt := &Runtime{
		Config:   cfg,
		Checks:   map[string]config.Check{},
		Settings: map[string]config.Settings{},
		CheckIDs: map[string]int64{},
		Router:   alert.NewRouter(cfg.AlertRules, []string{"digest-hook", "hook"}),
		Senders:  senders,
		Scrubber: secrets.NewScrubber([]string{"fake-digest-secret"}),
		Revision: "rev1",
		Sources:  map[string]config.Source{},
	}
	var syncRows []store.CheckRow
	t0 := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	for _, c := range cfg.Checks {
		rt.Checks[c.Name] = c
		rt.Settings[c.Name] = config.Effective(cfg.Defaults, c)
		spec, _ := json.Marshal(c)
		syncRows = append(syncRows, store.CheckRow{Name: c.Name, Type: c.Type, Env: c.Env, Severity: c.Severity, Owner: "git", Spec: spec})
	}
	for _, src := range cfg.Sources {
		rt.Sources[src.Name] = src
	}
	// Include storm checks so we can form a real storm group.
	for i := range noise.StormThreshold {
		name := "storm-" + string(rune('a'+i))
		c := config.Check{Name: name, Type: "http", Env: "prod", Severity: "critical", Tags: map[string]string{"dc": "east"}, URL: "http://127.0.0.1:9"}
		rt.Checks[name] = c
		rt.Settings[name] = config.Effective(cfg.Defaults, c)
		spec, _ := json.Marshal(c)
		syncRows = append(syncRows, store.CheckRow{Name: name, Type: c.Type, Env: c.Env, Severity: c.Severity, Owner: "git", Spec: spec})
	}
	res, err := st.SyncChecks(ctx, syncRows, t0)
	require.NoError(t, err)
	rt.CheckIDs = res.IDs
	s.rt.Store(rt)

	epoch, ok, err := st.AcquireLease(ctx, "a/1", "a", "http://a", 30*time.Second)
	require.NoError(t, err)
	require.True(t, ok)
	fence := store.Fence{Holder: "a/1", Epoch: epoch}

	loc, err := time.LoadLocation("America/Los_Angeles")
	require.NoError(t, err)

	// Day 1 (2026-12-18 09:00 PST): nothing open and no source errors -> records run, sends 0 notifications.
	day1 := time.Date(2026, 12, 18, 9, 0, 0, 0, loc)
	sent, err := s.runDigestOnce(ctx, day1, &fence)
	require.NoError(t, err)
	require.False(t, sent)
	disp := &notify.Dispatcher{Store: st, Senders: func() map[string]alert.Sender { return rt.Senders }, Now: func() time.Time { return day1 }}
	nSent, _, err := disp.RunOnce(ctx)
	require.NoError(t, err)
	require.Zero(t, nSent)

	// Even if an outage starts 5 minutes later on Day 1 (still inside grace), Day 1 will not double-run.
	openCheck := func(name string, lvl check.Status, msg string, at time.Time, held bool, flap eval.FlapEdge) *store.Incident {
		c := rt.Checks[name]
		evState := eval.State{Status: lvl, Candidate: lvl, Since: at, LastResultAt: at, LastMessage: msg}
		if flap == eval.FlapStart {
			evState.FlappingSince = at
		}
		inc, err := st.ApplyEvaluation(ctx, store.Evaluation{
			Subject: alert.Subject{Check: name, Type: c.Type, Env: c.Env, Severity: c.Severity, Tags: c.Tags},
			State:   evState,
			Action:  eval.Action{Kind: eval.ActOpen, Level: lvl},
			At:      at,
			Message: msg,
			Route:   rt.RouteCheck(c, lvl),
			HasRoute: true,
			Muted:   held,
			Flap:    flap,
			Fence:   &fence,
		})
		require.NoError(t, err)
		return inc
	}
	day1Outage := day1.Add(5 * time.Minute)
	openCheck("api-down", check.StatusDown, "500 fake-digest-secret", day1Outage, false, eval.FlapNone)
	sent, err = s.runDigestOnce(ctx, day1Outage, &fence)
	require.NoError(t, err)
	require.False(t, sent)

	// Open warning (excluded), muted (included), silenced (included), flapping (included), acked (included), and storm (included).
	openCheck("api-warn", check.StatusWarning, "slow response", day1Outage.Add(time.Minute), false, eval.FlapNone)
	openCheck("api-muted", check.StatusDown, "muted down", day1Outage.Add(2*time.Minute), true, eval.FlapNone)
	openCheck("api-silenced", check.StatusDown, "silenced down", day1Outage.Add(3*time.Minute), false, eval.FlapNone)
	openCheck("api-flapping", check.StatusDown, "flapping down", day1Outage.Add(4*time.Minute), false, eval.FlapStart)
	ackedInc := openCheck("api-acked", check.StatusDown, "acked down", day1Outage.Add(5*time.Minute), false, eval.FlapNone)
	_, _, err = st.AckIncident(ctx, ackedInc.ID, "alice", day1Outage.Add(6*time.Minute))
	require.NoError(t, err)

	// Form a storm group on storm-a..storm-j.
	for i := range noise.StormThreshold {
		openCheck("storm-"+string(rune('a'+i)), check.StatusDown, "storm err", day1Outage.Add(time.Duration(10+i)*time.Second), false, eval.FlapNone)
	}

	// Also mute api-down via active DB mute after opening so both held_event and active mute are covered.
	_, err = st.CreateMute(ctx, store.Mute{Kind: "check", Target: "api-down", Reason: "investigating", CreatedBy: "bob",
		StartsAt: day1Outage, EndsAt: day1.Add(48 * time.Hour), CreatedAt: day1Outage})
	require.NoError(t, err)
	require.NoError(t, s.reloadMutes(ctx))

	// Record one active push source error (scrubbed) and one non-running pull source error (ignored in Community), plus a pending config fetch error.
	s.sources.mu.Lock()
	s.sources.run("telegraf").lastErr = "malformed JSON fake-digest-secret"
	s.sources.run("telegraf").lastErrAt = day1.Add(20 * time.Hour)
	s.sources.run("prom").lastErr = "stale pull error"
	s.sources.run("prom").lastErrAt = day1.Add(20 * time.Hour)
	s.sources.mu.Unlock()
	s.status.Store(&configStatus{At: day1.Add(21 * time.Hour), LastFetchError: "git timeout fake-digest-secret"})

	// Clear any earlier non-digest outbox rows so we isolate the digest delivery cleanly.
	_, err = st.Pool().Exec(ctx, `UPDATE outbox SET status = 'sent'`)
	require.NoError(t, err)

	// Day 2 before 09:00 PST -> not due yet.
	day2Before := time.Date(2026, 12, 19, 8, 59, 0, 0, loc)
	sent, err = s.runDigestOnce(ctx, day2Before, &fence)
	require.NoError(t, err)
	require.False(t, sent)

	// Day 2 at 09:02 PST -> fires once!
	day2 := time.Date(2026, 12, 19, 9, 2, 0, 0, loc)
	sent, err = s.runDigestOnce(ctx, day2, &fence)
	require.NoError(t, err)
	require.True(t, sent)

	// Calling again on Day 2 does not duplicate.
	sent, err = s.runDigestOnce(ctx, day2.Add(time.Minute), &fence)
	require.NoError(t, err)
	require.False(t, sent)

	disp.Now = func() time.Time { return day2 }
	nSent, nFail, err := disp.RunOnce(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, nSent)
	require.Zero(t, nFail)

	require.Eventually(t, func() bool { return rc.count("", alert.EventDigest) == 1 }, waitFor, tick)
	got, ok := rc.find("", alert.EventDigest)
	require.True(t, ok)
	require.NotNil(t, got.Digest)
	require.Equal(t, "2026-12-19", got.Digest.Date)
	require.Equal(t, "09:00", got.Digest.At)
	require.Equal(t, "America/Los_Angeles", got.Digest.Timezone)
	require.Equal(t, "https://uptight.example.com/incidents", got.Link)

	byCheck := map[string]alert.DigestIncident{}
	for _, inc := range got.Digest.Incidents {
		byCheck[inc.Check] = inc
	}
	require.NotContains(t, byCheck, "api-warn", "warnings must be excluded")
	require.Contains(t, byCheck, "api-down")
	require.True(t, byCheck["api-down"].Muted)
	require.NotContains(t, byCheck["api-down"].Message, "fake-digest-secret")
	require.Contains(t, byCheck["api-down"].Message, "[redacted]")
	require.Contains(t, byCheck, "api-muted")
	require.True(t, byCheck["api-muted"].Muted)
	require.Contains(t, byCheck, "api-silenced")
	require.True(t, byCheck["api-silenced"].Silenced)
	require.Contains(t, byCheck, "api-flapping")
	require.Equal(t, "flapping", byCheck["api-flapping"].GroupKind)
	require.False(t, byCheck["api-flapping"].Muted)
	require.Contains(t, byCheck, "api-acked")
	require.True(t, byCheck["api-acked"].Acked)
	require.Equal(t, "alice", byCheck["api-acked"].AckedBy)
	require.Contains(t, byCheck, "storm-j")
	require.Equal(t, "storm", byCheck["storm-j"].GroupKind)
	require.False(t, byCheck["storm-j"].Muted)

	// Source errors include telegraf (scrubbed) and uptight-config fetch error, and skip non-running prom.
	require.Equal(t, 2, got.Digest.SourceErrorsTotal)
	require.Equal(t, "telegraf", got.Digest.SourceErrors[0].Source)
	require.NotContains(t, got.Digest.SourceErrors[0].Error, "fake-digest-secret")
	require.Contains(t, got.Digest.SourceErrors[0].Error, "[redacted]")
	require.Equal(t, configCheck, got.Digest.SourceErrors[1].Source)
	require.Equal(t, "config", got.Digest.SourceErrors[1].Type)
	require.NotContains(t, got.Digest.SourceErrors[1].Error, "fake-digest-secret")

	// GET /api/v1/alerting returns the live schedule and last run.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/alerting", nil)
	req.Header.Set("Authorization", "Bearer "+testToken)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var view AlertingView
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &view))
	require.NotNil(t, view.DailyDigest)
	require.NotNil(t, view.DailyDigest.Last)
	require.Equal(t, "2026-12-19", view.DailyDigest.Last.Date)
	require.Equal(t, got.Digest.IncidentsTotal, view.DailyDigest.Last.Incidents)
	require.Equal(t, 2, view.DailyDigest.Last.SourceErrors)
	require.Equal(t, []string{"digest-hook"}, view.DailyDigest.Last.Channels)
}

func TestDailyDigestLoopEndToEnd(t *testing.T) {
	ctx := context.Background()
	st := openDigestStore(t)
	tg := newTarget(t, http.StatusInternalServerError)
	rc := newReceiver(t)
	dir := t.TempDir()

	yaml := noQuiet + `
checks:
  - name: down-api
    type: http
    env: prod
    severity: critical
    url: ` + tg.URL + `/
    interval: 50ms
    fail_threshold: 1
    recovery_threshold: 1
channels:
  - name: hook
    type: webhook
    url: ` + rc.URL + `
  - name: digest
    type: webhook
    url: ` + rc.URL + `
alert_rules:
  - name: silence-all
    match: {}
    channels: []
    replace: true
daily_digest:
  at: "00:00"
  timezone: UTC
  channels: [digest]
`
	writeConfig(t, dir, yaml)
	s := New(serverConfig(), st, configsrc.Dir{Path: dir})
	s.DispatchInterval = 20 * time.Millisecond
	s.DigestInterval = 20 * time.Millisecond
	s.DigestGrace = 24 * time.Hour

	// Seed an already-open down incident before Run starts so the first digest tick sees it immediately.
	t0 := time.Now().UTC().Add(-10 * time.Minute)
	spec, _ := json.Marshal(config.Check{Name: "down-api", Type: "http", Env: "prod", Severity: "critical", URL: tg.URL + "/"})
	_, err := st.SyncChecks(ctx, []store.CheckRow{{Name: "down-api", Type: "http", Env: "prod", Severity: "critical", Owner: "git", Spec: spec}}, t0)
	require.NoError(t, err)
	_, err = st.ApplyEvaluation(ctx, store.Evaluation{
		Subject: alert.Subject{Check: "down-api", Type: "http", Env: "prod", Severity: "critical"},
		State:   eval.State{Status: check.StatusDown, Candidate: check.StatusDown, Since: t0, LastResultAt: t0},
		Action:  eval.Action{Kind: eval.ActOpen, Level: check.StatusDown},
		At:      t0,
		Message: "status 500",
		Route:   alert.Route{},
	})
	require.NoError(t, err)

	stop := startRun(t, s)
	defer func() { _ = stop() }()

	requireExactlyOne(t, func() int { return rc.count("", alert.EventDigest) }, "daily digest sent once")
	n, ok := rc.find("", alert.EventDigest)
	require.True(t, ok)
	require.Equal(t, 1, n.Digest.IncidentsTotal)
	require.Equal(t, "down-api", n.Digest.Incidents[0].Check)
	require.True(t, n.Digest.Incidents[0].Silenced)
}

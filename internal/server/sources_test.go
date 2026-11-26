package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/agents"
	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/configsrc"
	"uptight.io/uptight/internal/testutil"
)

const pushToken = "push-token-0123456789"

func pushSource() config.Source {
	return config.Source{Name: "telegraf", Type: config.SourcePush, Env: "prod", Token: pushToken}
}

// sourcePushReq is a push to source name with token and body.
func sourcePushReq(name, token, body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/ingest/v1/sources/"+name, strings.NewReader(body))
	r.SetPathValue("name", name)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	return r
}

func TestSourcePushRefusesBadTokens(t *testing.T) {
	s := New(serverConfig(), nil, configsrc.Dir{Path: t.TempDir()})
	prom := config.Source{Name: "prom", Type: config.SourcePrometheus, Env: "prod", URL: "http://p.example"}
	s.rt.Store(&Runtime{Config: &config.Config{}, Sources: map[string]config.Source{"telegraf": pushSource(), "prom": prom}})

	for _, tc := range []struct{ name, token string }{
		{"telegraf", ""},
		{"telegraf", "wrong-token-0123456789"},
		{"telegraf", pushToken + "x"},
		{"nope", pushToken},
		{"prom", pushToken}, // a pull source takes no pushes
		{"prom", ""},
	} {
		w := httptest.NewRecorder()
		s.handleSourcePush(w, sourcePushReq(tc.name, tc.token, `{"hosts":[{"host":"a","cpu_pct":1}]}`))
		require.Equal(t, http.StatusUnauthorized, w.Code, tc)
		require.JSONEq(t, `{"error":"unknown source or invalid token"}`, w.Body.String(), "unknown and wrong answer alike")
	}
}

func TestSourcePushBeforeLoadIsNotReady(t *testing.T) {
	s := New(serverConfig(), nil, configsrc.Dir{Path: t.TempDir()})
	s.rt.Store(&Runtime{Config: &config.Config{}, Sources: map[string]config.Source{"telegraf": pushSource()}})

	w := httptest.NewRecorder()
	s.handleSourcePush(w, sourcePushReq("telegraf", pushToken, `{"hosts":[{"host":"a","cpu_pct":1}]}`))
	require.Equal(t, http.StatusServiceUnavailable, w.Code)

	w = httptest.NewRecorder()
	s.handleSourcePush(w, sourcePushReq("telegraf", pushToken, `{"hosts":`))
	require.Equal(t, http.StatusBadRequest, w.Code)
	require.Contains(t, w.Body.String(), "malformed JSON")
}

func TestReadSourceBodyLimit(t *testing.T) {
	big := strings.Repeat("x", maxSourceBody+1)
	w := httptest.NewRecorder()
	_, err := readSourceBody(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(big)))
	require.Error(t, err)
	require.Equal(t, http.StatusRequestEntityTooLarge, w.Code)

	w = httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("not gzip"))
	r.Header.Set("Content-Encoding", "gzip")
	_, err = readSourceBody(w, r)
	require.Error(t, err)
	require.Equal(t, http.StatusBadRequest, w.Code)
}

func TestForwardableIngest(t *testing.T) {
	require.True(t, forwardable(http.MethodPost, "/ingest/v1/sources/telegraf"))
}

func testSourceSet() *sourceCheckSet {
	mk := func(name, kind, target string) sourceCheck {
		return sourceCheck{Check: config.Check{Name: name, Type: kind, Env: "prod", Severity: "critical",
			Tags: map[string]string{"host": "db-01", "source": "telegraf"}}, ID: 7,
			Source: "telegraf", Host: "db-01", Kind: kind, Target: target}
	}
	return &sourceCheckSet{m: map[string]sourceCheck{
		"db-01:cpu":       mk("db-01:cpu", "cpu", "cpu"),
		"db-01:disk:root": mk("db-01:disk:root", "disk", "/"),
	}}
}

func TestBuildLiveChecksIncludesSources(t *testing.T) {
	rt := &Runtime{Checks: map[string]config.Check{"site": {Name: "site", Type: "http"}},
		Settings: map[string]config.Settings{}, CheckIDs: map[string]int64{}}
	out := buildLiveChecks(rt, agents.NewRegistry(nil), nil, testSourceSet())
	require.Len(t, out, 3)
	require.Equal(t, "site", out[0].Name)
	cpu := out[1]
	require.Equal(t, "db-01:cpu", cpu.Name)
	require.Equal(t, sourceOwner, cpu.Owner)
	require.Equal(t, sourceCheckSource, cpu.Source)
	require.Equal(t, "db-01", cpu.Host)
	require.Equal(t, "", cpu.AgentID)
	require.Equal(t, "/", out[2].Identity)

	// The config check wins a name clash.
	rt.Checks["db-01:cpu"] = config.Check{Name: "db-01:cpu", Type: "http"}
	out = buildLiveChecks(rt, agents.NewRegistry(nil), nil, testSourceSet())
	require.Len(t, out, 3)
	require.Equal(t, "config", out[0].Source)
}

func TestDashboardGroupsSourceHosts(t *testing.T) {
	rows := []CheckStatus{
		{Name: "db-01:cpu", Type: "cpu", Status: check.StatusDown, Source: sourceCheckSource, Host: "db-01"},
		{Name: "db-01:memory", Type: "memory", Status: check.StatusUp, Source: sourceCheckSource, Host: "db-01"},
		{Name: "site", Type: "http", Status: check.StatusUp, Source: "config"},
	}
	q, err := parseDashboardQuery(nil)
	require.NoError(t, err)
	view := buildDashboard(rows, nil, nil, q)
	require.Len(t, view.Groups, 2)
	require.Equal(t, "host:db-01", view.Groups[0].Key)
	require.Equal(t, "host", view.Groups[0].Kind)
	require.Equal(t, "db-01", view.Groups[0].Title)
	require.Equal(t, 2, view.Groups[0].Counts.Total)
	require.Equal(t, "external", view.Groups[1].Key)

	require.Equal(t, "host:db-01", serverKey(rows[0]))
	require.Equal(t, "", serverKey(rows[2]))
}

func TestSourceServerHosts(t *testing.T) {
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	s := New(serverConfig(), nil, configsrc.Dir{Path: t.TempDir()})
	s.rt.Store(&Runtime{Config: &config.Config{}, Sources: map[string]config.Source{"telegraf": pushSource()}})
	s.sourceChecks.Store(testSourceSet())
	s.sources.seen = map[string]*sourceSeen{
		"db-01:cpu":       {Source: "telegraf", Host: "db-01", LastAt: now.Add(-time.Minute), LastSeen: now.Add(-time.Minute)},
		"db-01:disk:root": {Source: "telegraf", Host: "db-01", LastAt: now.Add(-time.Hour), LastSeen: now.Add(-2 * time.Minute)},
	}
	hosts := s.sourceServerHosts(now)
	require.Len(t, hosts, 1)
	h := hosts[0]
	require.Equal(t, "host:db-01", h.key)
	require.Equal(t, "source-db-01", h.row.ID)
	require.Equal(t, "push:telegraf", h.row.Source)
	require.False(t, h.row.Silent, "one metric is fresh")
	require.Equal(t, now.Add(-time.Minute), *h.row.LastSeenAt)
	require.Nil(t, h.row.Agent)

	s.sources.seen["db-01:cpu"].LastAt = now.Add(-time.Hour)
	require.True(t, s.sourceServerHosts(now)[0].row.Silent, "every metric is stale")
}

func TestSourceStatus(t *testing.T) {
	s := New(serverConfig(), nil, configsrc.Dir{Path: t.TempDir()})
	set := testSourceSet()
	v := s.sourceStatusLocked(pushSource(), set)
	require.True(t, v.Running)
	require.Equal(t, "/ingest/v1/sources/telegraf", v.PushPath)
	require.Equal(t, 1, v.Hosts)
	require.Equal(t, 2, v.Checks)
	require.Equal(t, []string{}, v.Conflicts)
	require.Equal(t, 300, v.StaleAfterS)

	prom := config.Source{Name: "prom", Type: config.SourcePrometheus, Env: "prod", URL: "http://p.example"}
	v = s.sourceStatusLocked(prom, set)
	require.False(t, v.Running, "no puller, or no licence")
	// Community: "needs the Uptight Pro build with a Team licence"; a Pro
	// build without one: "needs an Uptight Team licence".
	require.Contains(t, v.NotRunning, "Team licence")
	require.Equal(t, 60, v.IntervalS)
	require.Empty(t, v.PushPath)
	require.Equal(t, 0, v.Checks)
}

// TestSourcePushLifecycle drives a push source end to end on a database:
// checks are created on the first push, evaluated, go stale, and are
// retired with their incidents resolved when the source is removed.
func TestSourcePushLifecycle(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	s := newTestServer(t, st, configsrc.Dir{Path: t.TempDir()})
	ctx := context.Background()
	src := `sources:
  - name: telegraf
    type: push
    env: prod
    token: ` + pushToken + `
    stale_after: 1m
    cpu: { warn_pct: 70, crit_pct: 80 }
`
	with := loadConfig(t, configYAML(nil, "http://127.0.0.1:1", catchAll)+src)
	without := loadConfig(t, configYAML(nil, "http://127.0.0.1:1", catchAll))
	require.NoError(t, s.loadSourceChecks(ctx))
	require.NoError(t, s.Apply(ctx, with, "rev1"))

	push := func(body string) (int, PushResponse) {
		w := httptest.NewRecorder()
		s.handleSourcePush(w, sourcePushReq("telegraf", pushToken, body))
		var resp PushResponse
		if w.Code == http.StatusOK || w.Code == http.StatusBadRequest {
			_ = json.Unmarshal(w.Body.Bytes(), &resp)
		}
		return w.Code, resp
	}
	// fail_threshold is 2 for cpu: two high readings open an incident.
	for i := range 2 {
		at := time.Now().Add(time.Duration(i-2) * time.Second).UTC().Format(time.RFC3339Nano)
		code, resp := push(`{"hosts":[{"host":"db-01","at":"` + at + `","cpu_pct":93,"disks":[{"mount":"/","used_pct":10}]},
			{"host":"","cpu_pct":1}]}`)
		require.Equal(t, http.StatusOK, code)
		require.Equal(t, 2, resp.Checks)
		require.Len(t, resp.Rejected, 1)
	}
	sc, ok := s.sourceChecks.Load().Get("db-01:cpu")
	require.True(t, ok)
	require.NotZero(t, sc.ID)
	snap, _, ok := s.engine.Snapshot("db-01:cpu")
	require.True(t, ok)
	require.Equal(t, check.StatusDown, snap.Status)
	require.Len(t, outboxEvents(t, st, "db-01:cpu", alert.EventOpened), 1)

	// An older sample than the check has is ignored.
	code, resp := push(`{"hosts":[{"host":"db-01","at":"2020-01-01T00:00:00Z","cpu_pct":1}]}`)
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, 0, resp.Checks)

	// Past stale_after the sweep reports unknown.
	s.sources.mu.Lock()
	for _, sn := range s.sources.seen {
		sn.LastAt = time.Now().Add(-2 * time.Minute)
	}
	s.sources.mu.Unlock()
	s.sweepSources(ctx, time.Now())
	snap, _, _ = s.engine.Snapshot("db-01:disk:root")
	require.Contains(t, snap.LastMessage, "no data from source telegraf")

	// Removing the source retires its checks and resolves the incident.
	require.NoError(t, s.Apply(ctx, without, "rev2"))
	_, ok = s.sourceChecks.Load().Get("db-01:cpu")
	require.False(t, ok)
	resolved := outboxEvents(t, st, "db-01:cpu", alert.EventResolved)
	require.Len(t, resolved, 1)
	require.Equal(t, reasonSourceRemoved, resolved[0].Message)
}

func TestSourceCheckRefusesTestNow(t *testing.T) {
	s := New(serverConfig(), nil, configsrc.Dir{Path: t.TempDir()})
	s.rt.Store(&Runtime{Config: &config.Config{}, Checks: map[string]config.Check{}})
	s.sourceChecks.Store(testSourceSet())
	r := httptest.NewRequest(http.MethodPost, "/api/v1/checks/db-01:cpu/test", nil)
	r.SetPathValue("name", "db-01:cpu")
	w := httptest.NewRecorder()
	s.handleTestLive(w, r)
	require.Equal(t, http.StatusConflict, w.Code)
	require.Contains(t, w.Body.String(), "reported by the data source telegraf")
}

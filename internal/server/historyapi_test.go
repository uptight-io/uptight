package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/agents"
	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/configsrc"
	"github.com/brandonmc21/uptight/internal/store"
	"github.com/brandonmc21/uptight/internal/testutil"
)

func TestRangeStart(t *testing.T) {
	now := time.Date(2026, 11, 10, 14, 30, 0, 0, time.UTC)
	for rng, want := range map[string]time.Time{
		"24h": time.Date(2026, 11, 9, 15, 0, 0, 0, time.UTC),
		"7d":  time.Date(2026, 11, 3, 15, 0, 0, 0, time.UTC),
		"30d": time.Date(2026, 10, 12, 0, 0, 0, 0, time.UTC),
		"90d": time.Date(2026, 8, 13, 0, 0, 0, 0, time.UTC),
	} {
		require.True(t, want.Equal(rangeStart(rng, now)), "%s: %s", rng, rangeStart(rng, now))
	}
	// A non-UTC now gives the same UTC slots.
	la := time.FixedZone("x", -8*3600)
	require.True(t, rangeStart("30d", now.In(la)).Equal(time.Date(2026, 10, 12, 0, 0, 0, 0, time.UTC)))
}

func TestHistorySummary(t *testing.T) {
	buckets := []HistoryBucket{
		{Total: 10, Up: 7, Warning: 1, Down: 1, AvgMS: 100, MaxMS: 900},
		{Total: 30, Up: 30, AvgMS: 200, MaxMS: 300},
	}
	s := historySummary(buckets, true)
	require.Equal(t, 40, s.Total)
	require.Equal(t, 37, s.Up)
	require.Equal(t, 1, s.Warning)
	require.Equal(t, 1, s.Down)
	require.Equal(t, 1, s.Unknown)
	require.NotNil(t, s.AvgMS)
	require.Equal(t, 175, *s.AvgMS)
	require.NotNil(t, s.MaxMS)
	require.Equal(t, 900, *s.MaxMS)
	require.Nil(t, s.P95MS)
	require.Zero(t, s.IncidentsOpened)

	s = historySummary(buckets, false)
	require.Equal(t, HistorySummary{Total: 40, Up: 37, Warning: 1, Down: 1, Unknown: 1}, s)

	require.Equal(t, HistorySummary{}, historySummary(nil, true))
	// Empty buckets do not make a max of 0.
	s = historySummary([]HistoryBucket{{Total: 0}, {Total: 2, Up: 2, AvgMS: 5, MaxMS: 7}}, true)
	require.Equal(t, 5, *s.AvgMS)
	require.Equal(t, 7, *s.MaxMS)
}

func TestLatencyFor(t *testing.T) {
	for _, typ := range []string{"http", "http-flow", "tcp", "ping", "dns", "cert", "agent-http", "agent-tcp"} {
		require.True(t, latencyFor(typ, "x", agents.Output{}, false), typ)
	}
	for _, typ := range []string{"disk", "agent", "internal", "cpu"} {
		require.False(t, latencyFor(typ, "x", agents.Output{}, false), typ)
	}
	name := "web1:pm2:api"
	out := func(health string) agents.Output {
		return agents.Output{Checks: []agents.CheckDef{{Name: name, Spec: agentproto.CheckSpec{Kind: "pm2", HealthURL: health}}}}
	}
	require.False(t, latencyFor("pm2", name, agents.Output{}, false))
	require.False(t, latencyFor("pm2", name, out(""), true))
	require.True(t, latencyFor("pm2", name, out("http://127.0.0.1:3000/health"), true))
	require.False(t, latencyFor("pm2", "web1:pm2:other", out("http://127.0.0.1:3000/health"), true))
	require.False(t, latencyFor("disk", name, out("http://127.0.0.1:3000/health"), true), "only process kinds")
}

func historyServer(t *testing.T, rows ...store.CheckRow) (*store.Store, *httptest.Server, map[string]int64) {
	t.Helper()
	st := openStore(t, testutil.NewDB(t))
	ctx := context.Background()
	for i := range rows {
		if rows[i].Env == "" {
			rows[i].Env, rows[i].Severity, rows[i].Spec = "prod", "critical", json.RawMessage(`{}`)
		}
	}
	synced, err := st.SyncChecks(ctx, rows, time.Now())
	require.NoError(t, err)
	s := newTestServer(t, st, configsrc.Dir{Path: t.TempDir()})
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)
	return st, hs, synced.IDs
}

func historyOf(t *testing.T, hs *httptest.Server, name, rng string) (HistoryView, string) {
	t.Helper()
	code, body := get(t, hs.URL+"/api/v1/checks/"+name+"/history?range="+rng, testToken)
	require.Equal(t, http.StatusOK, code, body)
	var h HistoryView
	require.NoError(t, json.Unmarshal([]byte(body), &h))
	return h, body
}

func TestCheckResultsWindow(t *testing.T) {
	st, hs, ids := historyServer(t, store.CheckRow{Name: "win", Type: "http"})
	ctx := context.Background()
	t0 := time.Now().Add(-10 * time.Minute).Truncate(time.Second).UTC()
	for i := range 10 {
		require.NoError(t, st.InsertResult(ctx, store.ResultRow{Time: t0.Add(time.Duration(i) * time.Second), CheckID: ids["win"],
			Status: check.StatusUp, LatencyMS: i}))
	}
	at := func(d time.Duration) string { return url.QueryEscape(t0.Add(d).Format(time.RFC3339Nano)) }
	page := func(query string) listResponse[ResultView] {
		t.Helper()
		code, body := get(t, hs.URL+"/api/v1/checks/win/results?"+query, testToken)
		require.Equal(t, http.StatusOK, code, body)
		var out listResponse[ResultView]
		require.NoError(t, json.Unmarshal([]byte(body), &out))
		return out
	}
	times := func(p listResponse[ResultView]) []time.Time {
		out := []time.Time{}
		for _, it := range p.Items {
			out = append(out, it.Time.UTC())
		}
		return out
	}
	window := "from=" + at(3*time.Second) + "&to=" + at(7*time.Second)
	first := page(window + "&limit=2")
	require.Equal(t, []time.Time{t0.Add(6 * time.Second), t0.Add(5 * time.Second)}, times(first))
	require.NotNil(t, first.NextCursor)
	second := page(window + "&limit=2&before=" + url.QueryEscape(*first.NextCursor))
	require.Equal(t, []time.Time{t0.Add(4 * time.Second), t0.Add(3 * time.Second)}, times(second))
	require.Nil(t, second.NextCursor)

	toOnly := page("to=" + at(2*time.Second))
	require.Equal(t, []time.Time{t0.Add(time.Second), t0}, times(toOnly))
	fromOnly := page("from=" + at(8*time.Second))
	require.Equal(t, []time.Time{t0.Add(9 * time.Second), t0.Add(8 * time.Second)}, times(fromOnly))

	for query, want := range map[string]string{
		"from=nope": `{"error":"invalid from"}`,
		"to=nope":   `{"error":"invalid to"}`,
		"from=" + at(3*time.Second) + "&to=" + at(3*time.Second): `{"error":"from must be before to"}`,
		"from=" + at(4*time.Second) + "&to=" + at(3*time.Second): `{"error":"from must be before to"}`,
	} {
		code, body := get(t, hs.URL+"/api/v1/checks/win/results?"+query, testToken)
		require.Equal(t, http.StatusBadRequest, code, query)
		require.JSONEq(t, want, body, query)
	}
	// Validation runs before the check lookup.
	code, _ := get(t, hs.URL+"/api/v1/checks/missing/results?from=nope", testToken)
	require.Equal(t, http.StatusBadRequest, code)
	code, _ = get(t, hs.URL+"/api/v1/checks/missing/results?from="+at(0), testToken)
	require.Equal(t, http.StatusNotFound, code)
}

func bucketSums(h HistoryView) (total, up, warning, down int) {
	for _, b := range h.Buckets {
		total += b.Total
		up += b.Up
		warning += b.Warning
		down += b.Down
	}
	return
}

func TestCheckHistoryRangeFields(t *testing.T) {
	st, hs, ids := historyServer(t,
		store.CheckRow{Name: "rf", Type: "http"},
		store.CheckRow{Name: "dsk", Type: "disk"},
		store.CheckRow{Name: "gone", Type: "http"})
	ctx := context.Background()

	now := time.Now().UTC()
	if wait := now.Truncate(time.Hour).Add(time.Hour).Sub(now); wait < 10*time.Second {
		time.Sleep(wait + time.Second)
		now = time.Now().UTC()
	}
	ret := store.Retention{Raw: 720 * time.Hour, Hourly: 9600 * time.Hour}
	rowT := rangeStart("7d", now).Add(time.Minute)
	require.NoError(t, st.InsertResult(ctx, store.ResultRow{Time: rowT, CheckID: ids["rf"], Status: check.StatusUp, LatencyMS: 10}))
	require.NoError(t, st.InsertResult(ctx, store.ResultRow{Time: rangeStart("7d", now).Add(-time.Minute), CheckID: ids["rf"],
		Status: check.StatusDown, LatencyMS: 10}))
	require.NoError(t, st.Maintain(ctx, rowT.Truncate(time.Hour).Add(time.Hour), ret))
	require.NoError(t, st.InsertResult(ctx, store.ResultRow{Time: now, CheckID: ids["rf"], Status: check.StatusUp, LatencyMS: 20}))

	h, body := historyOf(t, hs, "rf", "7d")
	require.True(t, h.From.Equal(rangeStart("7d", h.To)), "%s %s", h.From, h.To)
	require.True(t, h.Latency)
	total, _, _, _ := bucketSums(h)
	require.Equal(t, 2, total, "the first slot counts, the hour before the range does not")
	require.Equal(t, 2, h.Summary.Total)
	rec, err := st.CheckByName(ctx, "rf")
	require.NoError(t, err)
	require.True(t, h.MonitoredSince.Equal(rec.CreatedAt), "%s %s", h.MonitoredSince, rec.CreatedAt)
	require.Nil(t, h.RetiredAt)
	require.WithinDuration(t, h.To.Add(-720*time.Hour), h.RawSince, time.Second)
	require.NotNil(t, h.Incidents)
	require.Empty(t, h.Incidents)
	require.Zero(t, h.IncidentsOverlapping)
	require.Contains(t, body, `"incidents":[]`)
	require.Contains(t, body, `"retired_at":null`)
	require.Contains(t, body, `"p95_ms":`)
	require.Contains(t, body, `"monitored_since":"`)
	require.Contains(t, body, `"raw_since":"`)

	require.NoError(t, st.InsertResult(ctx, store.ResultRow{Time: now, CheckID: ids["dsk"], Status: check.StatusUp, LatencyMS: 3}))
	h, body = historyOf(t, hs, "dsk", "24h")
	require.False(t, h.Latency)
	require.Equal(t, 1, h.Summary.Total)
	require.Contains(t, body, `"latency":false`)
	require.Contains(t, body, `"avg_ms":null`)
	require.Contains(t, body, `"max_ms":null`)
	require.Contains(t, body, `"p95_ms":null`)

	_, err = st.SyncChecks(ctx, []store.CheckRow{
		{Name: "rf", Type: "http", Env: "prod", Severity: "critical", Spec: json.RawMessage(`{}`)},
		{Name: "dsk", Type: "disk", Env: "prod", Severity: "critical", Spec: json.RawMessage(`{}`)},
	}, time.Now())
	require.NoError(t, err)
	h, _ = historyOf(t, hs, "gone", "24h")
	require.NotNil(t, h.RetiredAt)
	require.Equal(t, time.UTC, h.RetiredAt.Location())

	for _, rng := range []string{"24h", "7d", "30d", "90d"} {
		h, _ := historyOf(t, hs, "rf", rng)
		total, up, warning, down := bucketSums(h)
		require.Equal(t, total, h.Summary.Total, rng)
		require.Equal(t, up, h.Summary.Up, rng)
		require.Equal(t, warning, h.Summary.Warning, rng)
		require.Equal(t, down, h.Summary.Down, rng)
		require.True(t, h.From.Equal(rangeStart(rng, h.To)), rng)
	}
}

func TestCheckHistoryP95(t *testing.T) {
	st, hs, ids := historyServer(t, store.CheckRow{Name: "p", Type: "http"}, store.CheckRow{Name: "slow", Type: "http"})
	ctx := context.Background()
	require.NoError(t, st.Maintain(ctx, time.Now(), store.Retention{Raw: 720 * time.Hour, Hourly: 9600 * time.Hour}))
	base := time.Now().Add(-time.Minute)
	for i := range 20 {
		require.NoError(t, st.InsertResult(ctx, store.ResultRow{Time: base.Add(time.Duration(i) * time.Millisecond), CheckID: ids["p"],
			Status: check.StatusUp, LatencyMS: 10 * (i + 1)}))
	}
	h, _ := historyOf(t, hs, "p", "24h")
	require.NotNil(t, h.Summary.P95MS)
	require.Equal(t, 190, *h.Summary.P95MS)
	require.Equal(t, 105, *h.Summary.AvgMS)
	require.Equal(t, 200, *h.Summary.MaxMS)

	h, body := historyOf(t, hs, "p", "90d")
	require.Nil(t, h.Summary.P95MS, "90d starts before raw retention")
	require.Contains(t, body, `"p95_ms":null`)
	require.NotNil(t, h.Summary.AvgMS)

	_, err := st.Pool().Exec(ctx, `INSERT INTO results (time, check_id, status, latency_ms)
		SELECT $1::timestamptz + (g * interval '1 millisecond'), $2, 1, g % 5000 FROM generate_series(1, 300000) g`,
		time.Now().Add(-time.Hour), ids["slow"])
	require.NoError(t, err)
	old := p95Timeout
	p95Timeout = time.Millisecond
	t.Cleanup(func() { p95Timeout = old })
	h, _ = historyOf(t, hs, "slow", "24h")
	require.Nil(t, h.Summary.P95MS, "a timed out p95 is omitted, not an error")
	require.NotNil(t, h.Summary.AvgMS)
	require.Equal(t, 300000, h.Summary.Total)
}

func TestCheckHistoryIncidents(t *testing.T) {
	st, hs, _ := historyServer(t, store.CheckRow{Name: "inc", Type: "http"}, store.CheckRow{Name: "many", Type: "http"})
	ctx := context.Background()
	insert := func(name string, level check.Status, opened time.Time, resolved *time.Time, ackedBy *string) {
		t.Helper()
		_, err := st.Pool().Exec(ctx, `INSERT INTO incidents (check_name, level, opened_at, resolved_at, acked_at, acked_by, message, channels, last_notified_at)
			VALUES ($1, $2, $3, $4, $5, $6, 'm', '{}', $3)`, name, int16(level), opened, resolved, ackedAtFor(ackedBy, opened), ackedBy)
		require.NoError(t, err)
	}
	now := time.Now().UTC()
	insert("inc", check.StatusDown, now.Add(-30*time.Hour), new(now.Add(-29*time.Hour)), nil)
	insert("inc", check.StatusDown, now.Add(-2*time.Hour), new(now.Add(-time.Hour)), new("alice"))
	insert("inc", check.StatusWarning, now.Add(-10*time.Minute), nil, nil)

	h, body := historyOf(t, hs, "inc", "24h")
	require.Equal(t, 2, h.IncidentsOverlapping)
	require.Equal(t, 2, h.Summary.IncidentsOpened)
	require.Len(t, h.Incidents, 2)
	require.Equal(t, check.StatusWarning, h.Incidents[0].Level)
	require.Equal(t, check.StatusWarning, h.Incidents[0].PeakLevel)
	require.Nil(t, h.Incidents[0].ResolvedAt)
	require.Equal(t, "", h.Incidents[0].AckedBy)
	require.Equal(t, "alice", h.Incidents[1].AckedBy)
	require.Equal(t, check.StatusDown, h.Incidents[1].Level)
	require.NotNil(t, h.Incidents[1].ResolvedAt)
	require.Equal(t, time.UTC, h.Incidents[1].OpenedAt.Location())
	require.Contains(t, body, `"level":"warning","peak_level":"warning"`)
	require.Contains(t, body, `"resolved_at":null`)

	h, _ = historyOf(t, hs, "inc", "7d")
	require.Equal(t, 3, h.IncidentsOverlapping)
	require.Equal(t, 3, h.Summary.IncidentsOpened)

	for i := range 60 {
		opened := now.Add(-23*time.Hour + time.Duration(i)*20*time.Minute)
		insert("many", check.StatusDown, opened, new(opened.Add(10*time.Minute)), nil)
	}
	h, _ = historyOf(t, hs, "many", "24h")
	require.Len(t, h.Incidents, historyIncidentLimit)
	require.Equal(t, 60, h.IncidentsOverlapping)
	require.Equal(t, 60, h.Summary.IncidentsOpened)
	require.True(t, h.Incidents[0].OpenedAt.After(h.Incidents[1].OpenedAt), "newest opened first")
}

// ackedAtFor is opened when ackedBy is set (an acked incident has an
// acked_at), else nil.
func ackedAtFor(ackedBy *string, opened time.Time) *time.Time {
	if ackedBy == nil {
		return nil
	}
	return &opened
}

func TestCheckHistoryIncidentLabels(t *testing.T) {
	st, hs, _ := historyServer(t, store.CheckRow{Name: "d", Type: "disk"}, store.CheckRow{Name: "h", Type: "http"})
	ctx := context.Background()
	now := time.Now().UTC()
	for _, name := range []string{"d", "h"} {
		var id int64
		require.NoError(t, st.Pool().QueryRow(ctx, `INSERT INTO incidents (check_name, level, opened_at, resolved_at, acked_at, acked_by, message, channels, last_notified_at)
			VALUES ($1, $2, $3, NULL, NULL, NULL, 'm', '{}', $3) RETURNING id`, name, int16(check.StatusWarning), now.Add(-10*time.Minute)).Scan(&id))
		_, err := st.Pool().Exec(ctx, `INSERT INTO incident_events (incident_id, at, kind, level) VALUES ($1, $2, 'escalated', $3)`,
			id, now.Add(-5*time.Minute), int16(check.StatusDown))
		require.NoError(t, err)
	}

	h, body := historyOf(t, hs, "d", "24h")
	require.Len(t, h.Incidents, 1)
	require.Equal(t, check.StatusWarning, h.Incidents[0].Level)
	require.Equal(t, check.StatusDown, h.Incidents[0].PeakLevel)
	require.Equal(t, "warning", h.Incidents[0].LevelLabel)
	require.Equal(t, "critical", h.Incidents[0].PeakLevelLabel)
	require.Contains(t, body, `"level":"warning","peak_level":"down","level_label":"warning","peak_level_label":"critical"`)

	h, _ = historyOf(t, hs, "h", "24h")
	require.Len(t, h.Incidents, 1)
	require.Equal(t, "warning", h.Incidents[0].LevelLabel)
	require.Equal(t, "down", h.Incidents[0].PeakLevelLabel)
}

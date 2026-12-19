package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/agents"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/configsrc"
	"uptight.io/uptight/internal/store"
	"uptight.io/uptight/internal/testutil"
)

// getWithHeader GETs url with the test token and returns the status, body
// and response header.
func getWithHeader(t *testing.T, url string) (int, string, http.Header) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+testToken)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, string(b), resp.Header
}

// newWorkerEnv is an agent server with web1 (agentID(1)) watching pm2 worker.
func newWorkerEnv(t *testing.T) *agentEnv {
	t.Helper()
	e := newAgentEnv(t)
	key := e.enroll(t, agentID(1), "web1")
	e.push(t, key, pushReq(agentID(1), "web1", []agentproto.InventoryItem{pm2("worker")}))
	return e
}

func TestChecksListIncludesAgentChecks(t *testing.T) {
	e := newWorkerEnv(t)

	var list []CheckStatus
	e.adminGet(t, "/api/v1/checks", &list)
	names := []string{}
	for _, c := range list {
		names = append(names, c.Name)
	}
	require.Equal(t, []string{"uptight-config", "web1:agent", "web1:pm2:worker"}, names,
		"config checks first, then agent checks, each by name")
	w := list[2]
	require.Equal(t, "agent", w.Owner)
	require.Equal(t, "discovered", w.Source)
	require.Equal(t, "web1", w.Host)
	require.Equal(t, agentID(1), w.AgentID)
	require.Equal(t, "pm2", w.Type)
	require.NotZero(t, w.ID)
	require.Equal(t, int64(30000), w.IntervalMS)
	require.Equal(t, "web1", w.Tags["host"])
	require.Empty(t, w.History24h)
	require.Equal(t, "heartbeat", list[1].Source)
	require.Equal(t, "internal", list[0].Owner)
	require.Equal(t, "internal", list[0].Source)
	require.Empty(t, list[0].Host)

	code, body, hdr := getWithHeader(t, e.url+"/api/v1/checks?owner=agent&limit=1")
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, "2", hdr.Get("X-Total-Count"))
	require.NoError(t, json.Unmarshal([]byte(body), &list))
	require.Len(t, list, 1)
	require.Equal(t, "web1:agent", list[0].Name)
	require.NotContains(t, body, "history_24h")

	code, body, hdr = getWithHeader(t, e.url+"/api/v1/checks?owner=agent&limit=1&offset=1")
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, "2", hdr.Get("X-Total-Count"))
	require.NoError(t, json.Unmarshal([]byte(body), &list))
	require.Equal(t, "web1:pm2:worker", list[0].Name)

	for query, want := range map[string][]string{
		"source=heartbeat,internal": {"uptight-config", "web1:agent"},
		"type=pm2":                  {"web1:pm2:worker"},
		"env=uptight":               {"uptight-config"},
		"agent=" + agentID(1):       {"web1:agent", "web1:pm2:worker"},
		"q=WORKER":                  {"web1:pm2:worker"},
		"status=unknown":            {"web1:pm2:worker"},
		"owner=git":                 {},
		"offset=5":                  {},
	} {
		code, body, hdr := getWithHeader(t, e.url+"/api/v1/checks?"+query)
		require.Equal(t, http.StatusOK, code, body)
		require.NoError(t, json.Unmarshal([]byte(body), &list))
		got := []string{}
		for _, c := range list {
			got = append(got, c.Name)
		}
		require.Equal(t, want, got, query)
		if query != "offset=5" {
			require.Equal(t, len(want), atoi(t, hdr.Get("X-Total-Count")), query)
		}
	}

	for query, want := range map[string]string{
		"limit=0": "invalid limit", "limit=1001": "invalid limit", "offset=-1": "invalid offset",
		"status=bogus":    "invalid status",
		"status=critical": `invalid status \"critical\": use down (disk, cpu, memory and io checks show down as critical)`,
	} {
		code, body := admin(t, http.MethodGet, e.url+"/api/v1/checks?"+query, "")
		require.Equal(t, http.StatusBadRequest, code, query)
		require.JSONEq(t, `{"error":"`+want+`"}`, body, query)
	}
}

func atoi(t *testing.T, s string) int {
	t.Helper()
	var n int
	require.NoError(t, json.Unmarshal([]byte(s), &n), s)
	return n
}

func TestCheckDetailColonAndSlashNames(t *testing.T) {
	e := newWorkerEnv(t)
	for _, path := range []string{"/api/v1/checks/web1%3Apm2%3Aworker", "/api/v1/checks/web1:pm2:worker"} {
		var d CheckDetail
		e.adminGet(t, path, &d)
		require.Equal(t, "web1:pm2:worker", d.Check.Name, path)
		require.Equal(t, "agent", d.Ownership.Owner)
		require.False(t, d.Ownership.Editable)
		require.Empty(t, d.DefinitionYAML, "agent checks have no definition")
		require.Nil(t, d.RetiredAt)
	}
	for _, path := range []string{"/api/v1/checks/a%2Fb", "/api/v1/checks/nope", "/api/v1/checks/a%2Fb/results",
		"/api/v1/checks/a%2Fb/history"} {
		code, body := admin(t, http.MethodGet, e.url+path, "")
		require.Equal(t, http.StatusNotFound, code, path)
		require.JSONEq(t, `{"error":"check not found"}`, body, path)
	}
	code, body := admin(t, http.MethodGet, e.url+"/api/v1/checks/web1%3Apm2%3Aworker/results", "")
	require.Equal(t, http.StatusOK, code, body)
}

func TestCheckDetailUIOwnership(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusOK)
	s := newTestServer(t, st, configsrc.Dir{Path: t.TempDir()})
	ctx := context.Background()
	require.NoError(t, s.Apply(ctx, loadConfig(t, configYAML([]string{checkYAML("site", tg.URL)}, "http://127.0.0.1:1", catchAll)), "rev1"))
	createUICheck(t, st, "ui-a", uiCheckSpec("ui-a", tg.URL))
	require.NoError(t, lockedApplyUI(s))
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)

	code, body := get(t, hs.URL+"/api/v1/checks/ui-a", testToken)
	require.Equal(t, http.StatusOK, code, body)
	var d CheckDetail
	require.NoError(t, json.Unmarshal([]byte(body), &d))
	require.Equal(t, "ui", d.Ownership.Owner)
	require.Equal(t, "ui", d.Ownership.File)
	require.True(t, d.Ownership.Editable)
	require.Equal(t, 1, d.Ownership.Version)
	require.Equal(t, "alice", d.Ownership.UpdatedBy)
	require.NotNil(t, d.Ownership.UpdatedAt)
	require.False(t, d.Ownership.UpdatedAt.IsZero())
	require.Equal(t, "ui", d.Check.Owner)
	require.Equal(t, "config", d.Check.Source)
	require.Contains(t, d.DefinitionYAML, "name: ui-a")

	code, body = get(t, hs.URL+"/api/v1/checks/site", testToken)
	require.Equal(t, http.StatusOK, code, body)
	var raw struct {
		Ownership map[string]any `json:"ownership"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &raw))
	require.EqualValues(t, 0, raw.Ownership["version"])
	require.NotContains(t, raw.Ownership, "updated_by")
	require.NotContains(t, raw.Ownership, "updated_at")
}

func TestCheckDetailAckedHeldMuted(t *testing.T) {
	m := newMuteEnv(t, catchAll, nil)
	ctx := context.Background()
	m.tg.code.Store(http.StatusInternalServerError)
	require.Eventually(t, func() bool { _, ok := openIncidentMessage(t, m.st, "site"); return ok }, waitFor, tick)

	detail := func() CheckDetail {
		t.Helper()
		code, body := get(t, m.url+"/api/v1/checks/site", testToken)
		require.Equal(t, http.StatusOK, code, body)
		var d CheckDetail
		require.NoError(t, json.Unmarshal([]byte(body), &d))
		return d
	}
	d := detail()
	require.Equal(t, check.StatusDown, d.Check.Status)
	require.NotNil(t, d.OpenIncidentID)
	require.Equal(t, d.OpenIncidentID, d.Check.OpenIncidentID)
	require.False(t, d.Check.Acked)
	require.False(t, d.Check.Held)
	require.False(t, d.Check.Muted)
	require.Empty(t, d.Mutes)

	_, _, err := m.st.AckIncident(ctx, *d.OpenIncidentID, "alice", time.Now())
	require.NoError(t, err)
	require.True(t, detail().Check.Acked)

	v := createMute(t, m.url, `{"kind":"check","target":"site","duration":"1h"}`)
	d = detail()
	require.True(t, d.Check.Muted)
	require.Len(t, d.Mutes, 1)
	require.Equal(t, v.ID, d.Mutes[0].ID)
}

func TestCheckDetailOwnershipAndRouting(t *testing.T) {
	m := newMuteEnv(t, catchAll, nil)
	code, body := get(t, m.url+"/api/v1/checks/site", testToken)
	require.Equal(t, http.StatusOK, code, body)
	var d CheckDetail
	require.NoError(t, json.Unmarshal([]byte(body), &d))
	require.Equal(t, "git", d.Ownership.Owner)
	require.Equal(t, "config.yaml", d.Ownership.File)
	require.False(t, d.Ownership.Editable)
	require.Zero(t, d.Ownership.Version)
	require.Len(t, d.Ownership.Revision, 64)
	require.Equal(t, []string{"all"}, d.Routing.Rules)
	require.Equal(t, []string{"hook"}, d.Routing.Channels)
	require.Contains(t, d.DefinitionYAML, "name: site")
	// An http check: intermittent detection is off by default.
	require.Equal(t, CheckSettings{IntervalMS: 200, TimeoutMS: 10000, FailThreshold: 2, RecoveryThreshold: 2,
		CertWarnDays: 5, Intermittent: CheckIntermittent{Failures: 3, Of: 10}}, d.Settings)
	require.Equal(t, "config.yaml", d.Check.File)
	require.NotNil(t, d.Services)
	require.NotNil(t, d.Mutes)
	require.Eventually(t, func() bool {
		var d CheckDetail
		_, body := get(t, m.url+"/api/v1/checks/site", testToken)
		require.NoError(t, json.Unmarshal([]byte(body), &d))
		return d.Stats24h.Total > 0
	}, waitFor, tick)

	code, body = get(t, m.url+"/api/v1/checks/uptight-config", testToken)
	require.Equal(t, http.StatusOK, code, body)
	require.NoError(t, json.Unmarshal([]byte(body), &d))
	require.Equal(t, "internal", d.Ownership.Owner)
}

func TestCheckDetailServices(t *testing.T) {
	e := newMuteAPIEnv(t)
	var d CheckDetail
	e.adminGet(t, "/api/v1/checks/site", &d)
	require.Len(t, d.Services, 1)
	require.Equal(t, CheckService{Name: "orders", Display: "Orders", Status: d.Services[0].Status}, d.Services[0])
}

func TestCheckDetailRetired(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusOK)
	s := newTestServer(t, st, configsrc.Dir{Path: t.TempDir()})
	ctx := context.Background()
	require.NoError(t, s.Apply(ctx, loadConfig(t, configYAML([]string{checkYAML("old", tg.URL)}, "http://127.0.0.1:1", catchAll)), "rev1"))
	require.NoError(t, s.Apply(ctx, loadConfig(t, configYAML(nil, "http://127.0.0.1:1", catchAll)), "rev2"))
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)

	code, body := get(t, hs.URL+"/api/v1/checks/old", testToken)
	require.Equal(t, http.StatusOK, code, body)
	var d CheckDetail
	require.NoError(t, json.Unmarshal([]byte(body), &d))
	require.NotNil(t, d.RetiredAt)
	require.Equal(t, "old", d.Check.Name)
	require.Equal(t, "http", d.Check.Type)
	require.Equal(t, "git", d.Ownership.Owner)
	require.Empty(t, d.Routing.Rules)
	require.Empty(t, d.Routing.Channels)
	require.Zero(t, d.Settings)
	require.Empty(t, d.DefinitionYAML)
	require.Contains(t, body, `"disk":null`)
	require.Contains(t, body, `"discovered":null`)
	require.Contains(t, body, `"discovery":null`)

	code, body = get(t, hs.URL+"/api/v1/checks/old/results", testToken)
	require.Equal(t, http.StatusOK, code, body)
}

func TestCheckResultsAndHistory(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	ctx := context.Background()
	synced, err := st.SyncChecks(ctx, []store.CheckRow{{Name: "hist", Type: "http", Env: "prod", Severity: "critical",
		Spec: json.RawMessage(`{}`)}}, time.Now())
	require.NoError(t, err)
	id := synced.IDs["hist"]
	t0 := time.Now().Add(-10 * time.Minute).Truncate(time.Second)
	for i, s := range []check.Status{check.StatusUp, check.StatusDown, check.StatusUp} {
		row := store.ResultRow{Time: t0.Add(time.Duration(i+1) * time.Second), CheckID: id, Status: s,
			LatencyMS: 10 * (i + 1), Message: "m"}
		if s == check.StatusDown {
			row.Detail = json.RawMessage(`{"steps":[],"certs":[{"host":"h","not_after":"2027-01-01T00:00:00Z","days_left":3}]}`)
		}
		require.NoError(t, st.InsertResult(ctx, row))
	}
	s := newTestServer(t, st, configsrc.Dir{Path: t.TempDir()})
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)

	page := func(query string) listResponse[ResultView] {
		t.Helper()
		code, body := get(t, hs.URL+"/api/v1/checks/hist/results?"+query, testToken)
		require.Equal(t, http.StatusOK, code, body)
		var out listResponse[ResultView]
		require.NoError(t, json.Unmarshal([]byte(body), &out))
		return out
	}
	first := page("limit=2")
	require.Len(t, first.Items, 2)
	require.True(t, first.Items[0].Time.Equal(t0.Add(3*time.Second)))
	require.True(t, first.Items[1].Time.Equal(t0.Add(2*time.Second)))
	require.Equal(t, check.StatusDown, first.Items[1].Status)
	require.Equal(t, "m", first.Items[1].Message)
	require.Equal(t, 20, first.Items[1].LatencyMS)
	require.JSONEq(t, `[{"host":"h","not_after":"2027-01-01T00:00:00Z","days_left":3}]`, string(first.Items[1].Certs))
	require.JSONEq(t, `[]`, string(first.Items[0].Steps), "an up result has empty steps")
	require.NotNil(t, first.NextCursor)
	require.True(t, strings.HasSuffix(*first.NextCursor, "Z"), *first.NextCursor)

	second := page("limit=2&before=" + *first.NextCursor)
	require.Len(t, second.Items, 1)
	require.True(t, second.Items[0].Time.Equal(t0.Add(time.Second)))
	require.Nil(t, second.NextCursor)

	problems := page("problems=1")
	require.Len(t, problems.Items, 1)
	require.Equal(t, check.StatusDown, problems.Items[0].Status)

	code, body := get(t, hs.URL+"/api/v1/checks/hist/results?before=yesterday", testToken)
	require.Equal(t, http.StatusBadRequest, code)
	require.JSONEq(t, `{"error":"invalid before"}`, body)
	code, body = get(t, hs.URL+"/api/v1/checks/hist/results?limit=501", testToken)
	require.Equal(t, http.StatusBadRequest, code)
	require.JSONEq(t, `{"error":"invalid limit"}`, body)

	var h HistoryView
	code, body = get(t, hs.URL+"/api/v1/checks/hist/history?range=24h", testToken)
	require.Equal(t, http.StatusOK, code, body)
	require.NoError(t, json.Unmarshal([]byte(body), &h))
	require.Equal(t, "24h", h.Range)
	require.Equal(t, "1h", h.Step)
	total := 0
	for _, b := range h.Buckets {
		total += b.Total
	}
	require.Equal(t, 3, total)

	for rng, step := range map[string]string{"7d": "1h", "30d": "1d", "90d": "1d"} {
		code, body = get(t, hs.URL+"/api/v1/checks/hist/history?range="+rng, testToken)
		require.Equal(t, http.StatusOK, code, body)
		require.NoError(t, json.Unmarshal([]byte(body), &h))
		require.Equal(t, step, h.Step, rng)
		require.NotNil(t, h.Buckets, rng)
		// The results are raw (not rolled up yet) and still count.
		total := 0
		for _, b := range h.Buckets {
			total += b.Total
		}
		require.Equal(t, 3, total, rng)
	}

	code, body = get(t, hs.URL+"/api/v1/checks/hist/history?range=1y", testToken)
	require.Equal(t, http.StatusBadRequest, code)
	require.JSONEq(t, `{"error":"invalid range"}`, body)
}

func TestDailyBuckets(t *testing.T) {
	d0 := time.Date(2026, 11, 8, 0, 0, 0, 0, time.UTC)
	got := dailyBuckets([]store.Bucket{
		{Start: d0.Add(time.Hour), Total: 2, Up: 2, AvgMS: 10, MinMS: 5, MaxMS: 15},
		{Start: d0.Add(5 * time.Hour), Total: 2, Up: 1, Down: 1, AvgMS: 30, MinMS: 20, MaxMS: 40},
		{Start: d0.Add(25 * time.Hour), Total: 1, Warning: 1, AvgMS: 7, MinMS: 7, MaxMS: 7},
	})
	require.Equal(t, []HistoryBucket{
		{T: d0, Total: 4, Up: 3, Down: 1, AvgMS: 20, MinMS: 5, MaxMS: 40},
		{T: d0.Add(24 * time.Hour), Total: 1, Warning: 1, AvgMS: 7, MinMS: 7, MaxMS: 7},
	}, got)
}

func TestCheckStatusFlapping(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusOK)
	rc := newReceiver(t)
	dir := t.TempDir()
	// An hourly check with thresholds of 1: the scheduler adds at most one
	// result, and every result below is a change.
	c := strings.NewReplacer("interval: 200ms", "interval: 1h", "fail_threshold: 2", "fail_threshold: 1",
		"recovery_threshold: 2", "recovery_threshold: 1").Replace(checkYAML("site", tg.URL))
	writeConfig(t, dir, configYAML([]string{c}, rc.URL, catchAll))
	s := New(serverConfig(), st, configsrc.Dir{Path: dir})
	s.DispatchInterval = time.Hour
	startRun(t, s)
	require.Eventually(t, s.serving, waitFor, tick)
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)

	flapping := func() bool {
		t.Helper()
		code, body := get(t, hs.URL+"/api/v1/checks/site", testToken)
		require.Equal(t, http.StatusOK, code, body)
		var d CheckDetail
		require.NoError(t, json.Unmarshal([]byte(body), &d))
		return d.Check.Flapping
	}
	summaryFlapping := func() int {
		t.Helper()
		code, body := get(t, hs.URL+"/api/v1/summary", testToken)
		require.Equal(t, http.StatusOK, code, body)
		var sum SummaryView
		require.NoError(t, json.Unmarshal([]byte(body), &sum))
		return sum.Flapping
	}
	require.False(t, flapping())
	require.Zero(t, summaryFlapping())

	at := time.Now().Add(time.Minute)
	for i := 0; i < 10; i++ {
		state, _, _ := s.engine.Snapshot("site")
		if !state.FlappingSince.IsZero() {
			break
		}
		status := check.StatusDown
		if state.Status == check.StatusDown {
			status = check.StatusUp
		}
		s.engine.HandleResult(context.Background(), "site", check.Result{Status: status, At: at, Message: "x"})
		at = at.Add(time.Minute)
	}
	require.True(t, flapping())
	require.Equal(t, 1, summaryFlapping())
}

// newDiskEnv is an agent server with an http check "site", an agent check
// "data-disk" on app-*, and app-01 (agentID(1)) watching disk /var and pm2
// worker. It returns the env and app-01's key.
func newDiskEnv(t *testing.T) (*agentEnv, string) {
	t.Helper()
	return newDiskEnvWith(t, `agent_checks:
  - name: data-disk
    kind: disk
    target: /data
    severity: warning
    on: { host: "app-*" }
`)
}

// newDiskEnvWith is newDiskEnv with agentChecks, the full agent_checks YAML
// block, in place of its data-disk entry.
func newDiskEnvWith(t *testing.T, agentChecks string) (*agentEnv, string) {
	t.Helper()
	st := openStore(t, testutil.NewDB(t))
	rc := newReceiver(t)
	dir := t.TempDir()
	writeConfig(t, dir, configYAML([]string{checkYAML("site", rc.URL)}, rc.URL, catchAll)+agentChecks)
	e := startAgentServer(t, st, dir)
	key := e.enroll(t, agentID(1), "app-01")
	e.push(t, key, pushReq(agentID(1), "app-01", diskItems()))
	return e, key
}

func diskItems() []agentproto.InventoryItem {
	return []agentproto.InventoryItem{pm2("worker"),
		{Kind: "disk", Identity: "/var", Display: "/var", State: "mounted"}}
}

func TestCheckDetailDisk(t *testing.T) {
	e, key := newDiskEnv(t)
	now := time.Now()
	e.push(t, key, pushReq(agentID(1), "app-01", diskItems(), agentproto.ResultMsg{
		Check: "app-01:disk:var", Status: check.StatusWarning, Message: "/var 91% used", At: now,
		Disk: &check.DiskInfo{Mount: "/var", FSType: "xfs", Device: "/dev/sda2", SizeBytes: 100, UsedBytes: 91,
			AvailBytes: 9, UsedPct: 91, InodesUsedPct: new(12)}}))

	for _, path := range []string{"/api/v1/checks/app-01:disk:var", "/api/v1/checks/app-01%3Adisk%3Avar"} {
		code, body := admin(t, http.MethodGet, e.url+path, "")
		require.Equal(t, http.StatusOK, code, body)
		var d struct {
			Check struct{ Name, Type string } `json:"check"`
			Disk  map[string]any              `json:"disk"`
		}
		require.NoError(t, json.Unmarshal([]byte(body), &d))
		require.Equal(t, "app-01:disk:var", d.Check.Name, path)
		require.Equal(t, "disk", d.Check.Type)
		require.Equal(t, "/var", d.Disk["mount"], path)
		require.Equal(t, "xfs", d.Disk["fstype"])
		require.Equal(t, "/dev/sda2", d.Disk["device"])
		require.EqualValues(t, 91, d.Disk["used_pct"])
		require.EqualValues(t, 12, d.Disk["inodes_used_pct"])
		require.EqualValues(t, 100, d.Disk["size_bytes"])
	}
	for _, name := range []string{"site", "app-01:data-disk", "app-01:pm2:worker"} {
		code, body := admin(t, http.MethodGet, e.url+"/api/v1/checks/"+name, "")
		require.Equal(t, http.StatusOK, code, body)
		require.Contains(t, body, `"disk":null`, name)
	}

	code, body := admin(t, http.MethodGet, e.url+"/api/v1/checks/app-01%3Adisk%3Avar/results", "")
	require.Equal(t, http.StatusOK, code, body)
	var res struct {
		Items []struct {
			Status check.Status   `json:"status"`
			Disk   map[string]any `json:"disk"`
		} `json:"items"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &res))
	require.Len(t, res.Items, 1)
	require.Equal(t, check.StatusWarning, res.Items[0].Status)
	require.Equal(t, "/var", res.Items[0].Disk["mount"])

	// The http check runs against the receiver, which answers a GET with 400.
	require.Eventually(t, func() bool {
		code, body := admin(t, http.MethodGet, e.url+"/api/v1/checks/site/results", "")
		return code == http.StatusOK && strings.Contains(body, `"status":"down"`)
	}, waitFor, tick)
	_, body = admin(t, http.MethodGet, e.url+"/api/v1/checks/site/results", "")
	require.Contains(t, body, `"disk":null`)
	require.NotContains(t, body, `"disk":{`)
}

func TestCheckDetailDiscoveredIdentity(t *testing.T) {
	e, _ := newDiskEnv(t)
	type disc struct {
		Discovered *CheckDiscovered `json:"discovered"`
		Discovery  *CheckDiscovery  `json:"discovery"`
	}
	var d disc
	e.adminGet(t, "/api/v1/checks/app-01:disk:var", &d)
	require.Equal(t, &CheckDiscovered{AgentID: agentID(1), Kind: "disk", Identity: "/var"}, d.Discovered)
	require.NotNil(t, d.Discovery)
	require.Equal(t, CheckDiscovered{AgentID: agentID(1), Kind: "disk", Identity: "/var"},
		CheckDiscovered{AgentID: d.Discovery.AgentID, Kind: d.Discovery.Kind, Identity: d.Discovery.Identity})
	d = disc{}
	e.adminGet(t, "/api/v1/checks/app-01:pm2:worker", &d)
	require.Equal(t, &CheckDiscovered{AgentID: agentID(1), Kind: "pm2", Identity: "worker"}, d.Discovered)
	require.NotNil(t, d.Discovery)
	require.Equal(t, CheckDiscovered{AgentID: agentID(1), Kind: "pm2", Identity: "worker"},
		CheckDiscovered{AgentID: d.Discovery.AgentID, Kind: d.Discovery.Kind, Identity: d.Discovery.Identity})
	for _, name := range []string{"app-01:data-disk", "app-01:agent", "site", "uptight-config"} {
		code, body := admin(t, http.MethodGet, e.url+"/api/v1/checks/"+name, "")
		require.Equal(t, http.StatusOK, code, body)
		require.Contains(t, body, `"discovered":null`, name)
		require.Contains(t, body, `"discovery":null`, name)
	}
}

// discoveryDetail is the part of a CheckDetail the discovery tests read.
type discoveryDetail struct {
	Discovery  *CheckDiscovery  `json:"discovery"`
	Discovered *CheckDiscovered `json:"discovered"`
	Ownership  CheckOwnership   `json:"ownership"`
}

// discoveryOfCheck GETs check name and returns its discovery fields and raw
// body; a discovered check's deprecated discovered must mirror discovery.
func (e *agentEnv) discoveryOfCheck(t *testing.T, name string) (discoveryDetail, string) {
	t.Helper()
	code, body := admin(t, http.MethodGet, e.url+"/api/v1/checks/"+name, "")
	require.Equal(t, http.StatusOK, code, body)
	var d discoveryDetail
	require.NoError(t, json.Unmarshal([]byte(body), &d), body)
	if d.Discovery == nil {
		require.Nil(t, d.Discovered, name)
	} else {
		require.Equal(t, &CheckDiscovered{AgentID: d.Discovery.AgentID, Kind: d.Discovery.Kind,
			Identity: d.Discovery.Identity}, d.Discovered, name)
	}
	return d, body
}

func systemdItem(unit string) agentproto.InventoryItem {
	return agentproto.InventoryItem{Kind: "systemd", Identity: unit, Display: strings.TrimSuffix(unit, ".service"),
		State: "active"}
}

func TestCheckDetailDiscoveryReason(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	rc := newReceiver(t)
	dir := t.TempDir()
	writeConfig(t, dir, configYAML([]string{checkYAML("site", rc.URL)}, rc.URL, catchAll)+`discovery:
  rules:
    - name: web-units
      action: watch
      kind: systemd
      identity: ["app-*.service"]
agent_checks:
  - name: db-port
    kind: tcp
    target: "127.0.0.1:5432"
    severity: warning
    on: { host: "web1" }
`)
	e := startAgentServer(t, st, dir)
	key := e.enroll(t, agentID(1), "web1")
	items := []agentproto.InventoryItem{pm2("worker"), systemdItem("app-x.service"),
		systemdItem("nginx.service"), systemdItem("redis.service")}
	e.push(t, key, pushReq(agentID(1), "web1", items))
	nginx, _ := e.postDecision(t, `{"agent_id":"`+agentID(1)+`","kind":"systemd","identity":"nginx.service","action":"watch"}`, "alice")
	redis, _ := e.postDecision(t, `{"kind":"systemd","identity":"redis.service","action":"watch"}`, "bob")
	code, body := admin(t, http.MethodPost, e.url+"/api/v1/config/discovery-rules",
		string(mustJSON(t, map[string]string{"spec": "name: ui-units\naction: watch\nkind: systemd\nidentity: [ui-*.service]\n"})),
		"X-Forwarded-User", "alice")
	require.Equal(t, http.StatusCreated, code, body)
	e.push(t, key, pushReq(agentID(1), "web1", append(items, systemdItem("ui-x.service"))))

	d, body := e.discoveryOfCheck(t, "web1:pm2:worker")
	var raw struct {
		Discovery  json.RawMessage `json:"discovery"`
		Discovered json.RawMessage `json:"discovered"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &raw))
	require.JSONEq(t, `{"agent_id":"`+agentID(1)+`","kind":"pm2","identity":"worker","reason":"default",
		"rule":"","rule_file":"","decision_id":0,"decision_scope":"","decided_by":"","decided_at":null,
		"watched_on":1}`, string(raw.Discovery))
	require.JSONEq(t, `{"agent_id":"`+agentID(1)+`","kind":"pm2","identity":"worker"}`, string(raw.Discovered))
	require.Equal(t, "default", d.Discovery.Reason)

	d, _ = e.discoveryOfCheck(t, "web1:systemd:app-x.service")
	require.NotNil(t, d.Discovery)
	require.Equal(t, "rule", d.Discovery.Reason)
	require.Equal(t, "web-units", d.Discovery.Rule)
	require.Equal(t, "config.yaml", d.Discovery.RuleFile)
	require.Zero(t, d.Discovery.DecisionID)
	require.Nil(t, d.Discovery.DecidedAt)

	d, _ = e.discoveryOfCheck(t, "web1:systemd:ui-x.service")
	require.NotNil(t, d.Discovery)
	require.Equal(t, "rule", d.Discovery.Reason)
	require.Equal(t, "ui-units", d.Discovery.Rule)
	require.Equal(t, "ui", d.Discovery.RuleFile)

	d, _ = e.discoveryOfCheck(t, "web1:systemd:nginx.service")
	require.NotNil(t, d.Discovery)
	require.Equal(t, "decision", d.Discovery.Reason)
	require.Equal(t, "server", d.Discovery.DecisionScope)
	require.Equal(t, "alice", d.Discovery.DecidedBy)
	require.Equal(t, nginx.ID, d.Discovery.DecisionID)
	require.NotNil(t, d.Discovery.DecidedAt)
	require.WithinDuration(t, time.Now(), *d.Discovery.DecidedAt, 5*time.Second)
	require.Equal(t, "systemd", d.Discovery.Kind)
	require.Equal(t, "nginx.service", d.Discovery.Identity)
	require.Equal(t, 1, d.Discovery.WatchedOn)

	d, _ = e.discoveryOfCheck(t, "web1:systemd:redis.service")
	require.NotNil(t, d.Discovery)
	require.Equal(t, "decision", d.Discovery.Reason)
	require.Equal(t, "all", d.Discovery.DecisionScope)
	require.Equal(t, "bob", d.Discovery.DecidedBy)
	require.Equal(t, redis.ID, d.Discovery.DecisionID)
	require.Empty(t, d.Discovery.Rule)

	for _, name := range []string{"web1:agent", "web1:db-port", "site"} {
		d, body := e.discoveryOfCheck(t, name)
		require.Contains(t, body, `"discovery":null`, name)
		require.Contains(t, body, `"discovered":null`, name)
		if name == "web1:db-port" {
			require.Equal(t, "config.yaml", d.Ownership.File)
		}
	}
}

func TestCheckDetailWatchedOn(t *testing.T) {
	e := newAgentEnv(t)
	k1 := e.enroll(t, agentID(1), "web1")
	k2 := e.enroll(t, agentID(2), "web2")
	e.push(t, k1, pushReq(agentID(1), "web1", []agentproto.InventoryItem{pm2("worker")}))
	e.push(t, k2, pushReq(agentID(2), "web2", []agentproto.InventoryItem{pm2("worker"), pm2("solo")}))
	d, _ := e.discoveryOfCheck(t, "web1:pm2:worker")
	require.NotNil(t, d.Discovery)
	require.Equal(t, 2, d.Discovery.WatchedOn)
	d, _ = e.discoveryOfCheck(t, "web2:pm2:solo")
	require.NotNil(t, d.Discovery)
	require.Equal(t, 1, d.Discovery.WatchedOn)

	e.postDecision(t, `{"agent_id":"`+agentID(2)+`","kind":"pm2","identity":"worker","action":"ignore"}`, "alice")
	d, _ = e.discoveryOfCheck(t, "web1:pm2:worker")
	require.NotNil(t, d.Discovery)
	require.Equal(t, 1, d.Discovery.WatchedOn)
}

func TestCheckDetailDiscoveryUnknown(t *testing.T) {
	lc := LiveCheck{Source: "discovered", AgentID: "a1", Kind: "pm2", Identity: "worker"}
	want := &CheckDiscovery{AgentID: "a1", Kind: "pm2", Identity: "worker", Reason: "unknown"}
	require.Equal(t, want, discoveryOf(lc, agents.Output{}, false))
	out := agents.Output{Why: map[string]agents.Why{"pm2|other": {Action: "watch", Reason: agents.WhyDefault}}}
	require.Equal(t, want, discoveryOf(lc, out, true))
}

func TestResultViewDisk(t *testing.T) {
	for detail, want := range map[string]string{
		"":                                    "null",
		`{"steps":[],"certs":[]}`:             "null",
		`{"steps":[],"certs":[],"disk":null}`: "null",
		`{"steps":[],"certs":[],"disk":{"mount":"/var"}}`: `{"mount":"/var"}`,
	} {
		v := resultView(store.ResultRecord{Detail: json.RawMessage(detail)}, "http")
		require.JSONEq(t, want, string(v.Disk), detail)
	}
}

// diskValueRow is one stored result's value columns, message and detail.
type diskValueRow struct {
	Value, Value2 *int
	Message       *string
	Detail        []byte
}

// diskValueRows are check name's stored results, oldest first.
func diskValueRows(t *testing.T, st *store.Store, name string) []diskValueRow {
	t.Helper()
	rows, err := st.Pool().Query(context.Background(), `SELECT r.value, r.value2, r.message, r.detail
		FROM results r JOIN checks c ON c.id = r.check_id WHERE c.name = $1 ORDER BY r.time`, name)
	require.NoError(t, err)
	defer rows.Close()
	var out []diskValueRow
	for rows.Next() {
		var v, v2 *int16
		var r diskValueRow
		require.NoError(t, rows.Scan(&v, &v2, &r.Message, &r.Detail))
		if v != nil {
			r.Value = new(int(*v))
		}
		if v2 != nil {
			r.Value2 = new(int(*v2))
		}
		out = append(out, r)
	}
	require.NoError(t, rows.Err())
	return out
}

func TestAgentResultsStoreDiskValues(t *testing.T) {
	e, key := newDiskEnv(t)
	now := time.Now()
	e.push(t, key, pushReq(agentID(1), "app-01", diskItems(),
		agentproto.ResultMsg{Check: "app-01:disk:var", Status: check.StatusUp, At: now,
			Disk: &check.DiskInfo{Mount: "/var", FSType: "xfs", SizeBytes: 100, UsedBytes: 62, AvailBytes: 38,
				UsedPct: 62, InodesUsedPct: new(12)}},
		// Past the default late_result_age of 5m: stored through RecordHistory.
		agentproto.ResultMsg{Check: "app-01:disk:var", Status: check.StatusUp, At: now.Add(-10 * time.Minute),
			Disk: &check.DiskInfo{Mount: "/var", FSType: "btrfs", SizeBytes: 100, UsedBytes: 55, AvailBytes: 45,
				UsedPct: 55}},
		// The ingest kind guard in agents.Manager drops a Disk on a non-disk
		// check, so this row must have no value.
		agentproto.ResultMsg{Check: "app-01:pm2:worker", Status: check.StatusUp, At: now,
			Disk: &check.DiskInfo{Mount: "/x", UsedPct: 50}},
	))
	want := []diskValueRow{{Value: new(55)}, {Value: new(62), Value2: new(12)}}
	require.Eventually(t, func() bool {
		return len(diskValueRows(t, e.st, "app-01:disk:var")) == 2 && len(diskValueRows(t, e.st, "app-01:pm2:worker")) >= 1
	}, waitFor, tick)
	require.Equal(t, want, diskValueRows(t, e.st, "app-01:disk:var"))
	for _, r := range diskValueRows(t, e.st, "app-01:pm2:worker") {
		require.Nil(t, r.Value)
		require.Nil(t, r.Value2)
	}
}

func TestCheckHistoryMaxValue(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	ctx := context.Background()
	ret := store.Retention{Raw: 720 * time.Hour, Hourly: 9600 * time.Hour}
	require.NoError(t, st.Maintain(ctx, time.Now(), ret))
	synced, err := st.SyncChecks(ctx, []store.CheckRow{
		{Name: "disk1", Type: "disk", Env: "prod", Severity: "warning", Spec: json.RawMessage(`{}`)},
		{Name: "web1", Type: "http", Env: "prod", Severity: "critical", Spec: json.RawMessage(`{}`)},
	}, time.Now())
	require.NoError(t, err)
	disk, web := synced.IDs["disk1"], synced.IDs["web1"]

	// The three raw rows below must share one hour and one UTC day.
	now := time.Now().UTC()
	if now.Sub(now.Truncate(time.Hour)) < 5*time.Second {
		time.Sleep(5 * time.Second)
		now = time.Now().UTC()
	}
	d0 := now.Truncate(24 * time.Hour)
	h := now.Add(-2 * time.Second).Truncate(time.Hour)

	require.NoError(t, st.Maintain(ctx, d0.AddDate(0, 0, -2), ret))
	for _, r := range []struct {
		at        time.Time
		max, max2 *int
	}{
		{d0.AddDate(0, 0, -2).Add(3 * time.Hour), new(40), new(5)},
		{d0.AddDate(0, 0, -2).Add(9 * time.Hour), new(72), nil},
		{d0.AddDate(0, 0, -1).Add(3 * time.Hour), nil, nil},
	} {
		_, err := st.Pool().Exec(ctx, `INSERT INTO results_hourly
			(bucket, check_id, total, up, warning, down, avg_ms, min_ms, max_ms, max_value, max_value2)
			VALUES ($1, $2, 1, 1, 0, 0, 0, 0, 0, $3, $4)`, r.at, disk, r.max, r.max2)
		require.NoError(t, err)
	}
	for i, v := range [][2]int{{30, 10}, {70, 20}, {40, 11}} {
		require.NoError(t, st.InsertResult(ctx, store.ResultRow{Time: now.Add(time.Duration(i-3) * time.Second),
			CheckID: disk, Status: check.StatusUp, Value: new(v[0]), Value2: new(v[1])}))
	}
	require.NoError(t, st.InsertResult(ctx, store.ResultRow{Time: now.Add(-time.Second), CheckID: web, Status: check.StatusUp}))

	s := newTestServer(t, st, configsrc.Dir{Path: t.TempDir()})
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)
	history := func(name, rng string) (HistoryView, string) {
		t.Helper()
		code, body := get(t, hs.URL+"/api/v1/checks/"+name+"/history?range="+rng, testToken)
		require.Equal(t, http.StatusOK, code, body)
		var v HistoryView
		require.NoError(t, json.Unmarshal([]byte(body), &v))
		return v, body
	}
	bucketAt := func(v HistoryView, at time.Time) HistoryBucket {
		t.Helper()
		for _, b := range v.Buckets {
			if b.T.Equal(at) {
				return b
			}
		}
		require.Failf(t, "no bucket", "%s in %s", at, v.Range)
		return HistoryBucket{}
	}

	b := bucketAt(func() HistoryView { v, _ := history("disk1", "24h"); return v }(), h)
	require.Equal(t, new(70), b.MaxValue)
	require.Equal(t, new(20), b.MaxValue2)

	week, _ := history("disk1", "7d")
	b = bucketAt(week, d0.AddDate(0, 0, -2).Add(3*time.Hour))
	require.Equal(t, new(40), b.MaxValue)
	require.Equal(t, new(5), b.MaxValue2)
	b = bucketAt(week, d0.AddDate(0, 0, -2).Add(9*time.Hour))
	require.Equal(t, new(72), b.MaxValue)
	require.Nil(t, b.MaxValue2)
	b = bucketAt(week, d0.AddDate(0, 0, -1).Add(3*time.Hour))
	require.Nil(t, b.MaxValue)
	require.Nil(t, b.MaxValue2)
	b = bucketAt(week, h)
	require.Equal(t, new(70), b.MaxValue)

	for _, rng := range []string{"30d", "90d"} {
		v, _ := history("disk1", rng)
		require.Equal(t, "1d", v.Step, rng)
		b = bucketAt(v, d0.AddDate(0, 0, -2))
		require.Equal(t, new(72), b.MaxValue, rng)
		require.Equal(t, new(5), b.MaxValue2, rng)
		b = bucketAt(v, d0.AddDate(0, 0, -1))
		require.Nil(t, b.MaxValue, rng)
		require.Nil(t, b.MaxValue2, rng)
		b = bucketAt(v, now.Add(-2*time.Second).Truncate(24*time.Hour))
		require.Equal(t, new(70), b.MaxValue, rng)
		require.Equal(t, new(20), b.MaxValue2, rng)
	}

	for _, rng := range []string{"24h", "7d", "30d", "90d"} {
		_, body := history("web1", rng)
		var raw struct{ Buckets []map[string]any }
		require.NoError(t, json.Unmarshal([]byte(body), &raw))
		require.NotEmpty(t, raw.Buckets, rng)
		for _, b := range raw.Buckets {
			require.Contains(t, b, "max_value", rng)
			require.Contains(t, b, "max_value2", rng)
			require.Nil(t, b["max_value"], rng)
			require.Nil(t, b["max_value2"], rng)
		}
	}
}

func TestDailyBucketsMaxValue(t *testing.T) {
	d0 := time.Date(2026, 11, 8, 0, 0, 0, 0, time.UTC)
	hours := []store.Bucket{
		{Start: d0.Add(time.Hour), Total: 1, Up: 1, MaxValue: new(40)},
		{Start: d0.Add(5 * time.Hour), Total: 1, Up: 1, MaxValue2: new(9)},
		{Start: d0.Add(6 * time.Hour), Total: 1, Up: 1, MaxValue: new(70), MaxValue2: new(3)},
		{Start: d0.Add(25 * time.Hour), Total: 1, Up: 1},
		{Start: d0.Add(49 * time.Hour), Total: 1, Up: 1, MaxValue: new(0)},
	}
	got := dailyBuckets(hours)
	require.Len(t, got, 3)
	require.Equal(t, new(70), got[0].MaxValue)
	require.Equal(t, new(9), got[0].MaxValue2)
	require.Nil(t, got[1].MaxValue)
	require.Nil(t, got[1].MaxValue2)
	require.Equal(t, new(0), got[2].MaxValue, "a real 0% is kept")
	require.Nil(t, got[2].MaxValue2)

	*hours[0].MaxValue, *hours[4].MaxValue = 99, 99
	require.Equal(t, new(70), got[0].MaxValue)
	require.Equal(t, new(0), got[2].MaxValue, "the result does not alias the input")
}

func TestCheckDetailDiskSpec(t *testing.T) {
	e, key := newDiskEnvWith(t, `agent_checks:
  - name: data-disk
    kind: disk
    target: /data
    severity: warning
    on: { host: "app-*" }
    disk: { warn_pct: 70, crit_pct: 90 }
`)
	e.push(t, key, pushReq(agentID(1), "app-01", diskItems()))
	spec := func(name string) (*agentproto.DiskSpec, string) {
		t.Helper()
		code, body := admin(t, http.MethodGet, e.url+"/api/v1/checks/"+name, "")
		require.Equal(t, http.StatusOK, code, body)
		var d struct {
			DiskSpec *agentproto.DiskSpec `json:"disk_spec"`
		}
		require.NoError(t, json.Unmarshal([]byte(body), &d))
		return d.DiskSpec, body
	}
	got, _ := spec("app-01:disk:var")
	require.Equal(t, &agentproto.DiskSpec{WarnPct: 85, CritPct: 95, InodeWarnPct: 85, InodeCritPct: 95}, got)
	got, _ = spec("app-01:data-disk")
	require.Equal(t, &agentproto.DiskSpec{WarnPct: 70, CritPct: 90, InodeWarnPct: 85, InodeCritPct: 95}, got)
	for _, name := range []string{"site", "app-01:pm2:worker"} {
		_, body := spec(name)
		require.Contains(t, body, `"disk_spec":null`, name)
	}

	code, body := admin(t, http.MethodDelete, e.url+"/api/v1/agents/"+agentID(1), "")
	require.Equal(t, http.StatusNoContent, code, body)
	_, body = spec("app-01:disk:var")
	require.Contains(t, body, `"retired_at":"`, "the stored detail of a retired check")
	require.Contains(t, body, `"disk_spec":null`)
}

func TestCheckDetailCertWarnDays(t *testing.T) {
	e := newConfigEnvYAML(t, func(tgURL string) string {
		tcp := "  - name: t\n    type: tcp\n    env: prod\n    severity: info\n    host: 127.0.0.1\n    port: 1\n    interval: 1h\n"
		return certWarnDefaults + configYAML([]string{checkYAML("p", tgURL), tcp}, "http://127.0.0.1:1", catchAll)
	})
	code, body := e.do(t, http.MethodGet, "/api/v1/checks/p", "")
	require.Equal(t, http.StatusOK, code, body)
	require.Contains(t, body, `"cert_warn_days":14`)
	code, body = e.do(t, http.MethodGet, "/api/v1/checks/t", "")
	require.Equal(t, http.StatusOK, code, body)
	require.NotContains(t, body, "cert_warn_days")

	a, _ := newDiskEnvWith(t, `defaults:
  cert_warn_days: 9
agent_checks:
  - name: ng
    kind: systemd
    target: nginx.service
    severity: warning
    health_url: https://127.0.0.1:1/health
    on: { host: "app-*" }
`)
	settings := func(name string) map[string]any {
		t.Helper()
		code, body := admin(t, http.MethodGet, a.url+"/api/v1/checks/"+name, "")
		require.Equal(t, http.StatusOK, code, body)
		var d struct {
			Settings map[string]any `json:"settings"`
		}
		require.NoError(t, json.Unmarshal([]byte(body), &d))
		return d.Settings
	}
	require.Equal(t, float64(9), settings("app-01:ng")["cert_warn_days"])
	require.NotContains(t, settings("app-01:disk:var"), "cert_warn_days")
}

func TestCheckDetailMaxMS(t *testing.T) {
	e := newConfigEnvYAML(t, func(tgURL string) string {
		own := checkYAML("own", tgURL) + "    expect: { max_ms: 500 }\n"
		tcp := "  - name: t\n    type: tcp\n    env: prod\n    severity: info\n    host: 127.0.0.1\n    port: 1\n    interval: 1h\n"
		flow := func(name, secondExpect string) string {
			return "  - name: " + name + "\n    type: http-flow\n    env: prod\n    severity: critical\n    interval: 1h\n    steps:\n" +
				"      - get: " + tgURL + "/\n        expect: { max_ms: 400 }\n" +
				"      - get: " + tgURL + "/\n" + secondExpect
		}
		cert := "  - name: x\n    type: cert\n    env: prod\n    severity: info\n    host: 127.0.0.1\n    port: 1\n    interval: 1h\n"
		return "defaults:\n  by_type:\n    http: { timeout: 30s, max_ms: 16000 }\n    http-flow: { timeout: 30s, max_ms: 16000 }\n" +
			configYAML([]string{checkYAML("h", tgURL), own, tcp,
				flow("f", "        expect: { max_ms: 400 }\n"), flow("f2", ""), cert}, "http://127.0.0.1:1", catchAll)
	})
	detail := func(name string) (string, map[string]any, string) {
		t.Helper()
		code, body := e.do(t, http.MethodGet, "/api/v1/checks/"+name, "")
		require.Equal(t, http.StatusOK, code, body)
		var d struct {
			Settings       map[string]any `json:"settings"`
			DefinitionYAML string         `json:"definition_yaml"`
		}
		require.NoError(t, json.Unmarshal([]byte(body), &d))
		return body, d.Settings, d.DefinitionYAML
	}
	body, _, def := detail("h")
	require.Contains(t, body, `"max_ms":16000`)
	require.NotEmpty(t, def)
	require.NotContains(t, def, "max_ms", "the inherited value is not in the definition")
	body, _, _ = detail("own")
	require.Contains(t, body, `"max_ms":500`)
	body, _, def = detail("f2")
	require.Contains(t, body, `"max_ms":16000`)
	require.Equal(t, 1, strings.Count(def, "max_ms"), "only the first step's own value: %s", def)
	for _, name := range []string{"f", "t", "x"} {
		_, settings, _ := detail(name)
		require.NotContains(t, settings, "max_ms", name)
	}

	a, _ := newDiskEnvWith(t, `defaults:
  max_ms: 7000
agent_checks:
  - name: web
    kind: http
    target: https://127.0.0.1:1/
    severity: warning
    on: { host: "app-*" }
`)
	settings := func(name string) map[string]any {
		t.Helper()
		code, body := admin(t, http.MethodGet, a.url+"/api/v1/checks/"+name, "")
		require.Equal(t, http.StatusOK, code, body)
		var d struct {
			Settings map[string]any `json:"settings"`
		}
		require.NoError(t, json.Unmarshal([]byte(body), &d))
		return d.Settings
	}
	require.Equal(t, float64(7000), settings("app-01:web")["max_ms"])
	require.NotContains(t, settings("app-01:disk:var"), "max_ms")
}

func TestCheckDetailRedactsBasicAuth(t *testing.T) {
	t.Setenv("UPTIGHT_SECRET_BAP", "secret-value-1")
	e := newConfigEnvYAML(t, basicAuthGit)
	code, body := e.do(t, http.MethodGet, "/api/v1/checks/ba", "")
	require.Equal(t, http.StatusOK, code, body)
	require.NotContains(t, body, "git-literal-1")
	var d CheckDetail
	require.NoError(t, json.Unmarshal([]byte(body), &d))
	require.Contains(t, d.DefinitionYAML, "username: monitor")
	require.Contains(t, d.DefinitionYAML, "password: '[redacted]'")

	code, body = e.do(t, http.MethodGet, "/api/v1/checks/bf", "")
	require.Equal(t, http.StatusOK, code, body)
	require.NotContains(t, body, "step-literal-2")
	require.NotContains(t, body, "secret-value-1")
	require.Contains(t, body, "${secret:bap}")
}

func TestCheckDetailLocations(t *testing.T) {
	tg := newTarget(t, http.StatusOK)
	e := startProbeServer(t, []string{probeCheckYAML("http://billing.qa.internal:8080/health", ""),
		checkYAML("site", tg.URL)}, nil, fakeQALocs)
	loc := agentLoc("app-qa-01")
	for range 2 {
		e.s.engine.HandleProbeResult(context.Background(), probeName, loc, probeResult(check.StatusDown, time.Now()))
	}

	code, body := admin(t, http.MethodGet, e.url+"/api/v1/checks/"+probeName, "")
	require.Equal(t, http.StatusOK, code, body)
	var d struct {
		Check struct {
			RunFrom *RunFromHint `json:"run_from"`
		} `json:"check"`
		Locations     []map[string]any `json:"locations"`
		Quorum        int              `json:"quorum"`
		LocationsNote string           `json:"locations_note"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &d), body)
	require.Len(t, d.Locations, 2)
	for _, l := range d.Locations {
		for _, k := range []string{"name", "status", "since", "last_result_at", "latency_ms", "message", "stale", "steps"} {
			require.Contains(t, l, k)
		}
	}
	require.Equal(t, "app-qa-01", d.Locations[0]["name"])
	require.Equal(t, "down", d.Locations[0]["status"])
	require.Equal(t, false, d.Locations[0]["stale"])
	require.Equal(t, "connect timeout", d.Locations[0]["message"])
	require.IsType(t, []any{}, d.Locations[0]["steps"])
	require.Equal(t, "app-qa-02", d.Locations[1]["name"])
	require.Equal(t, "unknown", d.Locations[1]["status"])
	require.Equal(t, true, d.Locations[1]["stale"])
	require.Equal(t, "agent app-qa-02 is silent", d.Locations[1]["message"])
	require.Equal(t, 1, d.Quorum)
	require.Equal(t, "12 agents match run_from; the first 10 by host are used", d.LocationsNote)
	require.NotNil(t, d.Check.RunFrom)
	require.Equal(t, []string{"app-qa-01", "app-qa-02"}, d.Check.RunFrom.Locations)

	code, body = admin(t, http.MethodGet, e.url+"/api/v1/checks/site", "")
	require.Equal(t, http.StatusOK, code, body)
	require.Contains(t, body, `"locations":null`)
	require.Contains(t, body, `"quorum":0`)
	require.NotContains(t, body, `"run_from"`)
}

// hostItems are the cpu, memory and io items a 0.6 agent reports.
func hostItems() []agentproto.InventoryItem {
	var out []agentproto.InventoryItem
	for _, k := range agentproto.HostKinds {
		out = append(out, agentproto.InventoryItem{Kind: k, Identity: k, Display: k, State: "measured",
			Description: "host"})
	}
	return out
}

// newHostEnv is newDiskEnv with app-01 also reporting the cpu, memory and
// io items. It returns the env, app-01's key and its inventory.
func newHostEnv(t *testing.T) (*agentEnv, string, []agentproto.InventoryItem) {
	t.Helper()
	e, key := newDiskEnv(t)
	items := append(diskItems(), hostItems()...)
	e.push(t, key, pushReq(agentID(1), "app-01", items))
	return e, key, items
}

func memHost(pct int) *check.HostInfo {
	return &check.HostInfo{Kind: "memory", Source: "host", Pct: new(pct), PressurePct: new(3), WindowS: 300,
		CoveredS: 300, UsedBytes: 7816840192, TotalBytes: 8589934592, OOMKills: new(0)}
}

func TestCheckDetailHost(t *testing.T) {
	e, key, items := newHostEnv(t)
	e.push(t, key, pushReq(agentID(1), "app-01", items, agentproto.ResultMsg{
		Check: "app-01:memory", Status: check.StatusWarning, Message: "memory 91% used (7.3 of 8.0 GiB, 5m avg)",
		At: time.Now(), Host: memHost(91)}))

	code, body := admin(t, http.MethodGet, e.url+"/api/v1/checks/app-01:memory", "")
	require.Equal(t, http.StatusOK, code, body)
	var d struct {
		Check    struct{ Name, Type string } `json:"check"`
		Host     map[string]any              `json:"host"`
		HostSpec json.RawMessage             `json:"host_spec"`
		Disk     json.RawMessage             `json:"disk"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &d))
	require.Equal(t, "memory", d.Check.Type)
	require.EqualValues(t, 91, d.Host["pct"])
	require.EqualValues(t, 3, d.Host["pressure_pct"])
	require.Equal(t, "host", d.Host["source"])
	require.EqualValues(t, 8589934592, d.Host["total_bytes"])
	require.JSONEq(t, `{"warn_pct":90,"crit_pct":95,"window_s":300,"pressure_warn_pct":40}`, string(d.HostSpec))
	require.JSONEq(t, `null`, string(d.Disk))

	_, body = admin(t, http.MethodGet, e.url+"/api/v1/checks/app-01:cpu", "")
	require.Contains(t, body, `"host":null`, "no result yet")
	require.Contains(t, body, `"host_spec":{"warn_pct":90,"crit_pct":95,"window_s":300,"pressure_warn_pct":40}`)

	for _, name := range []string{"site", "app-01:pm2:worker", "app-01:disk:var"} {
		code, body := admin(t, http.MethodGet, e.url+"/api/v1/checks/"+name, "")
		require.Equal(t, http.StatusOK, code, body)
		require.Contains(t, body, `"host":null`, name)
		require.Contains(t, body, `"host_spec":null`, name)
	}
	_, body = admin(t, http.MethodGet, e.url+"/api/v1/checks/app-01:disk:var", "")
	require.Contains(t, body, `"disk_spec":{"warn_pct":85,"crit_pct":95,"inode_warn_pct":85,"inode_crit_pct":95}`)
}

func TestCheckDetailHostSpecAgentCheck(t *testing.T) {
	e, key := newDiskEnvWith(t, `agent_checks:
  - name: mem-tight
    kind: memory
    severity: warning
    on: { host: "app-*" }
    memory: { warn_pct: 70, window: 1m }
`)
	e.push(t, key, pushReq(agentID(1), "app-01", append(diskItems(), hostItems()...)))
	_, body := admin(t, http.MethodGet, e.url+"/api/v1/checks/app-01:mem-tight", "")
	require.Contains(t, body, `"host_spec":{"warn_pct":70,"crit_pct":95,"window_s":60,"pressure_warn_pct":40}`)
	code, _ := admin(t, http.MethodGet, e.url+"/api/v1/checks/app-01:memory", "")
	require.Equal(t, http.StatusNotFound, code, "covered by the agent check")
}

func TestResultViewHost(t *testing.T) {
	e, key, items := newHostEnv(t)
	now := time.Now()
	e.push(t, key, pushReq(agentID(1), "app-01", items,
		agentproto.ResultMsg{Check: "app-01:memory", Status: check.StatusWarning, Message: "memory 91% used",
			At: now, Host: memHost(91)},
		agentproto.ResultMsg{Check: "app-01:memory", Status: check.StatusUp, Message: "memory 50% used",
			At: now.Add(time.Second), Host: memHost(50)}))
	code, body := admin(t, http.MethodGet, e.url+"/api/v1/checks/app-01:memory/results", "")
	require.Equal(t, http.StatusOK, code, body)
	var res struct {
		Items []struct {
			Status check.Status   `json:"status"`
			Host   map[string]any `json:"host"`
			Disk   any            `json:"disk"`
		} `json:"items"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &res))
	require.Len(t, res.Items, 2)
	require.Equal(t, check.StatusUp, res.Items[0].Status)
	require.Nil(t, res.Items[0].Host)
	require.Equal(t, check.StatusWarning, res.Items[1].Status)
	require.EqualValues(t, 91, res.Items[1].Host["pct"])
	require.Nil(t, res.Items[1].Disk)
	require.Contains(t, body, `"host":null`)

	for detail, want := range map[string]string{
		"":                                    "null",
		`{"steps":[],"certs":[]}`:             "null",
		`{"steps":[],"certs":[],"host":null}`: "null",
		`{"steps":[],"certs":[],"host":{"kind":"cpu"}}`: `{"kind":"cpu"}`,
	} {
		v := resultView(store.ResultRecord{Detail: json.RawMessage(detail)}, "http")
		require.JSONEq(t, want, string(v.Host), detail)
	}
}

func TestAgentResultsStoreHostValues(t *testing.T) {
	e, key, items := newHostEnv(t)
	e.push(t, key, pushReq(agentID(1), "app-01", items,
		agentproto.ResultMsg{Check: "app-01:cpu", Status: check.StatusUp, Message: "cpu 40% busy", At: time.Now(),
			Host: &check.HostInfo{Kind: "cpu", Source: "host", Pct: new(40), PressurePct: new(7), WindowS: 300,
				CoveredS: 300, CPUs: 4}}))
	require.Equal(t, []diskValueRow{{Value: new(40), Value2: new(7)}}, // an up row keeps no message
		diskValueRows(t, e.st, "app-01:cpu"))
	code, body := admin(t, http.MethodGet, e.url+"/api/v1/checks/app-01:cpu/history?range=24h", "")
	require.Equal(t, http.StatusOK, code, body)
	var h HistoryView
	require.NoError(t, json.Unmarshal([]byte(body), &h))
	var found bool
	for _, b := range h.Buckets {
		if b.MaxValue != nil {
			require.Equal(t, 40, *b.MaxValue)
			require.Equal(t, new(7), b.MaxValue2)
			found = true
		}
	}
	require.True(t, found, body)
}

// checkRowByName is the row named name of GET /api/v1/checks, as raw JSON
// fields; ok is false when there is none.
func checkRowByName(t *testing.T, url, name string) (map[string]any, bool) {
	t.Helper()
	code, body := admin(t, http.MethodGet, url+"/api/v1/checks?limit=1000", "")
	require.Equal(t, http.StatusOK, code, body)
	var list []map[string]any
	require.NoError(t, json.Unmarshal([]byte(body), &list))
	for _, c := range list {
		if c["name"] == name {
			return c, true
		}
	}
	return nil, false
}

func cpuHost(pct int) *check.HostInfo {
	return &check.HostInfo{Kind: "cpu", Source: "host", Pct: new(pct), PressurePct: new(7), WindowS: 300,
		CoveredS: 300, CPUs: 4}
}

func TestCheckStatusLabel(t *testing.T) {
	e, key, items := newHostEnv(t)
	now := time.Now()
	e.push(t, key, pushReq(agentID(1), "app-01", items,
		agentproto.ResultMsg{Check: "app-01:cpu", Status: check.StatusDown, Message: "cpu 97% busy",
			At: now.Add(-time.Second), Host: cpuHost(97)},
		agentproto.ResultMsg{Check: "app-01:cpu", Status: check.StatusDown, Message: "cpu 98% busy",
			At: now, Host: cpuHost(98)}))

	labelOf := func(name string) (string, string) {
		row, ok := checkRowByName(t, e.url, name)
		if !ok {
			return "", ""
		}
		st, _ := row["status"].(string)
		lb, _ := row["status_label"].(string)
		return st, lb
	}
	require.Eventually(t, func() bool {
		st, lb := labelOf("app-01:cpu")
		return st == "down" && lb == "critical"
	}, waitFor, tick)
	// The http check runs against the receiver, which answers a GET with 400.
	require.Eventually(t, func() bool {
		st, lb := labelOf("site")
		return st == "down" && lb == "down"
	}, waitFor, tick)

	code, body := admin(t, http.MethodGet, e.url+"/api/v1/checks/app-01:cpu", "")
	require.Equal(t, http.StatusOK, code, body)
	var d struct {
		Check struct {
			Status      string `json:"status"`
			StatusLabel string `json:"status_label"`
		} `json:"check"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &d))
	require.Equal(t, "down", d.Check.Status)
	require.Equal(t, "critical", d.Check.StatusLabel)

	e.push(t, key, pushReq(agentID(1), "app-01", items,
		agentproto.ResultMsg{Check: "app-01:cpu", Status: check.StatusWarning, Message: "cpu 92% busy",
			At: now.Add(time.Second), Host: cpuHost(92)},
		agentproto.ResultMsg{Check: "app-01:cpu", Status: check.StatusWarning, Message: "cpu 91% busy",
			At: now.Add(2 * time.Second), Host: cpuHost(91)}))
	require.Eventually(t, func() bool {
		st, lb := labelOf("app-01:cpu")
		return st == "warning" && lb == "warning"
	}, waitFor, tick)

	// A retired check is unknown, so its label is too.
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusOK)
	s := newTestServer(t, st, configsrc.Dir{Path: t.TempDir()})
	ctx := context.Background()
	require.NoError(t, s.Apply(ctx, loadConfig(t, configYAML([]string{checkYAML("old", tg.URL)}, "http://127.0.0.1:1", catchAll)), "rev1"))
	require.NoError(t, s.Apply(ctx, loadConfig(t, configYAML(nil, "http://127.0.0.1:1", catchAll)), "rev2"))
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)
	code, body = get(t, hs.URL+"/api/v1/checks/old", testToken)
	require.Equal(t, http.StatusOK, code, body)
	require.Contains(t, body, `"status":"unknown","status_label":"unknown"`)
}

func TestResultViewStatusLabel(t *testing.T) {
	e, key := newDiskEnv(t)
	now := time.Now()
	disk := func(pct int) *check.DiskInfo {
		return &check.DiskInfo{Mount: "/var", FSType: "xfs", Device: "/dev/sda2", SizeBytes: 100,
			UsedBytes: uint64(pct), AvailBytes: uint64(100 - pct), UsedPct: pct}
	}
	e.push(t, key, pushReq(agentID(1), "app-01", diskItems(),
		agentproto.ResultMsg{Check: "app-01:disk:var", Status: check.StatusDown, Message: "/var 96% used",
			At: now.Add(-time.Second), Disk: disk(96)},
		agentproto.ResultMsg{Check: "app-01:disk:var", Status: check.StatusWarning, Message: "/var 91% used",
			At: now, Disk: disk(91)}))

	code, body := admin(t, http.MethodGet, e.url+"/api/v1/checks/app-01%3Adisk%3Avar/results", "")
	require.Equal(t, http.StatusOK, code, body)
	var res struct {
		Items []struct {
			Status      check.Status `json:"status"`
			StatusLabel string       `json:"status_label"`
		} `json:"items"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &res))
	require.Len(t, res.Items, 2)
	labels := map[check.Status]string{}
	for _, it := range res.Items {
		labels[it.Status] = it.StatusLabel
	}
	require.Equal(t, map[check.Status]string{check.StatusDown: "critical", check.StatusWarning: "warning"}, labels)

	// The http check runs against the receiver, which answers a GET with 400.
	require.Eventually(t, func() bool {
		code, body := admin(t, http.MethodGet, e.url+"/api/v1/checks/site/results", "")
		return code == http.StatusOK && strings.Contains(body, `"status":"down","status_label":"down"`)
	}, waitFor, tick)

	require.Equal(t, "critical", resultView(store.ResultRecord{Status: check.StatusDown}, "io").StatusLabel)
	require.Equal(t, "down", resultView(store.ResultRecord{Status: check.StatusDown}, "http").StatusLabel)
	require.Equal(t, "up", resultView(store.ResultRecord{Status: check.StatusUp}, "disk").StatusLabel)
}

func TestCheckDetailAndResultsZipSetting(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusOK)
	s := newTestServer(t, st, configsrc.Dir{Path: t.TempDir()})
	ctx := context.Background()
	raw := `channels:
  - name: hook
    type: webhook
    url: http://127.0.0.1:1/hook
alert_rules:
  - name: all
    match: {}
    channels: [hook]
checks:
  - name: plain
    type: http
    env: prod
    severity: info
    url: ` + tg.URL + `/plain
  - name: zip-bundle
    type: http
    env: prod
    severity: info
    url: ` + tg.URL + `/bundle.zip
    expect:
      status: 200
      zip: true
`
	require.NoError(t, s.Apply(ctx, loadConfig(t, raw), "rev1"))
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)

	code, body := get(t, hs.URL+"/api/v1/checks/plain", testToken)
	require.Equal(t, http.StatusOK, code, body)
	var plainDet CheckDetail
	require.NoError(t, json.Unmarshal([]byte(body), &plainDet))
	require.False(t, plainDet.Settings.Zip)
	require.NotContains(t, body, `"zip":`)

	code, body = get(t, hs.URL+"/api/v1/checks/zip-bundle", testToken)
	require.Equal(t, http.StatusOK, code, body)
	var zipDet CheckDetail
	require.NoError(t, json.Unmarshal([]byte(body), &zipDet))
	require.True(t, zipDet.Settings.Zip)

	now := time.Now().Truncate(time.Millisecond)
	s.engine.HandleResult(ctx, "zip-bundle", check.Result{
		Status:  check.StatusUp,
		Message: "200 · 14ms · 2 files, 512 B",
		Latency: 14 * time.Millisecond,
		At:      now,
	})
	code, body = get(t, hs.URL+"/api/v1/checks/zip-bundle/results", testToken)
	require.Equal(t, http.StatusOK, code, body)
	require.Contains(t, body, `"message":"200 · 14ms · 2 files, 512 B"`)
}

func TestCheckDetailRetryInterval(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusOK)
	s := newTestServer(t, st, configsrc.Dir{Path: t.TempDir()})
	ctx := context.Background()
	raw := `channels:
  - name: hook
    type: webhook
    url: http://127.0.0.1:1
alert_rules:
  - name: all
    channels: [hook]
defaults:
  retry_interval: 15s
checks:
  - name: site
    type: http
    env: prod
    severity: critical
    url: ` + tg.URL + `
  - name: fast
    type: http
    env: prod
    severity: critical
    interval: 10s
    url: ` + tg.URL + `
  - name: optout
    type: http
    env: prod
    severity: critical
    retry_interval: 0s
    url: ` + tg.URL + `
`
	require.NoError(t, s.Apply(ctx, loadConfig(t, raw), "rev1"))
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)

	var d CheckDetail
	code, body := get(t, hs.URL+"/api/v1/checks/site", testToken)
	require.Equal(t, http.StatusOK, code, body)
	require.NoError(t, json.Unmarshal([]byte(body), &d))
	require.Equal(t, int64(15000), d.Settings.RetryIntervalMS)

	d = CheckDetail{}
	code, body = get(t, hs.URL+"/api/v1/checks/fast", testToken)
	require.Equal(t, http.StatusOK, code, body)
	require.NoError(t, json.Unmarshal([]byte(body), &d))
	require.Zero(t, d.Settings.RetryIntervalMS, "retry_interval >= interval is omitted")

	d = CheckDetail{}
	code, body = get(t, hs.URL+"/api/v1/checks/optout", testToken)
	require.Equal(t, http.StatusOK, code, body)
	require.NoError(t, json.Unmarshal([]byte(body), &d))
	require.Zero(t, d.Settings.RetryIntervalMS, "0s opts out")

	d = CheckDetail{}
	code, body = get(t, hs.URL+"/api/v1/checks/uptight-config", testToken)
	require.Equal(t, http.StatusOK, code, body)
	require.NoError(t, json.Unmarshal([]byte(body), &d))
	require.Zero(t, d.Settings.RetryIntervalMS, "internal check omits retry_interval_ms")
}

func TestCheckResultsHistoryAndTestNowHTTPTiming(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	tg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(15 * time.Millisecond)
		_, _ = w.Write([]byte("hello world!"))
	}))
	t.Cleanup(tg.Close)
	s := newTestServer(t, st, configsrc.Dir{Path: t.TempDir()})
	ctx := context.Background()
	raw := `channels:
  - name: hook
    type: webhook
    url: http://127.0.0.1:1
alert_rules:
  - name: all
    channels: [hook]
checks:
  - name: site
    type: http
    env: prod
    severity: info
    url: ` + tg.URL + `
`
	require.NoError(t, s.Apply(ctx, loadConfig(t, raw), "rev1"))
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)

	now := time.Now().UTC().Truncate(time.Millisecond)
	s.engine.HandleResult(ctx, "site", check.Result{
		Status: check.StatusUp, Message: "200 · 55ms", Latency: 55 * time.Millisecond, At: now,
		Timing: &check.HTTPTiming{DNSMS: 5, ConnectMS: 8, TLSMS: 12, WaitMS: 24, DownloadMS: 6, Bytes: 4096},
	})

	code, body := get(t, hs.URL+"/api/v1/checks/site/results", testToken)
	require.Equal(t, http.StatusOK, code, body)
	var rv struct {
		Items []ResultView `json:"items"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &rv))
	require.Len(t, rv.Items, 1)
	require.Equal(t, &check.HTTPTiming{DNSMS: 5, ConnectMS: 8, TLSMS: 12, WaitMS: 24, DownloadMS: 6, Bytes: 4096}, rv.Items[0].Timing)

	code, body = get(t, hs.URL+"/api/v1/checks/site/history?range=24h", testToken)
	require.Equal(t, http.StatusOK, code, body)
	var hv HistoryView
	require.NoError(t, json.Unmarshal([]byte(body), &hv))
	require.NotEmpty(t, hv.Buckets)
	last := hv.Buckets[len(hv.Buckets)-1]
	require.Equal(t, new(5), last.AvgDNSMS)
	require.Equal(t, new(8), last.AvgConnectMS)
	require.Equal(t, new(12), last.AvgTLSMS)
	require.Equal(t, new(24), last.AvgWaitMS)
	require.Equal(t, new(6), last.AvgDownloadMS)
	require.Equal(t, new(int64(4096)), last.AvgBytes)

	code, body = admin(t, http.MethodPost, hs.URL+"/api/v1/checks/site/test", "")
	require.Equal(t, http.StatusOK, code, body)
	var tv TestResultView
	require.NoError(t, json.Unmarshal([]byte(body), &tv))
	require.NotNil(t, tv.Timing)
	require.EqualValues(t, 12, tv.Timing.Bytes)
	require.GreaterOrEqual(t, tv.Timing.WaitMS, 10)

	// dailyBuckets weights phase averages across hours that measured them,
	// ignoring earlier hours without timing.
	day := time.Date(2026, 11, 10, 0, 0, 0, 0, time.UTC)
	daily := dailyBuckets([]store.Bucket{
		{Start: day, Total: 100, Up: 100, AvgMS: 20, MinMS: 10, MaxMS: 30},
		{Start: day.Add(time.Hour), Total: 10, Up: 10, AvgMS: 40, MinMS: 30, MaxMS: 50,
			AvgDNSMS: new(10), AvgConnectMS: new(20), AvgTLSMS: new(0), AvgWaitMS: new(8), AvgDownloadMS: new(2), AvgBytes: new(int64(1000))},
		{Start: day.Add(2 * time.Hour), Total: 30, Up: 30, AvgMS: 80, MinMS: 60, MaxMS: 90,
			AvgDNSMS: new(30), AvgConnectMS: new(40), AvgTLSMS: new(0), AvgWaitMS: new(20), AvgDownloadMS: new(6), AvgBytes: new(int64(3000))},
	})
	require.Len(t, daily, 1)
	require.Equal(t, new(25), daily[0].AvgDNSMS)
	require.Equal(t, new(35), daily[0].AvgConnectMS)
	require.Equal(t, new(0), daily[0].AvgTLSMS)
	require.Equal(t, new(17), daily[0].AvgWaitMS)
	require.Equal(t, new(5), daily[0].AvgDownloadMS)
	require.Equal(t, new(int64(2500)), daily[0].AvgBytes)
}

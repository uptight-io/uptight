package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/agents"
	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/configsrc"
	"uptight.io/uptight/internal/eval"
	"uptight.io/uptight/internal/store"
	"uptight.io/uptight/internal/testutil"
)

// testEnrollToken is the 32-character enrollment token of agentServerConfig.
const testEnrollToken = "enroll-0123456789abcdef012345678"

func agentServerConfig() *config.ServerConfig {
	sc := serverConfig()
	sc.Agents = config.AgentsConfig{
		EnrollmentTokens: []config.EnrollmentToken{{Name: "default", Token: testEnrollToken,
			Tags: map[string]string{"env": "prod"}}},
		PushInterval:  config.Duration{Duration: 15 * time.Second},
		SilentAfter:   config.Duration{Duration: 45 * time.Second},
		LateResultAge: config.Duration{Duration: 5 * time.Minute},
	}
	return sc
}

// agentConfig is a config with one webhook channel "hook", a catch-all rule
// and the given extra top-level YAML.
func agentConfig(hookURL, extra string) string {
	return configYAML(nil, hookURL, catchAll) + extra
}

// agentEnv is a running Server with an HTTP front end.
type agentEnv struct {
	s    *Server
	st   *store.Store
	url  string
	stop func() error
}

// startAgentServer runs a Server with agentServerConfig on st, reading its
// config from dir, and waits until its Manager is ready.
func startAgentServer(t *testing.T, st *store.Store, dir string) *agentEnv {
	t.Helper()
	return startAgentServerClock(t, st, dir, nil)
}

// startAgentServerClock is startAgentServer with the Manager reading the time
// from now (nil keeps the real clock). The background sweeper is effectively
// off, so tests call Sweep themselves.
func startAgentServerClock(t *testing.T, st *store.Store, dir string, now func() time.Time) *agentEnv {
	t.Helper()
	return startAgentServerVersion(t, st, dir, now, "")
}

// startAgentServerVersion is startAgentServerClock with the Server's build
// version set to version ("" is "dev").
func startAgentServerVersion(t *testing.T, st *store.Store, dir string, now func() time.Time, version string) *agentEnv {
	t.Helper()
	sc := agentServerConfig()
	s := New(sc, st, configsrc.Dir{Path: dir})
	s.Version = version
	s.DispatchInterval = 50 * time.Millisecond
	s.SweepInterval = time.Hour
	if now != nil {
		s.manager = agents.NewManager(st, s.rawConfig, sc.Agents, s.engine, now)
	}
	stop := startRun(t, s)
	require.Eventually(t, s.serving, waitFor, tick)
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)
	return &agentEnv{s: s, st: st, url: hs.URL, stop: stop}
}

// newAgentEnv starts a server on a fresh database with agentConfig(hook, "").
func newAgentEnv(t *testing.T) *agentEnv {
	t.Helper()
	st := openStore(t, testutil.NewDB(t))
	rc := newReceiver(t)
	dir := t.TempDir()
	writeConfig(t, dir, agentConfig(rc.URL, ""))
	return startAgentServer(t, st, dir)
}

func agentID(n int) string { return fmt.Sprintf("%032x", n) }

func post(t *testing.T, url, auth string, body []byte, gz bool) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	if gz {
		req.Header.Set("Content-Encoding", "gzip")
	}
	if auth != "" {
		req.Header.Set("Authorization", "Bearer "+auth)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, string(b)
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return b
}

func (e *agentEnv) enrollRaw(t *testing.T, id, host string) (int, string) {
	t.Helper()
	return post(t, e.url+"/agent/v1/enroll", "", mustJSON(t, agentproto.EnrollRequest{
		Token: testEnrollToken, AgentID: id, Hostname: host, Version: "1.0.0"}), false)
}

// enroll enrolls agent id and returns its key.
func (e *agentEnv) enroll(t *testing.T, id, host string) string {
	t.Helper()
	code, body := e.enrollRaw(t, id, host)
	require.Equal(t, http.StatusOK, code, body)
	var resp agentproto.EnrollResponse
	require.NoError(t, json.Unmarshal([]byte(body), &resp))
	require.Len(t, resp.AgentKey, 64)
	return resp.AgentKey
}

func (e *agentEnv) pushRaw(t *testing.T, key string, req agentproto.PushRequest) (int, string) {
	t.Helper()
	return post(t, e.url+"/agent/v1/push", key, mustJSON(t, req), false)
}

// push pushes req and requires a 200.
func (e *agentEnv) push(t *testing.T, key string, req agentproto.PushRequest) agentproto.PushResponse {
	t.Helper()
	code, body := e.pushRaw(t, key, req)
	require.Equal(t, http.StatusOK, code, body)
	var resp agentproto.PushResponse
	require.NoError(t, json.Unmarshal([]byte(body), &resp))
	return resp
}

func pushReq(id, host string, items []agentproto.InventoryItem, results ...agentproto.ResultMsg) agentproto.PushRequest {
	return agentproto.PushRequest{AgentID: id, Hostname: host, Version: "1.0.0",
		InventoryHash: agentproto.InventoryHash(items), Inventory: items,
		Results: results, SentAt: time.Now()}
}

func pm2(name string) agentproto.InventoryItem {
	return agentproto.InventoryItem{Kind: "pm2", Identity: name, Display: name, State: "online"}
}

func down(name string, at time.Time) agentproto.ResultMsg {
	return agentproto.ResultMsg{Check: name, Status: check.StatusDown, Message: name + " stopped", At: at}
}

func resultCount(t *testing.T, st *store.Store, name string) int {
	t.Helper()
	var n int
	require.NoError(t, st.Pool().QueryRow(context.Background(), `SELECT count(*) FROM results r
		JOIN checks c ON c.id = r.check_id WHERE c.name = $1`, name).Scan(&n))
	return n
}

func assignmentNames(a *agentproto.Assignment) []string {
	var names []string
	for _, c := range a.Checks {
		names = append(names, c.Name)
	}
	return names
}

func TestEnrollAndPushAssignment(t *testing.T) {
	e := newAgentEnv(t)
	key := e.enroll(t, agentID(1), "web1")

	items := []agentproto.InventoryItem{pm2("worker"),
		{Kind: "systemd", Identity: "nginx.service", Display: "nginx", State: "active"}}
	resp := e.push(t, key, pushReq(agentID(1), "web1", items))
	require.NotNil(t, resp.Assignment)
	require.Equal(t, []string{"web1:pm2:worker"}, assignmentNames(resp.Assignment), "systemd waits, heartbeat is central's")
	require.Equal(t, resp.Assignment.Version, resp.AssignmentVersion)
	require.Equal(t, 15000, resp.PushIntervalMS)
	require.False(t, resp.NeedInventory)

	code, body := get(t, e.url+"/api/v1/checks", testToken)
	require.Equal(t, http.StatusOK, code)
	var list []CheckStatus
	require.NoError(t, json.Unmarshal([]byte(body), &list))
	var worker *CheckStatus
	for i, c := range list {
		if c.Name == "web1:pm2:worker" {
			worker = &list[i]
		}
	}
	require.NotNil(t, worker, "agent check web1:pm2:worker listed")
	require.Equal(t, "agent", worker.Owner)
	require.Equal(t, "discovered", worker.Source)
	require.Equal(t, "web1", worker.Host)

	req := pushReq(agentID(1), "web1", nil)
	req.InventoryHash = agentproto.InventoryHash(items)
	req.AssignmentVersion = resp.AssignmentVersion
	again := e.push(t, key, req)
	require.Nil(t, again.Assignment)
	require.Equal(t, resp.AssignmentVersion, again.AssignmentVersion)
	require.False(t, again.NeedInventory)
}

func TestEnrollHijackRefused(t *testing.T) {
	e := newAgentEnv(t)
	key := e.enroll(t, agentID(1), "web1")

	code, body := e.enrollRaw(t, agentID(1), "evil")
	require.Equal(t, http.StatusConflict, code)
	require.JSONEq(t, `{"error":"agent already enrolled"}`, body)

	code, body = e.pushRaw(t, key, pushReq(agentID(1), "web1", nil))
	require.Equal(t, http.StatusOK, code, body)
}

func TestEnrollValidation(t *testing.T) {
	e := newAgentEnv(t)
	code, body := post(t, e.url+"/agent/v1/enroll", "", mustJSON(t, agentproto.EnrollRequest{
		Token: "wrong-token-wrong-token-wrong-tok", AgentID: agentID(1), Hostname: "web1"}), false)
	require.Equal(t, http.StatusUnauthorized, code)
	require.JSONEq(t, `{"error":"invalid enrollment token"}`, body)

	code, body = e.enrollRaw(t, "ABCDEF"+agentID(1)[6:], "web1")
	require.Equal(t, http.StatusBadRequest, code)
	require.JSONEq(t, `{"error":"invalid agent_id"}`, body)
	code, _ = e.enrollRaw(t, agentID(1), "")
	require.Equal(t, http.StatusBadRequest, code)
	code, _ = e.enrollRaw(t, agentID(1), strings.Repeat("h", 254))
	require.Equal(t, http.StatusBadRequest, code)
	code, _ = post(t, e.url+"/agent/v1/enroll", "", []byte("{"), false)
	require.Equal(t, http.StatusBadRequest, code)
}

func TestPushResultsOpenIncident(t *testing.T) {
	e := newAgentEnv(t)
	key := e.enroll(t, agentID(1), "web1")
	e.push(t, key, pushReq(agentID(1), "web1", []agentproto.InventoryItem{pm2("worker")}))

	const name = "web1:pm2:worker"
	now := time.Now()
	e.push(t, key, pushReq(agentID(1), "web1", nil,
		down(name, now.Add(-2*time.Second)), down(name, now.Add(-time.Second)), down(name, now)))
	requireExactlyOne(t, func() int { return len(outboxEvents(t, e.st, name, alert.EventOpened)) }, "opened")
	n := outboxEvents(t, e.st, name, alert.EventOpened)[0]
	require.Equal(t, "pm2", n.Type)
	require.Equal(t, "prod", n.Env)
}

func TestLateResultsAreHistoryOnly(t *testing.T) {
	e := newAgentEnv(t)
	key := e.enroll(t, agentID(1), "web1")
	e.push(t, key, pushReq(agentID(1), "web1", []agentproto.InventoryItem{pm2("worker")}))

	const name = "web1:pm2:worker"
	now := time.Now()
	old := now.Add(-10 * time.Minute)
	e.push(t, key, pushReq(agentID(1), "web1", nil,
		down(name, old), down(name, old.Add(time.Second)), down(name, old.Add(2*time.Second))))
	require.Equal(t, 3, resultCount(t, e.st, name))
	time.Sleep(settle)
	require.Empty(t, outboxEvents(t, e.st, name, alert.EventOpened))
	_, open := openIncidentMessage(t, e.st, name)
	require.False(t, open)

	e.push(t, key, pushReq(agentID(1), "web1", nil, down(name, now.Add(-48*time.Hour))))
	require.Equal(t, 3, resultCount(t, e.st, name), "a result older than 25h is dropped")
}

func TestPushClockSkew(t *testing.T) {
	e := newAgentEnv(t)
	key := e.enroll(t, agentID(1), "web1")
	e.push(t, key, pushReq(agentID(1), "web1", []agentproto.InventoryItem{pm2("worker")}))

	const name = "web1:pm2:worker"
	now := time.Now()
	agentNow := now.Add(-10 * time.Minute)
	req := pushReq(agentID(1), "web1", nil,
		down(name, agentNow.Add(-time.Second)), down(name, agentNow.Add(-time.Second)), down(name, agentNow.Add(-time.Second)))
	req.SentAt = agentNow
	e.push(t, key, req)
	requireExactlyOne(t, func() int { return len(outboxEvents(t, e.st, name, alert.EventOpened)) }, "opened")

	rows, err := e.st.Pool().Query(context.Background(), `SELECT r.time FROM results r
		JOIN checks c ON c.id = r.check_id WHERE c.name = $1`, name)
	require.NoError(t, err)
	defer rows.Close()
	var times []time.Time
	for rows.Next() {
		var tm time.Time
		require.NoError(t, rows.Scan(&tm))
		times = append(times, tm)
	}
	require.NoError(t, rows.Err())
	require.Len(t, times, 3)
	for _, tm := range times {
		require.WithinDuration(t, now, tm, 30*time.Second, "stored at central time, not the agent's")
	}
}

func TestPushRejectsForeignAndUnknownChecks(t *testing.T) {
	e := newAgentEnv(t)
	keyA := e.enroll(t, agentID(1), "web1")
	keyB := e.enroll(t, agentID(2), "web2")
	e.push(t, keyA, pushReq(agentID(1), "web1", []agentproto.InventoryItem{pm2("worker")}))
	e.push(t, keyB, pushReq(agentID(2), "web2", []agentproto.InventoryItem{pm2("worker")}))

	const foreign = "web1:pm2:worker"
	now := time.Now()
	e.push(t, keyB, pushReq(agentID(2), "web2", nil,
		down(foreign, now.Add(-2*time.Second)), down(foreign, now.Add(-time.Second)), down(foreign, now),
		down("nope", now)))

	require.Zero(t, resultCount(t, e.st, foreign))
	var others int
	require.NoError(t, e.st.Pool().QueryRow(context.Background(), `SELECT count(*) FROM results r
		JOIN checks c ON c.id = r.check_id WHERE c.owner = 'agent' AND c.name NOT LIKE '%:agent'`).Scan(&others))
	require.Zero(t, others, "only heartbeats have agent check results")
	time.Sleep(settle)
	require.Empty(t, outboxEvents(t, e.st, foreign, alert.EventOpened))
	_, open := openIncidentMessage(t, e.st, foreign)
	require.False(t, open)
}

func gzipBytes(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, err := zw.Write(b)
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

func TestPushBodyLimit(t *testing.T) {
	e := newAgentEnv(t)
	key := e.enroll(t, agentID(1), "web1")

	small := gzipBytes(t, mustJSON(t, pushReq(agentID(1), "web1", nil)))
	code, body := post(t, e.url+"/agent/v1/push", key, small, true)
	require.Equal(t, http.StatusOK, code, body)

	huge := `{"agent_id":"` + agentID(1) + `","results":[{"check":"x","status":"down","message":"` +
		strings.Repeat("a", 15<<20) + `"}]}`
	code, _ = post(t, e.url+"/agent/v1/push", key, gzipBytes(t, []byte(huge)), true)
	require.Equal(t, http.StatusRequestEntityTooLarge, code)

	code, _ = post(t, e.url+"/agent/v1/push", key, []byte(`{"agent_id":`), false)
	require.Equal(t, http.StatusBadRequest, code)
}

// The unauthenticated enroll body is limited to 1 MiB, compressed or not.
func TestEnrollBodyLimit(t *testing.T) {
	e := newAgentEnv(t)
	req := agentproto.EnrollRequest{Token: testEnrollToken, AgentID: agentID(1), Hostname: "web1", Version: "1.0.0",
		Tags: map[string]string{"pad": strings.Repeat("a", 1<<20)}}
	for _, gz := range []bool{false, true} {
		body := mustJSON(t, req)
		if gz {
			body = gzipBytes(t, body)
		}
		code, out := post(t, e.url+"/agent/v1/enroll", "", body, gz)
		require.Equal(t, http.StatusRequestEntityTooLarge, code, out)
		require.JSONEq(t, `{"error":"request body too large"}`, out)
	}
	e.enroll(t, agentID(1), "web1")
}

// A push carrying a realistic package list on top of a full result batch
// and inventory fits; the extra room is only for pushes with packages.
func TestPushAcceptsLargePackageList(t *testing.T) {
	e := newAgentEnv(t)
	key := e.enroll(t, agentID(1), "web1")

	var results []agentproto.ResultMsg
	for i := range 1000 {
		results = append(results, agentproto.ResultMsg{Check: fmt.Sprintf("web1:c%d", i), Status: check.StatusUp,
			Message: strings.Repeat("m", 4<<10), At: time.Now()})
	}
	var items []agentproto.InventoryItem
	for i := range 2000 {
		items = append(items, agentproto.InventoryItem{Kind: "systemd", Identity: fmt.Sprintf("unit-%04d.service", i),
			Display: fmt.Sprintf("unit-%04d.service", i), State: "active (running)", Description: "A unit of some kind"})
	}
	rep := &agentproto.PackageReport{Format: "dpkg", OS: "ubuntu", Release: "22.04", Codename: "jammy", Kernel: "5.15.0-1050-aws"}
	for i := range 5000 {
		rep.Packages = append(rep.Packages, agentproto.Package{Name: fmt.Sprintf("libpackage-%04d", i),
			Version: "1:2.35-0ubuntu3.1", Arch: "amd64", Source: fmt.Sprintf("package-src-%04d", i)})
	}
	req := pushReq(agentID(1), "web1", items, results...)
	req.Packages, req.PackagesHash = rep, agentproto.PackagesHash(*rep)
	body := mustJSON(t, req)
	require.Greater(t, len(body), 4<<20)
	require.Less(t, len(body), 10<<20)
	code, out := post(t, e.url+"/agent/v1/push", key, gzipBytes(t, body), true)
	require.Equal(t, http.StatusOK, code, out)

	// Over the hard limit, with packages: refused.
	big := pushReq(agentID(1), "web1", nil, agentproto.ResultMsg{Check: "x", Status: check.StatusDown,
		Message: strings.Repeat("a", 15<<20), At: time.Now()})
	big.Packages = rep
	code, out = post(t, e.url+"/agent/v1/push", key, gzipBytes(t, mustJSON(t, big)), true)
	require.Equal(t, http.StatusRequestEntityTooLarge, code)
	require.JSONEq(t, `{"error":"request body too large"}`, out)

	// 11 MiB without packages: refused as before.
	mid := pushReq(agentID(1), "web1", nil, agentproto.ResultMsg{Check: "x", Status: check.StatusDown,
		Message: strings.Repeat("a", 11<<20), At: time.Now()})
	code, out = post(t, e.url+"/agent/v1/push", key, gzipBytes(t, mustJSON(t, mid)), true)
	require.Equal(t, http.StatusRequestEntityTooLarge, code)
	require.JSONEq(t, `{"error":"request body too large"}`, out)

	// 11 MiB with packages: accepted.
	mid.Packages, mid.PackagesHash = rep, req.PackagesHash
	code, out = post(t, e.url+"/agent/v1/push", key, gzipBytes(t, mustJSON(t, mid)), true)
	require.Equal(t, http.StatusOK, code, out)
}

func TestPushRevokedAndUnknownKey(t *testing.T) {
	e := newAgentEnv(t)
	key := e.enroll(t, agentID(1), "web1")
	require.NoError(t, e.s.manager.Revoke(context.Background(), agentID(1)))

	code, body := e.pushRaw(t, key, pushReq(agentID(1), "web1", nil))
	require.Equal(t, http.StatusForbidden, code)
	require.JSONEq(t, `{"error":"revoked"}`, body)

	code, body = e.enrollRaw(t, agentID(1), "web1")
	require.Equal(t, http.StatusForbidden, code)
	require.JSONEq(t, `{"error":"revoked"}`, body)

	var b [32]byte
	_, err := rand.Read(b[:])
	require.NoError(t, err)
	code, body = e.pushRaw(t, hex.EncodeToString(b[:]), pushReq(agentID(1), "web1", nil))
	require.Equal(t, http.StatusUnauthorized, code)
	require.JSONEq(t, `{"error":"unknown agent key"}`, body)

	code, body = e.pushRaw(t, "", pushReq(agentID(1), "web1", nil))
	require.Equal(t, http.StatusUnauthorized, code)
	require.JSONEq(t, `{"error":"unknown agent key"}`, body)
}

func TestNeedInventory(t *testing.T) {
	e := newAgentEnv(t)
	key := e.enroll(t, agentID(1), "web1")
	req := pushReq(agentID(1), "web1", nil)
	req.InventoryHash = agentproto.InventoryHash([]agentproto.InventoryItem{pm2("worker")})
	code, body := e.pushRaw(t, key, req)
	require.Equal(t, http.StatusOK, code, body)
	require.Contains(t, body, `"need_inventory":true`)

	key2 := e.enroll(t, agentID(2), "web2")
	code, body = e.pushRaw(t, key2, pushReq(agentID(2), "web2", nil))
	require.Equal(t, http.StatusOK, code, body)
	require.NotContains(t, body, "need_inventory")
}

func TestManagerSurvivesRestartAndReload(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	rc := newReceiver(t)
	dir := t.TempDir()
	writeConfig(t, dir, agentConfig(rc.URL, ""))
	ctx := context.Background()
	const worker, heartbeat = "web1:pm2:worker", "web1:agent"

	e1 := startAgentServer(t, st, dir)
	key := e1.enroll(t, agentID(1), "web1")
	e1.push(t, key, pushReq(agentID(1), "web1", []agentproto.InventoryItem{pm2("worker")}))
	_, ok := e1.s.manager.Registry().Get(worker)
	require.True(t, ok)
	now := time.Now()
	e1.push(t, key, pushReq(agentID(1), "web1", nil,
		down(worker, now.Add(-2*time.Second)), down(worker, now.Add(-time.Second)), down(worker, now)))
	require.Eventually(t, func() bool { _, ok := openIncidentMessage(t, st, worker); return ok }, waitFor, tick)

	// The inventory no longer has worker: it stays watched.
	resp := e1.push(t, key, pushReq(agentID(1), "web1", []agentproto.InventoryItem{pm2("other")}))
	require.Contains(t, assignmentNames(resp.Assignment), worker)
	require.Contains(t, assignmentNames(resp.Assignment), "web1:pm2:other")

	e1.s.engine.HandleResult(context.Background(), heartbeat, check.Result{Status: check.StatusDown, Message: "agent silent", At: time.Now()})
	_, open := openIncidentMessage(t, st, heartbeat)
	require.True(t, open)

	reg1 := e1.s.manager.Registry()
	names := reg1.Names()
	ids := map[string]int64{}
	for _, n := range names {
		ci, _ := reg1.Get(n)
		ids[n] = ci.ID
	}
	require.Equal(t, []string{heartbeat, "web1:pm2:other", worker}, names)
	require.NoError(t, e1.stop())

	// Restart on the same database.
	e2 := startAgentServer(t, st, dir)
	reg2 := e2.s.manager.Registry()
	require.Equal(t, names, reg2.Names())
	for _, n := range names {
		ci, _ := reg2.Get(n)
		require.Equal(t, ids[n], ci.ID, n)
	}
	ci, _ := reg2.Get(worker)
	require.Equal(t, "prod", ci.Check.Env, "token tags apply after a restart")
	requireStillOpen := func() {
		t.Helper()
		for _, n := range []string{worker, heartbeat} {
			_, open := openIncidentMessage(t, st, n)
			require.True(t, open, n)
			require.Empty(t, outboxEvents(t, st, n, alert.EventResolved), n)
		}
	}
	requireStillOpen()

	// A reload with a discovery rule that doesn't touch pm2 changes nothing.
	writeConfig(t, dir, agentConfig(rc.URL, `discovery:
  rules:
    - name: web-units
      action: watch
      kind: systemd
      identity: [nginx.service]
`))
	res := e2.s.Reload(ctx, true)
	require.True(t, res.Applied, res.Problems)
	require.Equal(t, names, e2.s.manager.Registry().Names())
	refs, err := st.AgentCheckIDs(ctx)
	require.NoError(t, err)
	require.Len(t, refs, len(names), "no check retired")
	requireStillOpen()

	// Ignoring worker retires it and resolves its incident.
	writeConfig(t, dir, agentConfig(rc.URL, `discovery:
  rules:
    - name: no-worker
      action: ignore
      kind: pm2
      identity: [worker]
`))
	res = e2.s.Reload(ctx, true)
	require.True(t, res.Applied, res.Problems)
	_, ok = e2.s.manager.Registry().Get(worker)
	require.False(t, ok)
	var retired *time.Time
	require.NoError(t, st.Pool().QueryRow(ctx, `SELECT retired_at FROM checks WHERE name = $1`, worker).Scan(&retired))
	require.NotNil(t, retired)
	resolved := outboxEvents(t, st, worker, alert.EventResolved)
	require.Len(t, resolved, 1)
	require.Equal(t, "check removed from assignment", resolved[0].Message)
	_, open = openIncidentMessage(t, st, worker)
	require.False(t, open)
	_, open = openIncidentMessage(t, st, heartbeat)
	require.True(t, open)
	require.Empty(t, outboxEvents(t, st, heartbeat, alert.EventResolved))
	require.NoError(t, e2.stop())
}

func TestTextCleaning(t *testing.T) {
	e := newAgentEnv(t)
	key := e.enroll(t, agentID(1), "web1")
	items := []agentproto.InventoryItem{{Kind: "pm2", Identity: "wor\x00ker", Display: "d\x00", State: "on\x00line",
		Description: "x\x00y", User: "u\x00"}}
	req := pushReq(agentID(1), "web1", items)
	req.Tags = map[string]string{"role": "w\x00eb", "env\x00": "dev"}
	resp := e.push(t, key, req)
	const name = "web1:pm2:wor-ker"
	require.Equal(t, []string{name}, assignmentNames(resp.Assignment))

	a, err := e.st.AgentByID(context.Background(), agentID(1))
	require.NoError(t, err)
	require.Len(t, a.Inventory, 1)
	require.Equal(t, "wor�ker", a.Inventory[0].Identity)
	require.Equal(t, "on�line", a.Inventory[0].State)
	require.Equal(t, "w�eb", a.ReportedTags["role"])

	e.push(t, key, pushReq(agentID(1), "web1", nil, agentproto.ResultMsg{Check: name, Status: check.StatusDown,
		Message: "bad\x00msg", At: time.Now()}))
	var msg string
	require.NoError(t, e.st.Pool().QueryRow(context.Background(), `SELECT r.message FROM results r
		JOIN checks c ON c.id = r.check_id WHERE c.name = $1`, name).Scan(&msg))
	require.Equal(t, "bad�msg", msg)
}

func TestPushValidation(t *testing.T) {
	e := newAgentEnv(t)
	key := e.enroll(t, agentID(1), "web1")
	many := func(n int) []agentproto.InventoryItem {
		out := make([]agentproto.InventoryItem, n)
		for i := range out {
			out[i] = pm2(fmt.Sprintf("app%d", i))
		}
		return out
	}
	tags := map[string]string{}
	for i := range 97 {
		tags[fmt.Sprintf("k%d", i)] = "v"
	}
	cases := []struct {
		name string
		edit func(r *agentproto.PushRequest)
	}{
		{"empty hostname", func(r *agentproto.PushRequest) { r.Hostname = "" }},
		{"long hostname", func(r *agentproto.PushRequest) { r.Hostname = strings.Repeat("h", 254) }},
		{"10001 results", func(r *agentproto.PushRequest) {
			r.Results = make([]agentproto.ResultMsg, 10001)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			req := pushReq(agentID(1), "web1", nil)
			c.edit(&req)
			req.InventoryHash = agentproto.InventoryHash(req.Inventory)
			code, body := e.pushRaw(t, key, req)
			require.Equal(t, http.StatusBadRequest, code, body)
		})
	}
	a, err := e.st.AgentByID(context.Background(), agentID(1))
	require.NoError(t, err)
	require.Nil(t, a.LastSeenAt, "a rejected push does not touch the agent")

	// M1: fields over central's limits are dropped, never the whole push: a
	// 400 makes the agent drop its results, silencing the host.
	bad := many(2001)
	bad[1] = agentproto.InventoryItem{Kind: "bogus", Identity: "x"}
	bad[2] = pm2("")
	bad[3] = pm2("a|b")
	bad[4] = pm2(strings.Repeat("i", 1025))
	badTags := maps.Clone(tags)
	badTags["long"] = strings.Repeat("v", 257)
	req := pushReq(agentID(1), "web1", bad, down("web1:pm2:app0", time.Now()))
	req.Tags = badTags
	resp := e.push(t, key, req)
	require.False(t, resp.NeedInventory)
	a, err = e.st.AgentByID(context.Background(), agentID(1))
	require.NoError(t, err)
	require.NotNil(t, a.LastSeenAt)
	require.Len(t, a.ReportedTags, 96, "the first 96 valid tags by key are kept")
	require.NotContains(t, a.ReportedTags, "long")
	require.Len(t, a.Inventory, 1997, "4 invalid items dropped, the rest fit under 2000")
	for _, it := range a.Inventory {
		require.NotEqual(t, "bogus", it.Kind)
		require.NotContains(t, it.Identity, "|")
	}
	req = pushReq(agentID(1), "web1", nil)
	req.InventoryHash = agentproto.InventoryHash(bad)
	require.False(t, e.push(t, key, req).NeedInventory, "the hash covers what the agent sent, not the sanitized copy")

	// At the limits, long text is truncated rather than refused.
	items := many(2000)
	items[0].Display, items[0].Description = strings.Repeat("d", 300), strings.Repeat("é", 600)
	req = pushReq(agentID(1), "web1", items)
	req.Tags = map[string]string{strings.Repeat("k", 256): strings.Repeat("v", 256)}
	resp = e.push(t, key, req)
	require.False(t, resp.NeedInventory)
	a, err = e.st.AgentByID(context.Background(), agentID(1))
	require.NoError(t, err)
	require.Len(t, a.Inventory, 2000)
	require.Len(t, a.Inventory[0].Display, 256)
	require.Len(t, a.Inventory[0].Description, 1024)
	require.Equal(t, strings.Repeat("é", 512), a.Inventory[0].Description)
	req = pushReq(agentID(1), "web1", nil)
	req.InventoryHash = agentproto.InventoryHash(items)
	resp = e.push(t, key, req)
	require.False(t, resp.NeedInventory, "the hash covers what the agent sent, not the truncated copy")
}

func TestPushStepTextCleaned(t *testing.T) {
	e := newAgentEnv(t)
	key := e.enroll(t, agentID(1), "web1")
	e.push(t, key, pushReq(agentID(1), "web1", []agentproto.InventoryItem{pm2("worker")}))
	const name = "web1:pm2:worker"
	e.push(t, key, pushReq(agentID(1), "web1", nil, agentproto.ResultMsg{Check: name, Status: check.StatusDown,
		Message: strings.Repeat("m", 5000), At: time.Now(),
		Steps: []check.StepResult{{Name: "st\x00ep", Method: "GE\x00T", Status: check.StatusDown, Body: strings.Repeat("b", 5000)}}}))
	var msg string
	var detail []byte
	require.NoError(t, e.st.Pool().QueryRow(context.Background(), `SELECT r.message, r.detail FROM results r
		JOIN checks c ON c.id = r.check_id WHERE c.name = $1`, name).Scan(&msg, &detail))
	require.Len(t, msg, 4096)
	var d struct {
		Steps []struct {
			Name, Method, Body string
		} `json:"steps"`
	}
	require.NoError(t, json.Unmarshal(detail, &d))
	require.Len(t, d.Steps, 1)
	require.Equal(t, "st�ep", d.Steps[0].Name)
	require.Equal(t, "GE�T", d.Steps[0].Method)
	require.Len(t, d.Steps[0].Body, 4096)
}

// captureServerLogs sends the default logger to a buffer until the test ends.
func captureServerLogs(t *testing.T) *lockedBuffer {
	t.Helper()
	buf := &lockedBuffer{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return buf
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func TestRejectedEnrollmentLoggedOncePerMinute(t *testing.T) {
	e := newAgentEnv(t)
	logs := captureServerLogs(t)
	for range 2 {
		code, _ := post(t, e.url+"/agent/v1/enroll", "", mustJSON(t, agentproto.EnrollRequest{
			Token: "wrong-token-wrong-token-wrong-tok", AgentID: agentID(1), Hostname: "web1"}), false)
		require.Equal(t, http.StatusUnauthorized, code)
	}
	out := logs.String()
	require.Equal(t, 1, strings.Count(out, `msg="rejected enrollment"`), out)
	require.Contains(t, out, "level=WARN")
	require.Contains(t, out, "hostname=web1")
	require.Contains(t, out, "remote=127.0.0.1:")
}

func TestLogLimiter(t *testing.T) {
	l := newLogLimiter(time.Minute)
	t0 := time.Now()
	require.True(t, l.allow("192.0.2.1:1000", t0))
	require.False(t, l.allow("192.0.2.1:2000", t0.Add(30*time.Second)), "same address, another port")
	require.True(t, l.allow("192.0.2.2:1000", t0.Add(30*time.Second)))
	require.True(t, l.allow("192.0.2.1:1000", t0.Add(61*time.Second)))
}

// countingReader is an endless request body that counts the bytes read.
type countingReader struct {
	n, limit int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	if c.n >= c.limit {
		return 0, io.EOF
	}
	if rest := c.limit - c.n; int64(len(p)) > rest {
		p = p[:rest]
	}
	for i := range p {
		p[i] = ' '
	}
	c.n += int64(len(p))
	return len(p), nil
}

func TestPushAuthenticatesBeforeReadingBody(t *testing.T) {
	e := newAgentEnv(t)
	body := &countingReader{limit: 9 << 20}
	req := httptest.NewRequest(http.MethodPost, "/agent/v1/push", body)
	req.Header.Set("Authorization", "Bearer not-a-key")
	rec := httptest.NewRecorder()
	e.s.Handler().ServeHTTP(rec, req)
	require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
	require.JSONEq(t, `{"error":"unknown agent key"}`, rec.Body.String())
	require.Less(t, body.n, int64(64<<10), "the body is not decoded for an unknown key")
}

func TestResolveOrphanAgentCheckUsesStoredMetadataAndTags(t *testing.T) {
	ctx := context.Background()
	st := openStore(t, testutil.NewDB(t))
	rcHook := newReceiver(t)
	rcProdPM2 := newReceiver(t)
	dir := t.TempDir()
	cfgYAML := fmt.Sprintf(`channels:
  - name: hook
    type: webhook
    url: %s
  - name: prod-pm2
    type: webhook
    url: %s
alert_rules:
  - name: all
    match: {}
    channels: [hook]
  - name: payments-pm2
    match: { env: [prod], type: [pm2], tags: { team: [payments] } }
    channels: [prod-pm2]
    replace: true
  - name: silence-prod-disk
    match: { env: [prod], type: [disk] }
    channels: []
    replace: true
`, rcHook.URL, rcProdPM2.URL)
	writeConfig(t, dir, cfgYAML)

	aid := agentID(1)
	_, err := st.EnrollAgent(ctx, store.Agent{
		ID: aid, Hostname: "app1", KeyHash: "hash", Version: "0.7.4",
		TokenName: "default", ReportedTags: map[string]string{"role": "api"}, EnrolledAt: time.Now(),
	})
	require.NoError(t, err)

	pm2Spec, err := json.Marshal(agents.StoredSpec{
		Source: "discovered", Kind: "pm2", Identity: "worker",
		ItemTags: map[string]string{"team": "payments"},
		Spec:     &agentproto.CheckSpec{Name: "app1:pm2:worker", Kind: "pm2", Target: "worker"},
	})
	require.NoError(t, err)
	diskSpec, err := json.Marshal(agents.StoredSpec{
		Source: "discovered", Kind: "disk", Identity: "/var",
		Spec: &agentproto.CheckSpec{Name: "app1:disk:var", Kind: "disk", Target: "/var"},
	})
	require.NoError(t, err)
	_, err = st.SyncAgentChecks(ctx, aid, []store.AgentCheckRow{
		{Name: "app1:pm2:worker", Type: "pm2", Env: "prod", Severity: "critical", Spec: pm2Spec},
		{Name: "app1:disk:var", Type: "disk", Env: "prod", Severity: "warning", Spec: diskSpec},
	}, time.Now())
	require.NoError(t, err)

	now := time.Now().UTC().Truncate(time.Second)
	for _, tc := range []struct {
		name, typ, ch string
		lvl           check.Status
	}{
		{"app1:pm2:worker", "pm2", "prod-pm2", check.StatusDown},
		{"app1:disk:var", "disk", "hook", check.StatusWarning},
	} {
		_, err := st.ApplyEvaluation(ctx, store.Evaluation{
			Subject: alert.Subject{Check: tc.name, Type: tc.typ, Env: "prod", Severity: "critical"},
			State:   eval.State{Status: tc.lvl, Candidate: tc.lvl, Since: now, LastResultAt: now},
			Action:  eval.Action{Kind: eval.ActOpen, Level: tc.lvl},
			At:      now, Message: "down",
			Route:   alert.Route{Channels: []string{tc.ch}},
		})
		require.NoError(t, err)
	}

	// Start server after agent checks were orphaned/retired so they are absent from Registry.
	_, err = st.Pool().Exec(ctx, `UPDATE checks SET retired_at = $1 WHERE owner = 'agent'`, now)
	require.NoError(t, err)
	sc := agentServerConfig()
	s := New(sc, st, configsrc.Dir{Path: dir})
	require.NoError(t, s.Apply(ctx, loadConfig(t, cfgYAML), "rev1"))
	require.NoError(t, s.engine.Load(ctx))
	s.resolveOrphans(ctx, s.runtime(), now.Add(time.Minute))

	open, err := st.OpenIncidents(ctx)
	require.NoError(t, err)
	require.Empty(t, open)

	var pm2Resolved, diskResolved []string
	rows, err := st.Pool().Query(ctx, `SELECT channel, payload->>'check' FROM outbox WHERE event = 'resolved' ORDER BY id`)
	require.NoError(t, err)
	defer rows.Close()
	for rows.Next() {
		var ch, chk string
		require.NoError(t, rows.Scan(&ch, &chk))
		if chk == "app1:pm2:worker" {
			pm2Resolved = append(pm2Resolved, ch)
		} else if chk == "app1:disk:var" {
			diskResolved = append(diskResolved, ch)
		}
	}
	require.NoError(t, rows.Err())
	require.Equal(t, []string{"prod-pm2"}, pm2Resolved, "resolved uses Type/Env/ItemTags on orphaned agent check")
	require.Empty(t, diskResolved, "env:prod + type:disk silence rule suppresses orphan resolve")
}

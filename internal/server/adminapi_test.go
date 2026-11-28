package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/testutil"
)

// fakeClock is a settable clock.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{t: time.Now()} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// newAgentEnvExtra starts a server on a fresh database with
// agentConfig(hook, extra) and the Manager clock now (nil: real clock).
func newAgentEnvExtra(t *testing.T, extra string, now func() time.Time) *agentEnv {
	t.Helper()
	st := openStore(t, testutil.NewDB(t))
	rc := newReceiver(t)
	dir := t.TempDir()
	writeConfig(t, dir, agentConfig(rc.URL, extra))
	return startAgentServerClock(t, st, dir, now)
}

// admin sends an admin API request with the test token and extra headers.
func admin(t *testing.T, method, url, body string, headers ...string) (int, string) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = bytes.NewReader([]byte(body))
	}
	req, err := http.NewRequest(method, url, rd)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+testToken)
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, string(b)
}

// adminGet GETs path and decodes the 200 response into v.
func (e *agentEnv) adminGet(t *testing.T, path string, v any) {
	t.Helper()
	code, body := admin(t, http.MethodGet, e.url+path, "")
	require.Equal(t, http.StatusOK, code, body)
	require.NoError(t, json.Unmarshal([]byte(body), v), body)
}

// clockReq is pushReq stamped with the fake clock's time.
func clockReq(clk *fakeClock, id, host string, items []agentproto.InventoryItem, results ...agentproto.ResultMsg) agentproto.PushRequest {
	req := pushReq(id, host, items, results...)
	req.SentAt = clk.Now()
	return req
}

func status(name string, st check.Status, at time.Time) agentproto.ResultMsg {
	return agentproto.ResultMsg{Check: name, Status: st, Message: name + " " + st.String(), At: at}
}

func activeAgentChecks(t *testing.T, e *agentEnv, id string) int {
	t.Helper()
	var n int
	require.NoError(t, e.st.Pool().QueryRow(context.Background(),
		`SELECT count(*) FROM checks WHERE agent_id = $1 AND retired_at IS NULL`, id).Scan(&n))
	return n
}

func TestSilentAgentOneIncident(t *testing.T) {
	clk := newFakeClock()
	e := newAgentEnvExtra(t, "", clk.Now)
	ctx := context.Background()
	const hb = "web1:agent"
	key := e.enroll(t, agentID(1), "web1")
	e.push(t, key, clockReq(clk, agentID(1), "web1", nil))

	clk.Advance(60 * time.Second)
	for range 3 {
		e.s.manager.Sweep(ctx)
	}
	requireExactlyOne(t, func() int { return len(outboxEvents(t, e.st, hb, alert.EventOpened)) }, "opened")
	require.Equal(t, "agent silent for 1m", outboxEvents(t, e.st, hb, alert.EventOpened)[0].Message)

	e.push(t, key, clockReq(clk, agentID(1), "web1", nil))
	requireExactlyOne(t, func() int { return len(outboxEvents(t, e.st, hb, alert.EventResolved)) }, "resolved")
}

func TestAdminAgentsAndRetire(t *testing.T) {
	e := newAgentEnv(t)
	const worker = "web1:pm2:worker"
	key := e.enroll(t, agentID(1), "web1")
	e.push(t, key, pushReq(agentID(1), "web1", []agentproto.InventoryItem{pm2("worker")}))
	now := time.Now()
	req := pushReq(agentID(1), "web1", nil,
		down(worker, now.Add(-2*time.Second)), down(worker, now.Add(-time.Second)), down(worker, now))
	req.SentAt = time.Now().Add(-5 * time.Second)
	e.push(t, key, req)
	require.Eventually(t, func() bool { _, ok := openIncidentMessage(t, e.st, worker); return ok }, waitFor, tick)

	var raw []map[string]any
	e.adminGet(t, "/api/v1/agents", &raw)
	require.Len(t, raw, 1)
	require.Contains(t, raw[0], "check_count")
	require.Contains(t, raw[0], "clock_skew_ms")
	var list []AgentView
	e.adminGet(t, "/api/v1/agents", &list)
	a := list[0]
	require.Equal(t, agentID(1), a.ID)
	require.Equal(t, "web1", a.Hostname)
	require.Equal(t, "web1", a.DisplayHost)
	require.Equal(t, "1.0.0", a.Version)
	require.Equal(t, "prod", a.Tags["env"])
	require.Equal(t, "web1", a.Tags["host"])
	require.NotNil(t, a.LastSeenAt)
	require.False(t, a.Silent)
	require.False(t, a.Revoked)
	require.Equal(t, 1, a.CheckCount, "worker; the heartbeat is not counted")
	require.GreaterOrEqual(t, a.ClockSkewMS, int64(5000))
	require.Less(t, a.ClockSkewMS, int64(15000))

	code, body := admin(t, http.MethodDelete, e.url+"/api/v1/agents/"+agentID(1), "")
	require.Equal(t, http.StatusNoContent, code, body)
	resolved := outboxEvents(t, e.st, worker, alert.EventResolved)
	require.Len(t, resolved, 1)
	require.Equal(t, "agent retired", resolved[0].Message)
	_, open := openIncidentMessage(t, e.st, worker)
	require.False(t, open)
	e.adminGet(t, "/api/v1/agents", &list)
	require.Empty(t, list)

	for _, r := range []struct{ method, path string }{
		{http.MethodPost, "/api/v1/agents/" + agentID(9) + "/revoke"},
		{http.MethodDelete, "/api/v1/agents/" + agentID(9)},
	} {
		code, body := admin(t, r.method, e.url+r.path, "")
		require.Equal(t, http.StatusNotFound, code, r.path)
		require.JSONEq(t, `{"error":"agent not found"}`, body, r.path)
	}
}

// TestAdminAgentsTagsBeforeFirstPush pins that an agent with no computed
// Output yet lists its token and reported tags, not an empty map (F20).
func TestAdminAgentsTagsBeforeFirstPush(t *testing.T) {
	e := newAgentEnv(t)
	code, body := post(t, e.url+"/agent/v1/enroll", "", mustJSON(t, agentproto.EnrollRequest{
		Token: testEnrollToken, AgentID: agentID(1), Hostname: "web1", Version: "1.0.0",
		Tags: map[string]string{"role": "web", "env": "staging"}}), false)
	require.Equal(t, http.StatusOK, code, body)
	code, body = post(t, e.url+"/agent/v1/enroll", "", mustJSON(t, agentproto.EnrollRequest{
		Token: testEnrollToken, AgentID: agentID(2), Hostname: "web2", Version: "1.0.0"}), false)
	require.Equal(t, http.StatusOK, code, body)

	var list []AgentView
	e.adminGet(t, "/api/v1/agents", &list)
	require.Len(t, list, 2)
	require.Equal(t, map[string]string{"env": "staging", "role": "web", "host": "web1", "agent": agentID(1)},
		list[0].Tags, "reported tags override the token's")
	require.Equal(t, map[string]string{"env": "prod", "host": "web2", "agent": agentID(2)},
		list[1].Tags, "token tags")
	require.Zero(t, list[0].CheckCount)
}

func TestAdminRevoke(t *testing.T) {
	clk := newFakeClock()
	e := newAgentEnvExtra(t, "", clk.Now)
	const hb = "web1:agent"
	key := e.enroll(t, agentID(1), "web1")
	e.push(t, key, clockReq(clk, agentID(1), "web1", nil))
	clk.Advance(time.Minute)
	e.s.manager.Sweep(context.Background())
	require.Len(t, outboxEvents(t, e.st, hb, alert.EventOpened), 1)

	code, body := admin(t, http.MethodPost, e.url+"/api/v1/agents/"+agentID(1)+"/revoke", "")
	require.Equal(t, http.StatusNoContent, code, body)
	resolved := outboxEvents(t, e.st, hb, alert.EventResolved)
	require.Len(t, resolved, 1)
	require.Equal(t, "agent revoked", resolved[0].Message)
	e.s.manager.Sweep(context.Background())
	require.Len(t, outboxEvents(t, e.st, hb, alert.EventOpened), 1, "a revoked agent is not swept")
	code, _ = e.pushRaw(t, key, pushReq(agentID(1), "web1", nil))
	require.Equal(t, http.StatusForbidden, code)
	var list []AgentView
	e.adminGet(t, "/api/v1/agents", &list)
	require.Len(t, list, 1)
	require.True(t, list[0].Revoked)
}

func TestRetiredAgentRefused(t *testing.T) {
	e := newAgentEnv(t)
	items := []agentproto.InventoryItem{pm2("worker")}
	key := e.enroll(t, agentID(1), "web1")
	e.push(t, key, pushReq(agentID(1), "web1", items))
	require.Equal(t, 2, activeAgentChecks(t, e, agentID(1)))

	code, body := admin(t, http.MethodDelete, e.url+"/api/v1/agents/"+agentID(1), "")
	require.Equal(t, http.StatusNoContent, code, body)
	code, _ = e.pushRaw(t, key, pushReq(agentID(1), "web1", items))
	require.Equal(t, http.StatusUnauthorized, code)
	code, body = e.enrollRaw(t, agentID(1), "web1")
	require.Equal(t, http.StatusForbidden, code)
	require.JSONEq(t, `{"error":"retired"}`, body)
	require.Zero(t, activeAgentChecks(t, e, agentID(1)))

	code, body = admin(t, http.MethodPost, e.url+"/api/v1/agents/"+agentID(1)+"/reset-key", "")
	require.Equal(t, http.StatusNoContent, code, body)
	key2 := e.enroll(t, agentID(1), "web1")
	require.NotEqual(t, key, key2)
	e.push(t, key2, pushReq(agentID(1), "web1", items))
	require.Equal(t, 2, activeAgentChecks(t, e, agentID(1)))
	_, ok := e.s.manager.Registry().Get("web1:pm2:worker")
	require.True(t, ok)
}

func TestAdminResetKey(t *testing.T) {
	e := newAgentEnv(t)
	key := e.enroll(t, agentID(1), "web1")
	code, _ := e.enrollRaw(t, agentID(1), "web1")
	require.Equal(t, http.StatusConflict, code)

	code, body := admin(t, http.MethodPost, e.url+"/api/v1/agents/"+agentID(1)+"/reset-key", "")
	require.Equal(t, http.StatusNoContent, code, body)
	key2 := e.enroll(t, agentID(1), "web1")
	require.NotEqual(t, key, key2)
	code, _ = e.pushRaw(t, key, pushReq(agentID(1), "web1", nil))
	require.Equal(t, http.StatusUnauthorized, code)
	e.push(t, key2, pushReq(agentID(1), "web1", nil))

	code, body = admin(t, http.MethodPost, e.url+"/api/v1/agents/"+agentID(9)+"/reset-key", "")
	require.Equal(t, http.StatusNotFound, code)
	require.JSONEq(t, `{"error":"agent not found"}`, body)
}

func TestDiscoveredAndDecisions(t *testing.T) {
	e := newAgentEnv(t)
	nginx := agentproto.InventoryItem{Kind: "systemd", Identity: "nginx.service", Display: "nginx", State: "active"}
	keys := map[string]string{}
	versions := map[string]string{}
	for i, host := range []string{"web1", "web2"} {
		keys[host] = e.enroll(t, agentID(i+1), host)
		resp := e.push(t, keys[host], pushReq(agentID(i+1), host, []agentproto.InventoryItem{nginx}))
		versions[host] = resp.AssignmentVersion
	}

	var groups []DiscoveredGroup
	e.adminGet(t, "/api/v1/discovered", &groups)
	require.Len(t, groups, 1)
	require.Equal(t, 2, groups[0].Count)
	require.Equal(t, []string{"web1", "web2"}, groups[0].Agents)
	e.adminGet(t, "/api/v1/discovered?status=ignored", &groups)
	require.Empty(t, groups)
	code, _ := admin(t, http.MethodGet, e.url+"/api/v1/discovered?status=bogus", "")
	require.Equal(t, http.StatusBadRequest, code)

	code, body := admin(t, http.MethodPost, e.url+"/api/v1/discovery/decisions",
		`{"kind":"systemd","identity":"nginx.service","action":"watch"}`, "X-Forwarded-User", "alice")
	require.Equal(t, http.StatusCreated, code, body)
	var d Decision
	require.NoError(t, json.Unmarshal([]byte(body), &d))
	require.NotZero(t, d.ID)
	require.Empty(t, d.AgentID)
	require.Equal(t, "systemd", d.Kind)
	require.Equal(t, "nginx.service", d.Identity)
	require.Equal(t, "watch", d.Action)
	require.Equal(t, "alice", d.CreatedBy)

	e.adminGet(t, "/api/v1/discovered", &groups)
	require.Empty(t, groups, "the watched item no longer waits")
	var ds []Decision
	e.adminGet(t, "/api/v1/discovery/decisions", &ds)
	require.Len(t, ds, 1)
	require.Equal(t, d.ID, ds[0].ID)

	for i, host := range []string{"web1", "web2"} {
		req := pushReq(agentID(i+1), host, nil)
		req.InventoryHash = agentproto.InventoryHash([]agentproto.InventoryItem{nginx})
		req.AssignmentVersion = versions[host]
		resp := e.push(t, keys[host], req)
		require.NotEqual(t, versions[host], resp.AssignmentVersion, host)
		require.NotNil(t, resp.Assignment, host)
		require.Contains(t, assignmentNames(resp.Assignment), host+":systemd:nginx.service")
	}

	for _, bad := range []string{
		`{"kind":"systemd","identity":"nginx.service","action":"bogus"}`,
		`{"kind":"bogus","identity":"nginx.service","action":"watch"}`,
		`{"kind":"systemd","identity":"","action":"watch"}`,
		`{"kind":`,
	} {
		code, _ := admin(t, http.MethodPost, e.url+"/api/v1/discovery/decisions", bad)
		require.Equal(t, http.StatusBadRequest, code, bad)
	}
	code, body = admin(t, http.MethodPost, e.url+"/api/v1/discovery/decisions",
		`{"agent_id":"`+agentID(9)+`","kind":"systemd","identity":"nginx.service","action":"watch"}`)
	require.Equal(t, http.StatusNotFound, code)
	require.JSONEq(t, `{"error":"agent not found"}`, body)

	code, body = admin(t, http.MethodDelete, e.url+"/api/v1/discovery/decisions/"+strconv.FormatInt(d.ID, 10), "")
	require.Equal(t, http.StatusNoContent, code, body)
	e.adminGet(t, "/api/v1/discovery/decisions", &ds)
	require.Empty(t, ds)
	code, _ = admin(t, http.MethodDelete, e.url+"/api/v1/discovery/decisions/x", "")
	require.Equal(t, http.StatusBadRequest, code)
}

// TestDecisionsReporting checks that global decisions count the live servers
// reporting their item, and per-server decisions carry no count.
func TestDecisionsReporting(t *testing.T) {
	e := newAgentEnv(t)
	nginx := agentproto.InventoryItem{Kind: "systemd", Identity: "nginx.service", Display: "nginx", State: "active"}
	keys := map[string]string{}
	for i, host := range []string{"web1", "web2", "web3"} {
		keys[host] = e.enroll(t, agentID(i+1), host)
		e.push(t, keys[host], pushReq(agentID(i+1), host, []agentproto.InventoryItem{nginx}))
	}
	e.decide(t, "alice", `{"kind":"systemd","identity":"nginx.service","action":"watch"}`)
	e.decide(t, "alice", `{"agent_id":"`+agentID(1)+`","kind":"systemd","identity":"nginx.service","action":"watch"}`)
	e.decide(t, "alice", `{"kind":"systemd","identity":"gone.service","action":"watch"}`)

	reporting := func() map[string]*int {
		var ds []Decision
		e.adminGet(t, "/api/v1/discovery/decisions", &ds)
		out := map[string]*int{}
		for _, d := range ds {
			out[d.AgentID+"|"+d.Identity] = d.Reporting
		}
		return out
	}
	ptrInt := func(n int) *int { return &n }
	require.Equal(t, map[string]*int{
		"|nginx.service":              ptrInt(3),
		agentID(1) + "|nginx.service": nil,
		"|gone.service":               ptrInt(0),
	}, reporting())

	// web2 stops reporting nginx: its check is kept watched, but it is not
	// reported, so it is not counted.
	e.push(t, keys["web2"], pushReq(agentID(2), "web2", nil))
	require.Equal(t, 2, *reporting()["|nginx.service"])

	// a retired server is not counted
	code, body := admin(t, http.MethodDelete, e.url+"/api/v1/agents/"+agentID(3), "")
	require.Equal(t, http.StatusNoContent, code, body)
	require.Equal(t, 1, *reporting()["|nginx.service"])
}

const orderProcessing = `services:
  - name: order-processing
    display: Order processing
    members:
      match:
        - type: [pm2]
          check: ["*:pm2:worker-queue"]
`

func TestServicesEndpoint(t *testing.T) {
	e := newAgentEnvExtra(t, orderProcessing, nil)
	items := []agentproto.InventoryItem{pm2("worker-queue")}
	k1 := e.enroll(t, agentID(1), "web1")
	k2 := e.enroll(t, agentID(2), "web2")
	e.push(t, k1, pushReq(agentID(1), "web1", items))
	e.push(t, k2, pushReq(agentID(2), "web2", items))
	now := time.Now()
	const q1, q2 = "web1:pm2:worker-queue", "web2:pm2:worker-queue"
	e.push(t, k1, pushReq(agentID(1), "web1", nil,
		status(q1, check.StatusUp, now.Add(-time.Second)), status(q1, check.StatusUp, now)))
	e.push(t, k2, pushReq(agentID(2), "web2", nil,
		down(q2, now.Add(-2*time.Second)), down(q2, now.Add(-time.Second)), down(q2, now)))

	var raw []map[string]any
	e.adminGet(t, "/api/v1/services", &raw)
	require.Len(t, raw, 1)
	require.Equal(t, "order-processing", raw[0]["name"])
	require.Equal(t, "Order processing", raw[0]["display"])
	require.Equal(t, "degraded", raw[0]["status"])
	require.EqualValues(t, 1, raw[0]["up"])
	require.EqualValues(t, 2, raw[0]["total"])

	var svcs []ServiceStatus
	e.adminGet(t, "/api/v1/services", &svcs)
	require.Equal(t, []MemberStatus{{Check: q1, Status: check.StatusUp}, {Check: q2, Status: check.StatusDown}},
		svcs[0].Members)
}

func TestServicesSilentAgentUnknown(t *testing.T) {
	clk := newFakeClock()
	e := newAgentEnvExtra(t, orderProcessing, clk.Now)
	items := []agentproto.InventoryItem{pm2("worker-queue")}
	const q1, q2 = "web1:pm2:worker-queue", "web2:pm2:worker-queue"
	k1 := e.enroll(t, agentID(1), "web1")
	k2 := e.enroll(t, agentID(2), "web2")
	e.push(t, k1, clockReq(clk, agentID(1), "web1", items))
	e.push(t, k2, clockReq(clk, agentID(2), "web2", items))
	now := clk.Now()
	e.push(t, k1, clockReq(clk, agentID(1), "web1", nil,
		status(q1, check.StatusUp, now.Add(-time.Second)), status(q1, check.StatusUp, now)))
	e.push(t, k2, clockReq(clk, agentID(2), "web2", nil,
		status(q2, check.StatusUp, now.Add(-time.Second)), status(q2, check.StatusUp, now)))

	var svcs []ServiceStatus
	e.adminGet(t, "/api/v1/services", &svcs)
	require.Len(t, svcs, 1)
	require.Equal(t, "up", svcs[0].Status)

	// web1 keeps pushing; web2 stops.
	for range 2 {
		clk.Advance(30 * time.Second)
		e.push(t, k1, clockReq(clk, agentID(1), "web1", nil))
	}
	e.adminGet(t, "/api/v1/services", &svcs)
	require.Equal(t, "degraded", svcs[0].Status)
	require.Equal(t, 1, svcs[0].Up)
	require.Equal(t, 2, svcs[0].Total)
	require.Equal(t, []MemberStatus{{Check: q1, Status: check.StatusUp}, {Check: q2, Status: check.StatusUnknown}},
		svcs[0].Members)

	var list []AgentView
	e.adminGet(t, "/api/v1/agents", &list)
	require.Len(t, list, 2)
	require.False(t, list[0].Silent)
	require.True(t, list[1].Silent)
}

// adminAPIRoutes is every admin route TestAdminAPIRequiresToken and
// TestMaintenanceTokenScope check, with /mcp last.
var adminAPIRoutes = []struct{ method, path string }{
	{http.MethodGet, "/api/v1/agents"},
	{http.MethodGet, "/api/v1/agent-upgrades"},
	{http.MethodPost, "/api/v1/agents/" + agentID(1) + "/revoke"},
	{http.MethodDelete, "/api/v1/agents/" + agentID(1)},
	{http.MethodPost, "/api/v1/agents/" + agentID(1) + "/reset-key"},
	{http.MethodPost, "/api/v1/agents/" + agentID(1) + "/upgrade"},
	{http.MethodGet, "/api/v1/discovered"},
	{http.MethodGet, "/api/v1/java"},
	{http.MethodGet, "/api/v1/packages"},
	{http.MethodGet, "/api/v1/servers/" + agentID(1) + "/packages"},
	{http.MethodGet, "/api/v1/discovery/decisions"},
	{http.MethodPost, "/api/v1/discovery/decisions"},
	{http.MethodDelete, "/api/v1/discovery/decisions/1"},
	{http.MethodGet, "/api/v1/services"},
	{http.MethodGet, "/api/v1/mutes"},
	{http.MethodGet, "/api/v1/maintenance"},
	{http.MethodPost, "/api/v1/maintenance/windows"},
	{http.MethodGet, "/api/v1/maintenance/windows/1"},
	{http.MethodPatch, "/api/v1/maintenance/windows/1"},
	{http.MethodDelete, "/api/v1/maintenance/windows/1"},
	{http.MethodPost, "/api/v1/mutes"},
	{http.MethodDelete, "/api/v1/mutes/1"},
	{http.MethodGet, "/api/v1/dashboard"},
	{http.MethodGet, "/api/v1/summary"},
	{http.MethodGet, "/api/v1/checks/x"},
	{http.MethodGet, "/api/v1/checks/x/results"},
	{http.MethodGet, "/api/v1/checks/x/history"},
	{http.MethodGet, "/api/v1/incidents"},
	{http.MethodGet, "/api/v1/incidents/1"},
	{http.MethodPost, "/api/v1/incidents/1/ack"},
	{http.MethodGet, "/api/v1/checks/x/incidents"},
	{http.MethodGet, "/api/v1/audit"},
	{http.MethodGet, "/api/v1/config/checks"},
	{http.MethodPost, "/api/v1/config/checks"},
	{http.MethodPost, "/api/v1/config/checks/validate"},
	{http.MethodGet, "/api/v1/config/checks/x"},
	{http.MethodPut, "/api/v1/config/checks/x"},
	{http.MethodDelete, "/api/v1/config/checks/x"},
	{http.MethodGet, "/api/v1/config/checks/x/export"},
	{http.MethodPost, "/api/v1/checks/x/test"},
	{http.MethodPost, "/api/v1/config/checks/test"},
	{http.MethodPost, "/api/v1/config/channels/x/test"},
	{http.MethodGet, "/api/v1/config/notices"},
	{http.MethodPost, "/api/v1/config/notices/1/dismiss"},
	{http.MethodGet, "/api/v1/config/status"},
	{http.MethodGet, "/api/v1/config/revisions"},
	{http.MethodGet, "/api/v1/cluster"},
	{http.MethodGet, "/api/v1/status-pages"},
	{http.MethodGet, "/api/v1/status-pages/acme"},
	{http.MethodGet, "/api/v1/status-pages/acme/public"},
	{http.MethodPost, "/api/v1/status-pages/acme/notes"},
	{http.MethodDelete, "/api/v1/status-pages/acme/notes/1"},
	{http.MethodGet, "/api/v1/escalations"},
	{http.MethodGet, "/api/v1/oncall"},
	{http.MethodPost, "/api/v1/oncall/r/overrides"},
	{http.MethodDelete, "/api/v1/oncall/r/overrides/1"},
	{http.MethodGet, "/api/v1/incidents/1/escalation"},
	{http.MethodGet, "/api/v1/vulnerabilities"},
	{http.MethodGet, "/api/v1/vulnerabilities/CVE-2024-6387"},
	{http.MethodPost, "/api/v1/vulnerabilities/CVE-2024-6387/accepts"},
	{http.MethodDelete, "/api/v1/vulnerabilities/CVE-2024-6387/accepts/1"},
	{http.MethodGet, "/api/v1/agents/" + agentID(1) + "/vulnerabilities"},
	{http.MethodGet, "/api/v1/vulnerability-feeds"},
	{http.MethodPost, "/api/v1/vulnerability-feeds/refresh"},
	{http.MethodGet, "/mcp"},
	{http.MethodPost, "/mcp"},
}

func TestAdminAPIRequiresToken(t *testing.T) {
	e := newAgentEnv(t)
	for _, r := range adminAPIRoutes {
		req, err := http.NewRequest(r.method, e.url+r.path, nil)
		require.NoError(t, err)
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		b, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		resp.Body.Close()
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, r.path)
		want := `{"error":"unauthorized","reason":"no_credentials"}`
		if r.path == "/mcp" {
			want = `{"error":"unauthorized"}`
		}
		require.JSONEq(t, want, string(b), r.path)
	}
}

// openWorkerIncident pushes a watched pm2 worker for agent id on host and
// three down results, and waits for its incident.
func (e *agentEnv) openWorkerIncident(t *testing.T, id, host string) string {
	t.Helper()
	worker := host + ":pm2:worker"
	key := e.enroll(t, id, host)
	e.push(t, key, pushReq(id, host, []agentproto.InventoryItem{pm2("worker")}))
	now := time.Now()
	e.push(t, key, pushReq(id, host, nil,
		down(worker, now.Add(-2*time.Second)), down(worker, now.Add(-time.Second)), down(worker, now)))
	require.Eventually(t, func() bool { _, ok := openIncidentMessage(t, e.st, worker); return ok }, waitFor, tick)
	return worker
}

func TestRetireResolveFailureRetriedByOrphanPass(t *testing.T) {
	e := newAgentEnv(t)
	ctx := context.Background()
	gone := e.openWorkerIncident(t, agentID(1), "web1")
	live := e.openWorkerIncident(t, agentID(2), "web2")

	_, err := e.st.Pool().Exec(ctx, `CREATE FUNCTION fail_resolve() RETURNS trigger LANGUAGE plpgsql AS
		$$ BEGIN RAISE EXCEPTION 'injected resolve failure'; END $$`)
	require.NoError(t, err)
	_, err = e.st.Pool().Exec(ctx, `CREATE TRIGGER fail_resolve BEFORE UPDATE ON incidents FOR EACH ROW
		WHEN (NEW.resolved_at IS NOT NULL) EXECUTE FUNCTION fail_resolve()`)
	require.NoError(t, err)

	code, body := admin(t, http.MethodDelete, e.url+"/api/v1/agents/"+agentID(1), "")
	require.Equal(t, http.StatusNoContent, code, body)
	_, open := openIncidentMessage(t, e.st, gone)
	require.True(t, open, "the resolve failed")

	_, err = e.st.Pool().Exec(ctx, `DROP TRIGGER fail_resolve ON incidents`)
	require.NoError(t, err)
	e.s.resolveOrphans(ctx, e.s.runtime(), time.Now())
	_, open = openIncidentMessage(t, e.st, gone)
	require.False(t, open, "the orphan pass resolved it")
	resolved := outboxEvents(t, e.st, gone, alert.EventResolved)
	require.Len(t, resolved, 1)
	require.Equal(t, "check removed from assignment", resolved[0].Message)
	_, open = openIncidentMessage(t, e.st, live)
	require.True(t, open, "a check live in the Registry is never an orphan")
}

func TestDecisionWithoutUserHeader(t *testing.T) {
	e := newAgentEnv(t)
	for _, hdr := range [][]string{nil, {"X-Forwarded-User", "  "}} {
		code, body := admin(t, http.MethodPost, e.url+"/api/v1/discovery/decisions",
			`{"kind":"systemd","identity":"nginx.service","action":"watch"}`, hdr...)
		require.Equal(t, http.StatusCreated, code, body)
		var d Decision
		require.NoError(t, json.Unmarshal([]byte(body), &d))
		require.Equal(t, "api", d.CreatedBy)
	}
	ds, err := e.st.ListDecisions(context.Background())
	require.NoError(t, err)
	require.Len(t, ds, 1)
	require.Equal(t, "api", ds[0].CreatedBy)
}

func TestDiscoveredHosts(t *testing.T) {
	e := newAgentEnv(t)
	nginx := agentproto.InventoryItem{Kind: "systemd", Identity: "nginx.service", Display: "nginx", State: "active",
		Description: "web server"}
	for i, host := range []string{"web2", "web1"} {
		key := e.enroll(t, agentID(i+1), host)
		e.push(t, key, pushReq(agentID(i+1), host, []agentproto.InventoryItem{nginx}))
	}
	var groups []DiscoveredGroup
	e.adminGet(t, "/api/v1/discovered", &groups)
	require.Len(t, groups, 1)
	g := groups[0]
	require.Equal(t, "web server", g.Description)
	require.Len(t, g.Hosts, 2)
	require.Equal(t, "web1", g.Hosts[0].DisplayHost, "sorted by display host")
	require.Equal(t, "web2", g.Hosts[1].DisplayHost)
	for _, h := range g.Hosts {
		require.NotEmpty(t, h.AgentID)
		require.Equal(t, "active", h.State)
	}
	require.Equal(t, map[string]int{"active": 2}, g.States)

	e.adminGet(t, "/api/v1/discovered?hosts_limit=1", &groups)
	require.Len(t, groups[0].Hosts, 1)
	require.Equal(t, []string{"web1"}, groups[0].Agents, "agents is bounded like hosts")
	require.Equal(t, 2, groups[0].Count)
	require.Equal(t, map[string]int{"active": 2}, groups[0].States)
	for _, q := range []string{"0", "501", "x"} {
		code, body := admin(t, http.MethodGet, e.url+"/api/v1/discovered?hosts_limit="+q, "")
		require.Equal(t, http.StatusBadRequest, code, q)
		require.JSONEq(t, `{"error":"invalid hosts_limit"}`, body, q)
	}
}

func TestDiscoveredHostsSortedByDisplayHost(t *testing.T) {
	e := newAgentEnv(t)
	// A database collation that ignores punctuation (as glibc's en_US does)
	// sorts "web1" before "web-2"; byte order does not.
	for _, q := range []string{
		`CREATE COLLATION ignore_punct (provider = icu, locale = 'und-u-ka-shifted')`,
		`ALTER TABLE agents ALTER COLUMN display_host TYPE text COLLATE ignore_punct`,
	} {
		_, err := e.st.Pool().Exec(context.Background(), q)
		require.NoError(t, err)
	}
	nginx := agentproto.InventoryItem{Kind: "systemd", Identity: "nginx.service", Display: "nginx", State: "active"}
	for i, host := range []string{"web1", "web-2", "web2"} {
		key := e.enroll(t, agentID(i+1), host)
		e.push(t, key, pushReq(agentID(i+1), host, []agentproto.InventoryItem{nginx}))
	}
	var groups []DiscoveredGroup
	e.adminGet(t, "/api/v1/discovered?hosts_limit=2", &groups)
	require.Len(t, groups, 1)
	require.Equal(t, 3, groups[0].Count)
	var hosts []string
	for _, h := range groups[0].Hosts {
		hosts = append(hosts, h.DisplayHost)
	}
	require.Equal(t, []string{"web-2", "web1"}, hosts)
}

func TestDecisionAcceptsDiskKind(t *testing.T) {
	e := newAgentEnv(t)
	code, body := admin(t, http.MethodPost, e.url+"/api/v1/discovery/decisions",
		`{"agent_id":"","kind":"disk","identity":"/boot/efi","action":"ignore"}`)
	require.Equal(t, http.StatusCreated, code, body)
	var d Decision
	require.NoError(t, json.Unmarshal([]byte(body), &d))
	require.Equal(t, "disk", d.Kind)
	require.Equal(t, "/boot/efi", d.Identity)

	code, body = admin(t, http.MethodPost, e.url+"/api/v1/discovery/decisions",
		`{"agent_id":"","kind":"docker","identity":"x","action":"ignore"}`)
	require.Equal(t, http.StatusBadRequest, code, body)
	require.JSONEq(t, `{"error":"invalid kind"}`, body)
}

// TestDecisionAcceptsContainerKinds: decisions take every discovery kind
// of the kinds registry, containers included, and refuse an agent check
// kind that is never discovered.
func TestDecisionAcceptsContainerKinds(t *testing.T) {
	e := newAgentEnv(t)
	for _, k := range [][2]string{{"container", "shop/web"}, {"container-runtime", "docker"}} {
		code, body := admin(t, http.MethodPost, e.url+"/api/v1/discovery/decisions",
			`{"agent_id":"","kind":"`+k[0]+`","identity":"`+k[1]+`","action":"ignore"}`)
		require.Equal(t, http.StatusCreated, code, body)
	}
	code, body := admin(t, http.MethodPost, e.url+"/api/v1/discovery/decisions",
		`{"agent_id":"","kind":"tcp","identity":"h:1","action":"ignore"}`)
	require.Equal(t, http.StatusBadRequest, code, body)
}

// TestAdminAgentsPaging: GET /api/v1/agents pages with limit and offset like
// GET /api/v1/checks, and answers every agent without them.
func TestAdminAgentsPaging(t *testing.T) {
	e := newAgentEnv(t)
	for i, host := range []string{"web1", "web2", "web3"} {
		e.enroll(t, agentID(i+1), host)
	}
	page := func(query string) (int, http.Header, string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, e.url+"/api/v1/agents"+query, nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+testToken)
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return resp.StatusCode, resp.Header, string(b)
	}
	hosts := func(body string) []string {
		t.Helper()
		var list []AgentView
		require.NoError(t, json.Unmarshal([]byte(body), &list), body)
		out := []string{}
		for _, a := range list {
			out = append(out, a.Hostname)
		}
		return out
	}

	for _, c := range []struct {
		query string
		want  []string
	}{
		{"", []string{"web1", "web2", "web3"}},
		{"?limit=2", []string{"web1", "web2"}},
		{"?limit=2&offset=2", []string{"web3"}},
		{"?offset=5", []string{}},
	} {
		code, h, body := page(c.query)
		require.Equal(t, http.StatusOK, code, c.query+": "+body)
		require.Equal(t, c.want, hosts(body), c.query)
		require.Equal(t, "3", h.Get("X-Total-Count"), c.query)
	}
	for _, c := range []struct{ query, want string }{
		{"?limit=0", `{"error":"invalid limit"}`},
		{"?limit=1001", `{"error":"invalid limit"}`},
		{"?limit=x", `{"error":"invalid limit"}`},
		{"?offset=-1", `{"error":"invalid offset"}`},
	} {
		code, _, body := page(c.query)
		require.Equal(t, http.StatusBadRequest, code, c.query)
		require.JSONEq(t, c.want, body, c.query)
	}
}

// postDecision POSTs body as user and requires a 201; it returns the decoded
// decision and the raw body.
func (e *agentEnv) postDecision(t *testing.T, body, user string) (Decision, string) {
	t.Helper()
	code, resp := admin(t, http.MethodPost, e.url+"/api/v1/discovery/decisions", body, "X-Forwarded-User", user)
	require.Equal(t, http.StatusCreated, code, resp)
	var d Decision
	require.NoError(t, json.Unmarshal([]byte(resp), &d))
	return d, resp
}

func checkNames(t *testing.T, e *agentEnv) []string {
	t.Helper()
	var list []CheckStatus
	e.adminGet(t, "/api/v1/checks", &list)
	names := []string{}
	for _, c := range list {
		names = append(names, c.Name)
	}
	return names
}

func TestDecisionScopeUpsert(t *testing.T) {
	e := newAgentEnv(t)
	e.enroll(t, agentID(1), "web1")
	scope := `"agent_id":"` + agentID(1) + `","kind":"systemd","identity":"nginx.service"`
	w, _ := e.postDecision(t, `{`+scope+`,"action":"watch"}`, "alice")
	i, _ := e.postDecision(t, `{`+scope+`,"action":"ignore"}`, "bob")
	require.Equal(t, w.ID, i.ID, "the same scope keeps the decision id")
	require.Equal(t, "ignore", i.Action)
	var ds []Decision
	e.adminGet(t, "/api/v1/discovery/decisions", &ds)
	require.Len(t, ds, 1)
	require.Equal(t, agentID(1), ds[0].AgentID)
	require.Equal(t, "ignore", ds[0].Action)
	require.Equal(t, "bob", ds[0].CreatedBy)
	g, _ := e.postDecision(t, `{"kind":"systemd","identity":"nginx.service","action":"ignore"}`, "bob")
	require.NotEqual(t, w.ID, g.ID, "a global decision is another scope")
}

func TestDeleteDecisionStatusAndGuard(t *testing.T) {
	e := newAgentEnv(t)
	code, body := admin(t, http.MethodDelete, e.url+"/api/v1/discovery/decisions/999999", "")
	require.Equal(t, http.StatusNotFound, code, body)
	require.JSONEq(t, `{"error":"decision not found"}`, body)

	d, _ := e.postDecision(t, `{"kind":"systemd","identity":"nginx.service","action":"ignore"}`, "alice")
	path := e.url + "/api/v1/discovery/decisions/" + strconv.FormatInt(d.ID, 10)
	code, body = admin(t, http.MethodDelete, path+"?action=watch", "")
	require.Equal(t, http.StatusConflict, code, body)
	require.JSONEq(t, `{"error":"decision changed since you opened it"}`, body)
	var ds []Decision
	e.adminGet(t, "/api/v1/discovery/decisions", &ds)
	require.Len(t, ds, 1, "the guarded delete left the row")
	code, body = admin(t, http.MethodDelete, path+"?action=bogus", "")
	require.Equal(t, http.StatusBadRequest, code, body)
	require.JSONEq(t, `{"error":"invalid action"}`, body)
	code, body = admin(t, http.MethodDelete, path+"?action=ignore", "")
	require.Equal(t, http.StatusNoContent, code, body)
	e.adminGet(t, "/api/v1/discovery/decisions", &ds)
	require.Empty(t, ds)
}

func TestClearServerWatches(t *testing.T) {
	e := newAgentEnv(t)
	for i, host := range []string{"web1", "web2"} {
		key := e.enroll(t, agentID(i+1), host)
		e.push(t, key, pushReq(agentID(i+1), host, []agentproto.InventoryItem{pm2("worker")}))
	}
	w, _ := e.postDecision(t, `{"agent_id":"`+agentID(2)+`","kind":"pm2","identity":"worker","action":"watch"}`, "alice")
	require.Contains(t, checkNames(t, e), "web1:pm2:worker")
	require.Contains(t, checkNames(t, e), "web2:pm2:worker")

	const clear = `{"agent_id":"","kind":"pm2","identity":"worker","action":"ignore","clear_server_watches":true}`
	g, body := e.postDecision(t, clear, "alice")
	var resp struct {
		Cleared []Decision `json:"cleared"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &resp))
	require.Len(t, resp.Cleared, 1)
	c := resp.Cleared[0]
	require.Equal(t, w.ID, c.ID)
	require.Equal(t, agentID(2), c.AgentID)
	require.Equal(t, "web2", c.DisplayHost)
	require.Equal(t, "watch", c.Action)

	var ds []Decision
	e.adminGet(t, "/api/v1/discovery/decisions", &ds)
	require.Len(t, ds, 1)
	require.Equal(t, g.ID, ds[0].ID)
	require.Equal(t, "", ds[0].AgentID)
	require.Equal(t, "ignore", ds[0].Action)

	names := checkNames(t, e)
	require.NotContains(t, names, "web1:pm2:worker")
	require.NotContains(t, names, "web2:pm2:worker")

	undec := auditRows(t, e.st, "discovery.undecide")
	require.Len(t, undec, 1)
	require.Equal(t, strconv.FormatInt(w.ID, 10), undec[0].Target)
	require.Equal(t, "alice", undec[0].Actor)
	require.JSONEq(t, `{"agent_id":"`+agentID(2)+`","kind":"pm2","identity":"worker","action":"watch","cleared_by":"`+
		strconv.FormatInt(g.ID, 10)+`"}`, string(undec[0].Detail))

	for _, bad := range []string{
		`{"agent_id":"` + agentID(1) + `","kind":"pm2","identity":"worker","action":"ignore","clear_server_watches":true}`,
		`{"agent_id":"","kind":"pm2","identity":"worker","action":"watch","clear_server_watches":true}`,
	} {
		code, body := admin(t, http.MethodPost, e.url+"/api/v1/discovery/decisions", bad)
		require.Equal(t, http.StatusBadRequest, code, body)
		require.JSONEq(t, `{"error":"clear_server_watches needs agent_id \"\" and action ignore"}`, body)
	}

	_, body = e.postDecision(t, clear, "alice")
	require.Contains(t, body, `"cleared":[]`)
	_, body = e.postDecision(t, `{"agent_id":"","kind":"pm2","identity":"worker","action":"ignore"}`, "alice")
	require.NotContains(t, body, `"cleared"`)
}

func TestDiscoveredIgnoredReasons(t *testing.T) {
	e := newAgentEnvExtra(t, "discovery:\n  rules:\n    - name: ign-tmp\n      action: ignore\n      kind: pm2\n      identity: [tmp-*]\n", nil)
	fluent := agentproto.InventoryItem{Kind: "systemd", Identity: "fluent-bit.service", Display: "fluent-bit", State: "active"}
	cron := agentproto.InventoryItem{Kind: "systemd", Identity: "cron.service", Display: "cron", State: "active"}
	gradle := agentproto.InventoryItem{Kind: "java", Identity: "GradleDaemon", Display: "GradleDaemon",
		State: agentproto.StateIgnoredBuiltin}
	k1 := e.enroll(t, agentID(1), "web1")
	k2 := e.enroll(t, agentID(2), "web2")
	e.postDecision(t, `{"kind":"systemd","identity":"fluent-bit.service","action":"ignore"}`, "alice")
	e.postDecision(t, `{"agent_id":"`+agentID(1)+`","kind":"pm2","identity":"api","action":"ignore"}`, "alice")
	e.postDecision(t, `{"kind":"systemd","identity":"gone.service","action":"ignore"}`, "alice")
	e.postDecision(t, `{"kind":"pm2","identity":"solo","action":"ignore"}`, "alice")
	e.postDecision(t, `{"agent_id":"`+agentID(1)+`","kind":"pm2","identity":"solo","action":"watch"}`, "alice")
	e.push(t, k1, pushReq(agentID(1), "web1", []agentproto.InventoryItem{
		pm2("tmp-1"), pm2("api"), pm2("solo"), fluent, cron, gradle}))
	e.push(t, k2, pushReq(agentID(2), "web2", []agentproto.InventoryItem{pm2("tmp-1"), fluent}))

	var groups []DiscoveredGroup
	e.adminGet(t, "/api/v1/discovered?status=ignored", &groups)
	keys := []string{}
	for _, g := range groups {
		keys = append(keys, g.Kind+" "+g.Identity)
	}
	require.Equal(t, []string{"java GradleDaemon", "pm2 api", "pm2 solo", "pm2 tmp-1",
		"systemd fluent-bit.service", "systemd gone.service"}, keys)

	gr := groups[0]
	require.Equal(t, 1, gr.Builtin)
	require.Empty(t, gr.Rules)
	require.Empty(t, gr.Decisions)

	api := groups[1]
	require.Equal(t, 1, api.Count)
	require.Len(t, api.Decisions, 1)
	require.Equal(t, agentID(1), api.Decisions[0].AgentID)
	require.Equal(t, "web1", api.Decisions[0].DisplayHost)
	require.Equal(t, "ignore", api.Decisions[0].Action)
	require.Zero(t, api.Builtin)

	solo := groups[2]
	require.Equal(t, 0, solo.Count)
	require.Empty(t, solo.Hosts)
	require.Len(t, solo.Decisions, 1, "the per-server watch is not listed")
	require.Equal(t, "", solo.Decisions[0].AgentID)
	require.Equal(t, "ignore", solo.Decisions[0].Action)

	tmp := groups[3]
	require.Equal(t, []DiscoveredRule{{Name: "ign-tmp", File: "config.yaml", Count: 2}}, tmp.Rules)
	require.Empty(t, tmp.Decisions)

	fl := groups[4]
	require.Equal(t, 2, fl.Count)
	require.Len(t, fl.Decisions, 1)
	require.Equal(t, "", fl.Decisions[0].AgentID)
	require.Equal(t, "", fl.Decisions[0].DisplayHost)

	gone := groups[5]
	require.Equal(t, 0, gone.Count)
	require.Empty(t, gone.Hosts)
	require.Equal(t, "gone.service", gone.Display)
	require.Equal(t, "ignored", gone.Status)
	require.Len(t, gone.Decisions, 1)

	code, body := admin(t, http.MethodGet, e.url+"/api/v1/discovered?status=ignored", "")
	require.Equal(t, http.StatusOK, code, body)
	require.Contains(t, body, `"hosts":[]`)
	require.Contains(t, body, `"agents":[]`)
	require.Contains(t, body, `"states":{}`)

	e.adminGet(t, "/api/v1/discovered?status=ignored&hosts_limit=1", &groups)
	require.Equal(t, "pm2 tmp-1", groups[3].Kind+" "+groups[3].Identity)
	require.Len(t, groups[3].Hosts, 1)
	require.Equal(t, 2, groups[3].Rules[0].Count, "rules are counted before hosts_limit")

	code, body = admin(t, http.MethodGet, e.url+"/api/v1/discovered?status=waiting", "")
	require.Equal(t, http.StatusOK, code, body)
	require.NoError(t, json.Unmarshal([]byte(body), &groups))
	require.Len(t, groups, 1)
	require.Equal(t, "systemd cron.service", groups[0].Kind+" "+groups[0].Identity)
	require.Contains(t, body, `"decisions":[]`)
	require.Contains(t, body, `"rules":[]`)
	require.Contains(t, body, `"builtin":0`)
}

func TestListDecisionsDisplayHost(t *testing.T) {
	e := newAgentEnv(t)
	e.enroll(t, agentID(1), "web1")
	e.enroll(t, agentID(2), "web2")
	p, _ := e.postDecision(t, `{"agent_id":"`+agentID(1)+`","kind":"pm2","identity":"api","action":"watch"}`, "alice")
	require.Equal(t, "web1", p.DisplayHost)
	require.False(t, p.AgentRetired)
	g, _ := e.postDecision(t, `{"kind":"pm2","identity":"api","action":"ignore"}`, "alice")
	require.Equal(t, "", g.DisplayHost)
	e.postDecision(t, `{"agent_id":"`+agentID(2)+`","kind":"pm2","identity":"api","action":"watch"}`, "alice")

	byAgent := func() map[string]Decision {
		var ds []Decision
		e.adminGet(t, "/api/v1/discovery/decisions", &ds)
		out := map[string]Decision{}
		for _, d := range ds {
			out[d.AgentID] = d
		}
		return out
	}
	m := byAgent()
	require.Len(t, m, 3)
	require.Equal(t, "web1", m[agentID(1)].DisplayHost)
	require.False(t, m[agentID(1)].AgentRetired)
	require.Equal(t, "", m[""].DisplayHost)
	require.False(t, m[""].AgentRetired)

	code, body := admin(t, http.MethodDelete, e.url+"/api/v1/agents/"+agentID(2), "")
	require.Equal(t, http.StatusNoContent, code, body)
	m = byAgent()
	require.Equal(t, "web2", m[agentID(2)].DisplayHost)
	require.True(t, m[agentID(2)].AgentRetired)

	code, body = admin(t, http.MethodGet, e.url+"/api/v1/discovery/decisions", "")
	require.Equal(t, http.StatusOK, code)
	require.Contains(t, body, `"agent_retired":false`)
}

func TestAgentsAPIShowsFacts(t *testing.T) {
	e := newAgentEnv(t)
	pushFacts(t, e)
	var views []AgentView
	e.adminGet(t, "/api/v1/agents", &views)
	require.Len(t, views, 1)
	require.Equal(t, "Ubuntu 24.04.1 LTS", views[0].Tags["os_name"])
	require.Equal(t, "web", views[0].Tags["role"])
}

func TestDecisionAcceptsHostKinds(t *testing.T) {
	e := newAgentEnv(t)
	key := e.enroll(t, agentID(1), "app-01")
	e.push(t, key, pushReq(agentID(1), "app-01", hostItems()))
	retired := func(name string) bool {
		var r bool
		require.NoError(t, e.st.Pool().QueryRow(context.Background(),
			`SELECT retired_at IS NOT NULL FROM checks WHERE name = $1`, name).Scan(&r))
		return r
	}
	require.False(t, retired("app-01:cpu"))
	code, body := admin(t, http.MethodPost, e.url+"/api/v1/discovery/decisions",
		`{"kind":"cpu","identity":"cpu","action":"ignore"}`)
	require.Equal(t, http.StatusCreated, code, body)
	require.Eventually(t, func() bool { return retired("app-01:cpu") }, waitFor, tick)
	require.False(t, retired("app-01:memory"))
	for _, k := range []string{"memory", "io"} {
		code, body := admin(t, http.MethodPost, e.url+"/api/v1/discovery/decisions",
			`{"agent_id":"`+agentID(1)+`","kind":"`+k+`","identity":"`+k+`","action":"ignore"}`)
		require.Equal(t, http.StatusCreated, code, body)
	}
}

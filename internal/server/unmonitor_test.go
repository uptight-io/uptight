package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/alert"
)

// liveCheck returns check name from GET /api/v1/checks (ok false: not live).
func (e *agentEnv) liveCheck(t *testing.T, name string) (CheckStatus, bool) {
	t.Helper()
	var list []CheckStatus
	e.adminGet(t, "/api/v1/checks", &list)
	for _, c := range list {
		if c.Name == name {
			return c, true
		}
	}
	return CheckStatus{}, false
}

// decide POSTs a discovery decision as user and requires a 201.
func (e *agentEnv) decide(t *testing.T, user, body string) Decision {
	t.Helper()
	d, _ := e.postDecision(t, body, user)
	return d
}

// waitingHosts is the display hosts of the waiting group kind/identity (nil:
// no such group).
func (e *agentEnv) waitingHosts(t *testing.T, kind, identity string) []string {
	t.Helper()
	var groups []DiscoveredGroup
	e.adminGet(t, "/api/v1/discovered", &groups)
	for _, g := range groups {
		if g.Kind == kind && g.Identity == identity {
			hosts := []string{}
			for _, h := range g.Hosts {
				hosts = append(hosts, h.DisplayHost)
			}
			return hosts
		}
	}
	return nil
}

// ignoredGroup is the ignored group kind/identity (ok false: none).
func (e *agentEnv) ignoredGroup(t *testing.T, kind, identity string) (DiscoveredGroup, bool) {
	t.Helper()
	var groups []DiscoveredGroup
	e.adminGet(t, "/api/v1/discovered?status=ignored", &groups)
	for _, g := range groups {
		if g.Kind == kind && g.Identity == identity {
			return g, true
		}
	}
	return DiscoveredGroup{}, false
}

// TestUnmonitorRoundTrip drives stop monitoring, watch again and un-ignore
// through the admin API with the real agents.Manager, store and engine.
func TestUnmonitorRoundTrip(t *testing.T) {
	e := newAgentEnv(t)
	const (
		nginx1  = "web1:systemd:nginx.service"
		nginx2  = "web2:systemd:nginx.service"
		worker1 = "web1:pm2:worker"
		worker2 = "web2:pm2:worker"
	)
	items := []agentproto.InventoryItem{pm2("worker"), systemdItem("nginx.service")}
	keys := map[string]string{}
	versions := map[string]string{}
	pushAs := func(n int, host string, results ...agentproto.ResultMsg) agentproto.PushResponse {
		t.Helper()
		req := pushReq(agentID(n), host, items, results...)
		req.AssignmentVersion = versions[host]
		resp := e.push(t, keys[host], req)
		versions[host] = resp.AssignmentVersion
		return resp
	}
	for i, host := range []string{"web1", "web2"} {
		keys[host] = e.enroll(t, agentID(i+1), host)
		pushAs(i+1, host)
	}
	openIncident := func(n int, host, name string) {
		t.Helper()
		now := time.Now()
		pushAs(n, host, down(name, now.Add(-2*time.Second)), down(name, now.Add(-time.Second)), down(name, now))
		require.Eventually(t, func() bool { _, ok := openIncidentMessage(t, e.st, name); return ok }, waitFor, tick,
			"incident on %s", name)
	}
	requireResolved := func(name string) {
		t.Helper()
		require.Eventually(t, func() bool { _, ok := openIncidentMessage(t, e.st, name); return !ok }, waitFor, tick,
			"incident on %s resolved", name)
		resolved := outboxEvents(t, e.st, name, alert.EventResolved)
		require.Len(t, resolved, 1, name)
		require.Equal(t, "check removed from assignment", resolved[0].Message, name)
	}
	nginxScope := `"agent_id":"` + agentID(1) + `","kind":"systemd","identity":"nginx.service"`

	// 1. Watch on one server.
	w := e.decide(t, "alice", `{`+nginxScope+`,"action":"watch"}`)
	n1, ok := e.liveCheck(t, nginx1)
	require.True(t, ok, "watched on web1")
	_, ok = e.liveCheck(t, nginx2)
	require.False(t, ok, "web2 still waits")
	require.Equal(t, []string{"web2"}, e.waitingHosts(t, "systemd", "nginx.service"))
	d, _ := e.discoveryOfCheck(t, nginx1)
	require.NotNil(t, d.Discovery)
	require.Equal(t, "decision", d.Discovery.Reason)
	require.Equal(t, "server", d.Discovery.DecisionScope)
	require.Equal(t, "alice", d.Discovery.DecidedBy)
	require.Equal(t, w.ID, d.Discovery.DecisionID)

	// 2. Incident.
	openIncident(1, "web1", nginx1)

	// 3. Stop monitoring on this server: the same decision becomes an ignore.
	before := versions["web1"]
	i := e.decide(t, "bob", `{`+nginxScope+`,"action":"ignore"}`)
	require.Equal(t, w.ID, i.ID, "the decision upserts on its scope")
	_, ok = e.liveCheck(t, nginx1)
	require.False(t, ok, "stopped on web1")
	requireResolved(nginx1)
	req := pushReq(agentID(1), "web1", items)
	req.AssignmentVersion = before
	resp := e.push(t, keys["web1"], req)
	require.NotNil(t, resp.Assignment, "a new assignment")
	require.NotContains(t, assignmentNames(resp.Assignment), nginx1)
	require.Contains(t, assignmentNames(resp.Assignment), worker1)
	versions["web1"] = resp.AssignmentVersion
	decided := auditRows(t, e.st, "discovery.decide")
	last := decided[len(decided)-1]
	require.Equal(t, "bob", last.Actor)
	require.Equal(t, strconv.FormatInt(w.ID, 10), last.Target)
	var detail map[string]string
	require.NoError(t, json.Unmarshal(last.Detail, &detail))
	require.Equal(t, "watch", detail["previous_action"])
	require.Equal(t, "ignore", detail["action"])

	// 4. It is in Ignored, not in Waiting.
	require.Equal(t, []string{"web2"}, e.waitingHosts(t, "systemd", "nginx.service"))
	g, ok := e.ignoredGroup(t, "systemd", "nginx.service")
	require.True(t, ok, "nginx is ignored")
	require.Len(t, g.Decisions, 1)
	require.Equal(t, w.ID, g.Decisions[0].ID)
	require.Equal(t, agentID(1), g.Decisions[0].AgentID)
	require.Equal(t, "web1", g.Decisions[0].DisplayHost)
	require.Equal(t, "ignore", g.Decisions[0].Action)

	// 5. Watch again: the same check row comes back.
	again := e.decide(t, "alice", `{`+nginxScope+`,"action":"watch"}`)
	require.Equal(t, w.ID, again.ID)
	n1again, ok := e.liveCheck(t, nginx1)
	require.True(t, ok, "watched again on web1")
	require.Equal(t, n1.ID, n1again.ID, "the same check row and history")
	resp = pushAs(1, "web1")
	require.NotNil(t, resp.Assignment)
	require.Contains(t, assignmentNames(resp.Assignment), nginx1)
	_, ok = e.ignoredGroup(t, "systemd", "nginx.service")
	require.False(t, ok, "nginx left Ignored")

	// 6. On all servers, with a per-server approval.
	pw := e.decide(t, "alice", `{"agent_id":"`+agentID(2)+`","kind":"pm2","identity":"worker","action":"watch"}`)
	w1, ok := e.liveCheck(t, worker1)
	require.True(t, ok)
	w2, ok := e.liveCheck(t, worker2)
	require.True(t, ok)
	d1, _ := e.discoveryOfCheck(t, worker1)
	require.Equal(t, "default", d1.Discovery.Reason)
	require.Equal(t, 2, d1.Discovery.WatchedOn, "the all-servers confirm counts both")
	d2, _ := e.discoveryOfCheck(t, worker2)
	require.Equal(t, "decision", d2.Discovery.Reason)
	require.Equal(t, pw.ID, d2.Discovery.DecisionID)
	openIncident(2, "web2", worker2)

	gi, body := e.postDecision(t,
		`{"agent_id":"","kind":"pm2","identity":"worker","action":"ignore","clear_server_watches":true}`, "bob")
	var cleared struct {
		Cleared []Decision `json:"cleared"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &cleared))
	require.Len(t, cleared.Cleared, 1)
	require.Equal(t, pw.ID, cleared.Cleared[0].ID)
	require.Equal(t, agentID(2), cleared.Cleared[0].AgentID)
	require.Equal(t, "watch", cleared.Cleared[0].Action)
	_, ok = e.liveCheck(t, worker1)
	require.False(t, ok, "stopped on web1")
	_, ok = e.liveCheck(t, worker2)
	require.False(t, ok, "stopped on web2 despite its own approval")
	requireResolved(worker2)
	ds, err := e.st.ListDecisions(context.Background())
	require.NoError(t, err)
	for _, x := range ds {
		if x.Kind == "pm2" && x.Identity == "worker" {
			require.Equal(t, "", x.AgentID, "no per-server worker decision is left")
		}
	}
	g, ok = e.ignoredGroup(t, "pm2", "worker")
	require.True(t, ok, "worker is ignored")
	require.Len(t, g.Decisions, 1)
	require.Equal(t, gi.ID, g.Decisions[0].ID)
	require.Equal(t, "", g.Decisions[0].AgentID)

	// 7. Watch again globally.
	gw := e.decide(t, "alice", `{"agent_id":"","kind":"pm2","identity":"worker","action":"watch"}`)
	require.Equal(t, gi.ID, gw.ID, "the global decision upserts")
	for name, prev := range map[string]CheckStatus{worker1: w1, worker2: w2} {
		c, ok := e.liveCheck(t, name)
		require.True(t, ok, name)
		require.Equal(t, prev.ID, c.ID, name)
		d, _ := e.discoveryOfCheck(t, name)
		require.Equal(t, "decision", d.Discovery.Reason, name)
		require.Equal(t, "all", d.Discovery.DecisionScope, name)
		require.Equal(t, gw.ID, d.Discovery.DecisionID, name)
	}

	// 8. Un-ignore: a systemd unit goes back to Waiting.
	ig := e.decide(t, "bob", `{`+nginxScope+`,"action":"ignore"}`)
	require.Equal(t, w.ID, ig.ID)
	del := e.url + "/api/v1/discovery/decisions/" + strconv.FormatInt(ig.ID, 10) + "?action=ignore"
	code, body := admin(t, http.MethodDelete, del, "", "X-Forwarded-User", "bob")
	require.Equal(t, http.StatusNoContent, code, body)
	require.Equal(t, []string{"web1", "web2"}, e.waitingHosts(t, "systemd", "nginx.service"))
	_, ok = e.ignoredGroup(t, "systemd", "nginx.service")
	require.False(t, ok)
	undec := auditRows(t, e.st, "discovery.undecide")
	lastUndec := undec[len(undec)-1]
	require.Equal(t, "bob", lastUndec.Actor)
	require.Equal(t, strconv.FormatInt(ig.ID, 10), lastUndec.Target)
	code, body = admin(t, http.MethodDelete, del, "")
	require.Equal(t, http.StatusNotFound, code, body)
}

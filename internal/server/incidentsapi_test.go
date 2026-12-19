package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/configsrc"
	"uptight.io/uptight/internal/edition"
	"uptight.io/uptight/internal/edition/editiontest"
	"uptight.io/uptight/internal/store"
	"uptight.io/uptight/internal/testutil"
)

// incEnv is a running server with http checks with a target per check.
type incEnv struct {
	*muteEnv
	targets map[string]*target
}

// newIncEnv starts a full server with one check per name, each against its own
// target, and the catch-all rule to the webhook "hook".
func newIncEnv(t *testing.T, names ...string) *incEnv {
	t.Helper()
	st := openStore(t, testutil.NewDB(t))
	rc := newReceiver(t)
	dir := t.TempDir()
	var checks []string
	targets := map[string]*target{}
	for _, n := range names {
		targets[n] = newTarget(t, http.StatusOK)
		checks = append(checks, checkYAML(n, targets[n].URL))
	}
	writeConfig(t, dir, configYAML(checks, rc.URL, catchAll))
	s := New(serverConfig(), st, configsrc.Dir{Path: dir})
	s.DispatchInterval = 50 * time.Millisecond
	s.SweepInterval = 100 * time.Millisecond
	startRun(t, s)
	require.Eventually(t, s.serving, waitFor, tick)
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)
	return &incEnv{&muteEnv{s: s, st: st, rc: rc, url: hs.URL}, targets}
}

func (e *incEnv) openFor(t *testing.T, name string) store.Incident {
	t.Helper()
	var inc store.Incident
	require.Eventually(t, func() bool {
		open, err := e.st.OpenIncidents(context.Background())
		require.NoError(t, err)
		var ok bool
		inc, ok = open[name]
		return ok
	}, waitFor, tick, "open incident of %s", name)
	return inc
}

func (e *incEnv) waitResolved(t *testing.T, name string) {
	t.Helper()
	require.Eventually(t, func() bool {
		open, err := e.st.OpenIncidents(context.Background())
		require.NoError(t, err)
		_, ok := open[name]
		return !ok
	}, waitFor, tick, "resolved incident of %s", name)
}

func (e *incEnv) fail(t *testing.T, name string) {
	t.Helper()
	e.targets[name].code.Store(http.StatusInternalServerError)
	e.openFor(t, name)
}

func (e *incEnv) recover(t *testing.T, name string) {
	t.Helper()
	e.targets[name].code.Store(http.StatusOK)
	e.waitResolved(t, name)
}

func (e *incEnv) list(t *testing.T, query string) IncidentList {
	t.Helper()
	code, body := admin(t, http.MethodGet, e.url+"/api/v1/incidents"+query, "")
	require.Equal(t, http.StatusOK, code, body)
	var l IncidentList
	require.NoError(t, json.Unmarshal([]byte(body), &l))
	return l
}

func TestIncidentsListDetailAndAck(t *testing.T) {
	e := newIncEnv(t, "site")
	e.fail(t, "site")

	l := e.list(t, "?state=open")
	require.Len(t, l.Items, 1)
	v := l.Items[0]
	require.Equal(t, "site", v.Check)
	require.Equal(t, "down", v.Level.String())
	require.Equal(t, "http", v.Type)
	require.Equal(t, "prod", v.Env)
	require.Equal(t, "critical", v.Severity)
	require.Empty(t, v.AckedBy)
	require.Nil(t, v.ResolvedAt)
	require.Nil(t, l.NextCursor)

	ackURL := fmt.Sprintf("%s/api/v1/incidents/%d/ack", e.url, v.ID)
	for _, who := range []string{"alice", "bob"} {
		code, body := admin(t, http.MethodPost, ackURL, "", "X-Forwarded-User", who)
		require.Equal(t, http.StatusOK, code, body)
		var acked IncidentView
		require.NoError(t, json.Unmarshal([]byte(body), &acked))
		require.Equal(t, "alice", acked.AckedBy, "the first acker is kept")
		require.NotNil(t, acked.AckedAt)
	}

	var detail struct {
		Incident IncidentView    `json:"incident"`
		Timeline []TimelineEntry `json:"timeline"`
	}
	require.Eventually(t, func() bool {
		code, body := admin(t, http.MethodGet, fmt.Sprintf("%s/api/v1/incidents/%d", e.url, v.ID), "")
		require.Equal(t, http.StatusOK, code, body)
		require.NoError(t, json.Unmarshal([]byte(body), &detail))
		for _, en := range detail.Timeline {
			if en.Kind == "notification" {
				return true
			}
		}
		return false
	}, waitFor, tick)
	require.Equal(t, "alice", detail.Incident.AckedBy)
	require.Equal(t, "opened", detail.Timeline[0].Kind)
	var sawAck, sawNotif bool
	for i, en := range detail.Timeline {
		if i > 0 {
			require.False(t, en.At.Before(detail.Timeline[i-1].At), "ordered by at")
		}
		switch en.Kind {
		case "acked":
			sawAck = true
			require.Equal(t, "alice", en.Actor)
		case "notification":
			sawNotif = true
			require.Equal(t, "hook", en.Channel)
			require.Equal(t, "opened", en.Event)
		}
	}
	require.True(t, sawAck)
	require.True(t, sawNotif)

	e.recover(t, "site")
	code, body := admin(t, http.MethodPost, ackURL, "", "X-Forwarded-User", "carol")
	require.Equal(t, http.StatusConflict, code)
	require.JSONEq(t, `{"error":"incident resolved"}`, body)
	code, body = admin(t, http.MethodPost, e.url+"/api/v1/incidents/999/ack", "")
	require.Equal(t, http.StatusNotFound, code)
	require.JSONEq(t, `{"error":"incident not found"}`, body)
	code, body = admin(t, http.MethodPost, e.url+"/api/v1/incidents/x/ack", "")
	require.Equal(t, http.StatusBadRequest, code)
	require.JSONEq(t, `{"error":"invalid id"}`, body)
	code, body = admin(t, http.MethodGet, e.url+"/api/v1/incidents/999", "")
	require.Equal(t, http.StatusNotFound, code)
	require.JSONEq(t, `{"error":"incident not found"}`, body)

	require.Len(t, auditRows(t, e.st, "incident.ack"), 1)
	require.Empty(t, e.list(t, "?state=all&env=nope").Items)
	require.Len(t, e.list(t, "?state=all&env=prod&severity=critical&check=site").Items, 1)
	require.Empty(t, e.list(t, "?state=open").Items)
	r := e.list(t, "?state=recent").Items
	require.Len(t, r, 1)
	require.NotNil(t, r[0].ResolvedAt)
	require.False(t, r[0].Held)
	require.Greater(t, r[0].DurationMS, int64(0))

	for query, want := range map[string]string{"?state=bogus": "invalid state", "?limit=0": "invalid limit",
		"?limit=501": "invalid limit", "?before_id=x": "invalid before_id"} {
		code, body := admin(t, http.MethodGet, e.url+"/api/v1/incidents"+query, "")
		require.Equal(t, http.StatusBadRequest, code, query)
		require.JSONEq(t, `{"error":"`+want+`"}`, body, query)
	}
}

func TestIncidentsCursor(t *testing.T) {
	e := newIncEnv(t, "site")
	for i := 0; i < 2; i++ {
		e.fail(t, "site")
		e.recover(t, "site")
	}
	e.fail(t, "site")

	l := e.list(t, "?state=all&limit=2")
	require.Len(t, l.Items, 2)
	require.NotNil(t, l.NextCursor)
	require.Equal(t, fmt.Sprint(l.Items[1].ID), *l.NextCursor)
	require.Greater(t, l.Items[0].ID, l.Items[1].ID)
	require.Equal(t, "newest", l.Sort)
	require.Zero(t, l.Offset)
	require.Equal(t, new(2), l.NextOffset, "the first page offers both the cursor and the offset")
	require.Nil(t, l.PrevOffset)
	l2 := e.list(t, "?state=all&limit=2&before_id="+url.QueryEscape(*l.NextCursor))
	require.Len(t, l2.Items, 1)
	require.Nil(t, l2.NextCursor)
	require.Less(t, l2.Items[0].ID, l.Items[1].ID)
	require.Nil(t, l2.NextOffset, "a cursor page has no offsets")
	require.Nil(t, l2.PrevOffset)

	// Offset pages newest too.
	l3 := e.list(t, "?state=all&limit=2&offset=2")
	require.Equal(t, []int64{l2.Items[0].ID}, incidentIDs(l3.Items))
	require.Nil(t, l3.NextOffset)
	require.Equal(t, new(0), l3.PrevOffset)
	require.Nil(t, l3.NextCursor)
	l4 := e.list(t, "?state=all&limit=1&offset=1")
	require.Equal(t, []int64{l.Items[1].ID}, incidentIDs(l4.Items))
	require.Equal(t, new(2), l4.NextOffset)
	require.Equal(t, new(0), l4.PrevOffset)
	require.NotNil(t, l4.NextCursor)

	// The other sorts page by offset only.
	old := e.list(t, "?state=all&sort=oldest&limit=2")
	require.Equal(t, "oldest", old.Sort)
	require.Equal(t, []int64{l2.Items[0].ID, l.Items[1].ID}, incidentIDs(old.Items))
	require.Nil(t, old.NextCursor)
	require.Equal(t, new(2), old.NextOffset)
	require.Equal(t, []int64{l.Items[0].ID}, incidentIDs(e.list(t, "?state=all&sort=oldest&limit=2&offset=2").Items))
}

func incidentIDs(items []IncidentView) []int64 {
	out := []int64{}
	for _, v := range items {
		out = append(out, v.ID)
	}
	return out
}

func TestIncidentsQueryValidation(t *testing.T) {
	e := newIncEnv(t, "site")
	for query, want := range map[string]string{
		"?state=bogus":                      "invalid state",
		"?sort=bogus":                       "invalid sort",
		"?sort=Level":                       "invalid sort",
		"?offset=-1":                        "invalid offset",
		"?offset=x":                         "invalid offset",
		"?offset=1000001":                   "invalid offset",
		"?limit=0":                          "invalid limit",
		"?before_id=0":                      "invalid before_id",
		"?before_id=5&sort=level":           "invalid before_id: the before_id cursor pages sort=newest only; use offset",
		"?before_id=5&offset=0":             "invalid offset: use before_id or offset, not both",
		"?host=" + strings.Repeat("a", 254): "invalid host",
	} {
		code, body := admin(t, http.MethodGet, e.url+"/api/v1/incidents"+query, "")
		require.Equal(t, http.StatusBadRequest, code, query)
		require.JSONEq(t, fmt.Sprintf(`{"error":%q}`, want), body, query)
	}
	for _, query := range []string{"?sort=newest&before_id=5", "?sort=value&offset=3", "?sort=duration&state=all",
		"?type=disk,cpu&host=web", "?host=" + strings.Repeat("a", 253)} {
		code, body := admin(t, http.MethodGet, e.url+"/api/v1/incidents"+query, "")
		require.Equal(t, http.StatusOK, code, query+": "+body)
	}
}

// TestIncidentsTypeHostAndValueSort opens incidents on app-01's disk, cpu
// and memory checks (agent checks with live measurements) and on the
// outside check site, then filters and sorts them.
func TestIncidentsTypeHostAndValueSort(t *testing.T) {
	e, key, items := newHostEnv(t)
	now := time.Now()
	disk := func(pct int) *check.DiskInfo {
		return &check.DiskInfo{Mount: "/var", FSType: "xfs", SizeBytes: 100, UsedBytes: uint64(pct),
			AvailBytes: uint64(100 - pct), UsedPct: pct}
	}
	e.push(t, key, pushReq(agentID(1), "app-01", items,
		agentproto.ResultMsg{Check: "app-01:disk:var", Status: check.StatusDown, Message: "/var 95% used",
			At: now.Add(-time.Second), Disk: disk(95)},
		agentproto.ResultMsg{Check: "app-01:disk:var", Status: check.StatusDown, Message: "/var 96% used",
			At: now, Disk: disk(96)},
		agentproto.ResultMsg{Check: "app-01:cpu", Status: check.StatusDown, Message: "cpu 97% busy",
			At: now.Add(-time.Second), Host: cpuHost(97)},
		agentproto.ResultMsg{Check: "app-01:cpu", Status: check.StatusDown, Message: "cpu 98% busy",
			At: now, Host: cpuHost(98)},
		agentproto.ResultMsg{Check: "app-01:memory", Status: check.StatusWarning, Message: "memory 90% used",
			At: now.Add(-time.Second), Host: memHost(90)},
		agentproto.ResultMsg{Check: "app-01:memory", Status: check.StatusWarning, Message: "memory 91% used",
			At: now, Host: memHost(91)}))
	ie := &incEnv{muteEnv: &muteEnv{s: e.s, st: e.st, url: e.url}}
	for _, name := range []string{"app-01:disk:var", "app-01:cpu", "app-01:memory", "site"} {
		ie.openFor(t, name)
	}
	checks := func(items []IncidentView) []string {
		out := []string{}
		for _, v := range items {
			out = append(out, v.Check)
		}
		return out
	}

	l := ie.list(t, "?sort=value")
	require.Equal(t, "value", l.Sort)
	require.Equal(t, []string{"app-01:cpu", "app-01:disk:var", "app-01:memory", "site"}, checks(l.Items),
		"highest live value first; the http incident has none and follows")
	values := map[string]*int{}
	hosts := map[string]string{}
	for _, v := range l.Items {
		values[v.Check], hosts[v.Check] = v.Value, v.Host
	}
	require.Equal(t, map[string]*int{"app-01:cpu": new(98), "app-01:disk:var": new(96), "app-01:memory": new(91),
		"site": nil}, values)
	require.Equal(t, map[string]string{"app-01:cpu": "app-01", "app-01:disk:var": "app-01", "app-01:memory": "app-01",
		"site": ""}, hosts)

	// Offset pages cross from the ranked incidents to the rest.
	p1 := ie.list(t, "?sort=value&limit=2")
	require.Equal(t, []string{"app-01:cpu", "app-01:disk:var"}, checks(p1.Items))
	require.Equal(t, new(2), p1.NextOffset)
	require.Nil(t, p1.PrevOffset)
	require.Nil(t, p1.NextCursor, "only newest has a cursor")
	p2 := ie.list(t, "?sort=value&limit=2&offset=2")
	require.Equal(t, []string{"app-01:memory", "site"}, checks(p2.Items))
	require.Nil(t, p2.NextOffset)
	require.Equal(t, new(0), p2.PrevOffset)
	require.Equal(t, []string{"app-01:disk:var", "app-01:memory"}, checks(ie.list(t, "?sort=value&limit=2&offset=1").Items))
	require.Equal(t, []string{"site"}, checks(ie.list(t, "?sort=value&offset=3").Items))
	require.Empty(t, ie.list(t, "?sort=value&offset=4").Items)

	// type narrows the ranked incidents and the rest alike.
	require.Equal(t, []string{"app-01:disk:var", "site"}, checks(ie.list(t, "?sort=value&type=http,disk").Items))
	require.Equal(t, []string{"site"}, checks(ie.list(t, "?sort=value&type=http").Items))
	require.Equal(t, []string{"app-01:cpu"}, checks(ie.list(t, "?type=cpu").Items))

	// host is a case-insensitive prefix of the agent's display host.
	require.ElementsMatch(t, []string{"app-01:cpu", "app-01:disk:var", "app-01:memory"},
		checks(ie.list(t, "?host=APP-0").Items))
	require.Empty(t, ie.list(t, "?host=pp-01").Items)

	// level: down (critical) before warning.
	lv := checks(ie.list(t, "?sort=level&host=app").Items)
	require.Len(t, lv, 3)
	require.Equal(t, "app-01:memory", lv[2])
	// duration: longest open first.
	dur := ie.list(t, "?sort=duration").Items
	require.Len(t, dur, 4)
	for i := 1; i < len(dur); i++ {
		require.GreaterOrEqual(t, dur[i-1].DurationMS, dur[i].DurationMS)
	}

	// The server page's incidents carry the value too.
	var detail ServerDetail
	e.adminGet(t, "/api/v1/servers/"+agentID(1), &detail)
	got := map[string]*int{}
	for _, v := range detail.Incidents {
		got[v.Check] = v.Value
	}
	require.Equal(t, map[string]*int{"app-01:cpu": new(98), "app-01:disk:var": new(96), "app-01:memory": new(91)}, got)

	// by_type on the summary and the dashboard.
	want := []TypeProblems{{Type: "cpu", Title: "CPU", Down: 1}, {Type: "disk", Title: "Disk", Down: 1},
		{Type: "http", Title: "HTTP", Down: 1}, {Type: "memory", Title: "Memory", Warning: 1}}
	var sum SummaryView
	e.adminGet(t, "/api/v1/summary", &sum)
	require.Equal(t, want, sum.ByType)
	var dash DashboardView
	e.adminGet(t, "/api/v1/dashboard?type=pm2&status=up", &dash)
	require.Equal(t, want, dash.ByType, "by_type ignores the filters")
}

func TestCheckIncidentsList(t *testing.T) {
	e := newIncEnv(t, "site", "other")
	e.fail(t, "site")
	e.recover(t, "site")
	e.fail(t, "other")
	e.recover(t, "other")
	e.fail(t, "site")

	get := func(path string) listResponse[IncidentView] {
		code, body := admin(t, http.MethodGet, e.url+path, "")
		require.Equal(t, http.StatusOK, code, body)
		var l listResponse[IncidentView]
		require.NoError(t, json.Unmarshal([]byte(body), &l))
		return l
	}
	l := get("/api/v1/checks/site/incidents")
	require.Len(t, l.Items, 2)
	for _, v := range l.Items {
		require.Equal(t, "site", v.Check)
	}
	require.Greater(t, l.Items[0].ID, l.Items[1].ID)

	p1 := get("/api/v1/checks/site/incidents?limit=1")
	require.Len(t, p1.Items, 1)
	require.NotNil(t, p1.NextCursor)
	p2 := get("/api/v1/checks/site/incidents?limit=1&before_id=" + *p1.NextCursor)
	require.Len(t, p2.Items, 1)
	require.Equal(t, l.Items[1].ID, p2.Items[0].ID)
	require.Nil(t, p2.NextCursor)

	code, body := admin(t, http.MethodGet, e.url+"/api/v1/checks/nope/incidents", "")
	require.Equal(t, http.StatusNotFound, code)
	require.JSONEq(t, `{"error":"check not found"}`, body)
	code, _ = admin(t, http.MethodGet, e.url+"/api/v1/checks/a%2Fb/incidents", "")
	require.Equal(t, http.StatusNotFound, code)
}

func TestIncidentHeldAndMutedFlags(t *testing.T) {
	m := newMuteEnv(t, catchAll, nil)
	m.holdSite(t, "1h")
	code, body := admin(t, http.MethodGet, m.url+"/api/v1/incidents?state=open", "")
	require.Equal(t, http.StatusOK, code, body)
	var l IncidentList
	require.NoError(t, json.Unmarshal([]byte(body), &l))
	require.Len(t, l.Items, 1)
	require.True(t, l.Items[0].Held)
	require.True(t, l.Items[0].Muted)
}

func TestAuditListFilters(t *testing.T) {
	editiontest.With(t, edition.AuditLog)
	e := newAgentEnv(t)
	e.enroll(t, agentID(1), "web1")
	code, body := admin(t, http.MethodPost, e.url+"/api/v1/agents/"+agentID(1)+"/revoke", "", "X-Forwarded-User", "alice")
	require.Equal(t, http.StatusNoContent, code, body)
	code, body = admin(t, http.MethodPost, e.url+"/api/v1/discovery/decisions",
		`{"kind":"systemd","identity":"nginx.service","action":"watch"}`, "X-Forwarded-User", "alice")
	require.Equal(t, http.StatusCreated, code, body)

	var l listResponse[AuditView]
	e.adminGet(t, "/api/v1/audit?target_kind=agent", &l)
	require.Len(t, l.Items, 1)
	require.Equal(t, "agent.revoke", l.Items[0].Action)
	require.Equal(t, "alice", l.Items[0].Actor)
	require.Equal(t, "agent", l.Items[0].TargetKind)
	require.Equal(t, agentID(1), l.Items[0].Target)
	require.Nil(t, l.NextCursor)

	e.adminGet(t, "/api/v1/audit?target_kind=decision", &l)
	require.Len(t, l.Items, 1)
	require.Equal(t, "discovery.decide", l.Items[0].Action)
	require.JSONEq(t, `{"agent_id":"","kind":"systemd","identity":"nginx.service","action":"watch","previous_action":""}`,
		string(l.Items[0].Detail))

	e.adminGet(t, "/api/v1/audit?limit=1", &l)
	require.Len(t, l.Items, 1)
	require.NotNil(t, l.NextCursor)
	require.Equal(t, "discovery.decide", l.Items[0].Action, "newest first")
	var l2 listResponse[AuditView]
	e.adminGet(t, "/api/v1/audit?limit=1&before_id="+*l.NextCursor, &l2)
	require.Len(t, l2.Items, 1)
	require.Equal(t, "agent.revoke", l2.Items[0].Action)

	e.adminGet(t, "/api/v1/audit?target_kind=agent&target="+agentID(2), &l)
	require.Empty(t, l.Items)
	code, _ = admin(t, http.MethodGet, e.url+"/api/v1/audit?limit=0", "")
	require.Equal(t, http.StatusBadRequest, code)
}

func TestAgentActionsAudited(t *testing.T) {
	e := newAgentEnv(t)
	e.enroll(t, agentID(1), "web1")
	for _, a := range []string{"POST /revoke", "POST /reset-key", "DELETE "} {
		var method, suffix string
		fmt.Sscanf(a, "%s %s", &method, &suffix)
		code, body := admin(t, method, e.url+"/api/v1/agents/"+agentID(1)+suffix, "", "X-Forwarded-User", "alice")
		require.Equal(t, http.StatusNoContent, code, a+body)
	}
	for _, action := range []string{"agent.revoke", "agent.reset_key", "agent.retire"} {
		rows := auditRows(t, e.st, action)
		require.Len(t, rows, 1, action)
		require.Equal(t, "alice", rows[0].Actor)
		require.Equal(t, "agent", rows[0].TargetKind)
		require.Equal(t, agentID(1), rows[0].Target)
		require.JSONEq(t, `{}`, string(rows[0].Detail))
	}
	code, _ := admin(t, http.MethodDelete, e.url+"/api/v1/agents/"+agentID(1), "", "X-Forwarded-User", "alice")
	require.Equal(t, http.StatusNotFound, code)
	all, err := e.st.ListAudit(context.Background(), store.AuditFilter{TargetKind: "agent", Limit: 100})
	require.NoError(t, err)
	require.Len(t, all, 3, "a 404 is not audited")
}

func TestDecisionUndecideAudited(t *testing.T) {
	e := newAgentEnv(t)
	decide := func(body, user string) Decision {
		t.Helper()
		code, resp := admin(t, http.MethodPost, e.url+"/api/v1/discovery/decisions", body, "X-Forwarded-User", user)
		require.Equal(t, http.StatusCreated, code, resp)
		var d Decision
		require.NoError(t, json.Unmarshal([]byte(resp), &d))
		return d
	}
	del := func(id int64, query, user string) (int, string) {
		t.Helper()
		return admin(t, http.MethodDelete, fmt.Sprintf("%s/api/v1/discovery/decisions/%d%s", e.url, id, query), "",
			"X-Forwarded-User", user)
	}

	d := decide(`{"kind":"systemd","identity":"nginx.service","action":"ignore"}`, "alice")
	d2 := decide(`{"kind":"systemd","identity":"nginx.service","action":"watch"}`, "alice")
	require.Equal(t, d.ID, d2.ID, "the same scope upserts")
	code, body := del(d.ID, "", "bob")
	require.Equal(t, http.StatusNoContent, code, body)
	code, body = del(d.ID, "", "bob")
	require.Equal(t, http.StatusNotFound, code, body)
	ee := decide(`{"kind":"systemd","identity":"other.service","action":"ignore"}`, "alice")
	code, body = del(ee.ID, "?action=watch", "bob")
	require.Equal(t, http.StatusConflict, code, body)

	dec := auditRows(t, e.st, "discovery.decide")
	require.Len(t, dec, 3)
	for _, r := range dec[:2] {
		require.Equal(t, fmt.Sprint(d.ID), r.Target)
		require.Equal(t, "decision", r.TargetKind)
		require.Equal(t, "alice", r.Actor)
	}
	require.JSONEq(t, `{"agent_id":"","kind":"systemd","identity":"nginx.service","action":"ignore","previous_action":""}`,
		string(dec[0].Detail))
	require.JSONEq(t, `{"agent_id":"","kind":"systemd","identity":"nginx.service","action":"watch","previous_action":"ignore"}`,
		string(dec[1].Detail))
	require.Equal(t, fmt.Sprint(ee.ID), dec[2].Target)
	undec := auditRows(t, e.st, "discovery.undecide")
	require.Len(t, undec, 1, "one delete, one row; neither the 404 nor the 409 is audited")
	require.Equal(t, "bob", undec[0].Actor)
	require.Equal(t, "decision", undec[0].TargetKind)
	require.Equal(t, fmt.Sprint(d.ID), undec[0].Target)
	require.JSONEq(t, `{"agent_id":"","kind":"systemd","identity":"nginx.service","action":"watch"}`,
		string(undec[0].Detail))
}

func TestIncidentViewChannelsNeverNull(t *testing.T) {
	s := New(serverConfig(), openStore(t, testutil.NewDB(t)), configsrc.Dir{Path: t.TempDir()})
	views := s.incidentViews([]store.IncidentSummary{{Incident: store.Incident{ID: 1, Check: "site",
		OpenedAt: time.Now()}}}, time.Now())
	b, err := json.Marshal(views[0])
	require.NoError(t, err)
	require.Contains(t, string(b), `"channels":[]`)
}

// An outbox row stored before the channel's literal URL was scrubbed (an
// earlier version) must not show it in the timeline or channel health.
func TestDeliveryErrorsScrubbedAtRead(t *testing.T) {
	e := newIncEnv(t, "site")
	e.fail(t, "site")
	inc := e.openFor(t, "site")
	require.Eventually(t, func() bool {
		ds, err := e.st.IncidentDeliveries(context.Background(), inc.ID)
		require.NoError(t, err)
		return len(ds) > 0 && ds[0].Status == "sent"
	}, waitFor, tick)
	leak := `webhook hook: Post "` + e.rc.URL + `": dial tcp: i/o timeout`
	_, err := e.st.Pool().Exec(context.Background(), `UPDATE outbox SET last_error = $1 WHERE incident_id = $2`, leak, inc.ID)
	require.NoError(t, err)

	code, body := admin(t, http.MethodGet, fmt.Sprintf("%s/api/v1/incidents/%d", e.url, inc.ID), "")
	require.Equal(t, http.StatusOK, code, body)
	require.NotContains(t, body, e.rc.URL)
	require.Contains(t, body, `webhook hook: Post \"[redacted]\": dial tcp: i/o timeout`)

	code, body = admin(t, http.MethodGet, e.url+"/api/v1/config/channels/hook", "")
	require.Equal(t, http.StatusOK, code, body)
	require.NotContains(t, body, e.rc.URL)
	require.Contains(t, body, `[redacted]\": dial tcp`)
}

func TestIncidentViewGroup(t *testing.T) {
	e := newIncEnv(t, "site", "other")
	e.fail(t, "site")
	e.fail(t, "other")
	inc := e.openFor(t, "site")
	ctx := context.Background()
	var gid int64
	require.NoError(t, e.st.Pool().QueryRow(ctx, `INSERT INTO alert_groups (kind, check_type, tag_key, tag_value, level,
		channels, opened_at, last_member_at) VALUES ('storm', 'http', 'dc', 'east', 3, '{hook}', now(), now()) RETURNING id`).Scan(&gid))
	_, err := e.st.Pool().Exec(ctx, `UPDATE incidents SET group_id = $1 WHERE id = $2`, gid, inc.ID)
	require.NoError(t, err)

	code, body := admin(t, http.MethodGet, fmt.Sprintf("%s/api/v1/incidents/%d", e.url, inc.ID), "")
	require.Equal(t, http.StatusOK, code, body)
	var got struct {
		Incident IncidentView `json:"incident"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &got))
	require.NotNil(t, got.Incident.Group)
	require.Equal(t, gid, got.Incident.Group.ID)
	require.Equal(t, "storm", got.Incident.Group.Kind)
	require.Equal(t, "dc", got.Incident.Group.Key)
	require.Equal(t, "east", got.Incident.Group.Value)

	other := e.openFor(t, "other")
	code, body = admin(t, http.MethodGet, fmt.Sprintf("%s/api/v1/incidents/%d", e.url, other.ID), "")
	require.Equal(t, http.StatusOK, code, body)
	require.Contains(t, body, `"group":null`)

	var sgid int64
	require.NoError(t, e.st.Pool().QueryRow(ctx, `INSERT INTO alert_groups
		(kind, service_name, service_display, service_status, service_total, level, channels, opened_at, last_member_at, announced)
		VALUES ('service', 'portal', 'Customer Portal', 'down', 2, 2, '{hook}', now(), now(), true) RETURNING id`).Scan(&sgid))
	_, err = e.st.Pool().Exec(ctx, `UPDATE incidents SET group_id = $1 WHERE id = $2`, sgid, other.ID)
	require.NoError(t, err)
	code, body = admin(t, http.MethodGet, fmt.Sprintf("%s/api/v1/incidents/%d", e.url, other.ID), "")
	require.Equal(t, http.StatusOK, code, body)
	require.NoError(t, json.Unmarshal([]byte(body), &got))
	require.NotNil(t, got.Incident.Group)
	require.Equal(t, sgid, got.Incident.Group.ID)
	require.Equal(t, "service", got.Incident.Group.Kind)
	require.Equal(t, "portal", got.Incident.Group.Service)
	require.Equal(t, "Customer Portal", got.Incident.Group.Display)
}

func TestIncidentLevelLabel(t *testing.T) {
	st, hs, _ := historyServer(t, store.CheckRow{Name: "app-01:disk:var", Type: "disk"}, store.CheckRow{Name: "site", Type: "http"})
	ctx := context.Background()
	now := time.Now().UTC()
	open := func(name string) int64 {
		t.Helper()
		var id int64
		require.NoError(t, st.Pool().QueryRow(ctx, `INSERT INTO incidents (check_name, level, opened_at, resolved_at, acked_at, acked_by, message, channels, last_notified_at)
			VALUES ($1, $2, $3, NULL, NULL, NULL, 'm', '{}', $3) RETURNING id`, name, int16(check.StatusDown), now.Add(-10*time.Minute)).Scan(&id))
		return id
	}
	diskID, siteID := open("app-01:disk:var"), open("site")
	for i, lv := range []struct {
		kind  string
		level check.Status
	}{{"opened", check.StatusWarning}, {"escalated", check.StatusDown}} {
		_, err := st.Pool().Exec(ctx, `INSERT INTO incident_events (incident_id, at, kind, level) VALUES ($1, $2, $3, $4)`,
			diskID, now.Add(time.Duration(i-10)*time.Minute), lv.kind, int16(lv.level))
		require.NoError(t, err)
	}

	code, body := get(t, hs.URL+"/api/v1/incidents", testToken)
	require.Equal(t, http.StatusOK, code, body)
	var l IncidentList
	require.NoError(t, json.Unmarshal([]byte(body), &l))
	byCheck := map[string]IncidentView{}
	for _, v := range l.Items {
		byCheck[v.Check] = v
	}
	require.Equal(t, check.StatusDown, byCheck["app-01:disk:var"].Level)
	require.Equal(t, "critical", byCheck["app-01:disk:var"].LevelLabel)
	require.Equal(t, check.StatusDown, byCheck["site"].Level)
	require.Equal(t, "down", byCheck["site"].LevelLabel)
	require.Contains(t, body, `"level":"down","level_label":"critical"`)

	var d struct {
		Incident IncidentView      `json:"incident"`
		Timeline []json.RawMessage `json:"timeline"`
	}
	code, body = get(t, hs.URL+fmt.Sprintf("/api/v1/incidents/%d", diskID), testToken)
	require.Equal(t, http.StatusOK, code, body)
	require.NoError(t, json.Unmarshal([]byte(body), &d))
	require.Equal(t, "critical", d.Incident.LevelLabel)
	labels := map[string]string{}
	for _, raw := range d.Timeline {
		var e struct {
			Kind       string  `json:"kind"`
			LevelLabel *string `json:"level_label"`
		}
		require.NoError(t, json.Unmarshal(raw, &e))
		if e.Kind == "notification" {
			require.Nil(t, e.LevelLabel, string(raw))
			continue
		}
		require.NotNil(t, e.LevelLabel, string(raw))
		labels[e.Kind] = *e.LevelLabel
	}
	require.Equal(t, map[string]string{"opened": "warning", "escalated": "critical"}, labels)

	code, body = get(t, hs.URL+fmt.Sprintf("/api/v1/incidents/%d", siteID), testToken)
	require.Equal(t, http.StatusOK, code, body)
	require.NoError(t, json.Unmarshal([]byte(body), &d))
	require.Equal(t, "down", d.Incident.LevelLabel)

	code, body = get(t, hs.URL+"/api/v1/checks/app-01%3Adisk%3Avar/incidents", testToken)
	require.Equal(t, http.StatusOK, code, body)
	l = IncidentList{}
	require.NoError(t, json.Unmarshal([]byte(body), &l))
	require.Len(t, l.Items, 1)
	require.Equal(t, "critical", l.Items[0].LevelLabel)
}

func TestTimelineLevelLabels(t *testing.T) {
	at := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	got := timeline("memory", []store.IncidentEvent{
		{At: at, Kind: "opened", Level: check.StatusWarning},
		{At: at.Add(time.Minute), Kind: "escalated", Level: check.StatusDown},
		{At: at.Add(2 * time.Minute), Kind: "acked", Actor: "alice"},
	}, []store.Delivery{{CreatedAt: at.Add(time.Minute), Channel: "hook", Event: "escalated", Status: "sent"}})
	require.Len(t, got, 4)
	require.Equal(t, []string{"warning", "critical", "", ""},
		[]string{got[0].LevelLabel, got[1].LevelLabel, got[2].LevelLabel, got[3].LevelLabel})
	require.Equal(t, "notification", got[2].Kind)
	b, err := json.Marshal(got[2])
	require.NoError(t, err)
	require.NotContains(t, string(b), "level_label")
	b, err = json.Marshal(got[3])
	require.NoError(t, err)
	require.NotContains(t, string(b), "level")
	require.Equal(t, "down", timeline("http", []store.IncidentEvent{{At: at, Kind: "escalated", Level: check.StatusDown}}, nil)[0].LevelLabel)
}

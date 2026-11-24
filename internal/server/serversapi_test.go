package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/agents"
	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/store"
)

var serversNow = time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)

// srvRow is a live check row of agent (or a config row with agent ""); its
// host is the name up to the first colon.
func srvRow(name, typ, agent string, st check.Status) CheckStatus {
	host, _, _ := strings.Cut(name, ":")
	if agent == "" {
		host = ""
	}
	return CheckStatus{Name: name, Type: typ, Status: st, AgentID: agent, Host: host, Tags: map[string]string{},
		Services: []string{}, Owner: "agent", Source: "discovered"}
}

// srvHost is an agent server host with display host name, seen ago before
// serversNow (never when ago < 0).
func srvHost(id, name string, ago time.Duration, facts map[string]string) serverHost {
	var seen *time.Time
	if ago >= 0 {
		t := serversNow.Add(-ago)
		seen = &t
	}
	tags := map[string]string{"host": name, "agent": id}
	for k, v := range facts {
		tags[k] = v
	}
	return serverHost{key: "agent:" + id, row: ServerRow{ID: id, Source: serverSourceAgent, DisplayHost: name,
		Hostname: name + ".internal", LastSeenAt: seen, Facts: factsOf(tags), Tags: tags,
		Agent: &ServerAgent{ID: id, Version: "0.9.2"}}}
}

func serverNames(rows []ServerRow) []string {
	out := []string{}
	for _, r := range rows {
		out = append(out, r.DisplayHost)
	}
	return out
}

func TestParseServersQuery(t *testing.T) {
	q, err := parseServersQuery(url.Values{})
	require.NoError(t, err)
	require.Equal(t, ServersQuery{Sort: "problems", Page: 1, PerPage: serversPerPage}, q)

	q, err = parseServersQuery(url.Values{"sort": {"last_seen"}, "status": {"down, warning"}, "q": {"  web "},
		"page": {"3"}, "per_page": {"200"}})
	require.NoError(t, err)
	require.Equal(t, ServersQuery{Sort: "last_seen", Statuses: []string{"down", "warning"}, Q: "web", Page: 3, PerPage: 200}, q)

	for _, c := range []struct {
		v    url.Values
		want error
	}{
		{url.Values{"sort": {"change"}}, errInvalidSort},
		{url.Values{"status": {"broken"}}, errInvalidStatus},
		{url.Values{"status": {"critical"}}, errCriticalStatus},
		{url.Values{"page": {"0"}}, errInvalidPage},
		{url.Values{"page": {"x"}}, errInvalidPage},
		{url.Values{"per_page": {"201"}}, errInvalidPerPage},
	} {
		_, err := parseServersQuery(c.v)
		require.ErrorIs(t, err, c.want, c.v.Encode())
	}
}

func TestHandleServersBadQuery(t *testing.T) {
	// The query is parsed before the agents are read, so a bare Server
	// answers it.
	rec := httptest.NewRecorder()
	(&Server{}).handleServers(rec, httptest.NewRequest(http.MethodGet, "/api/v1/servers?sort=nope", nil))
	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.JSONEq(t, `{"error":"invalid sort"}`, rec.Body.String())
}

func TestAgentServerHosts(t *testing.T) {
	seen, revoked := serversNow.Add(-time.Minute), serversNow.Add(-time.Hour)
	list := []agents.AgentStatus{
		{Agent: store.Agent{ID: "a1", Hostname: "web1.internal", DisplayHost: "web1", Version: "0.9.2",
			EnrolledAt: serversNow.Add(-48 * time.Hour), LastSeenAt: &seen}},
		{Agent: store.Agent{ID: "a2", Hostname: "db1", DisplayHost: "db1", Version: "0.8.0", RevokedAt: &revoked}, Silent: true},
	}
	tags := map[string]map[string]string{
		"a1": {"host": "web1", "agent": "a1", "os": "ubuntu", "kernel": "6.8.0", "ip": "10.0.0.5", "role": "web"},
	}
	vulns := map[string]*AgentVulnCounts{"a1": {Actionable: 2, Total: 9}}
	hosts := agentServerHosts(list, func(a store.Agent) map[string]string { return tags[a.ID] },
		func(id string) *AgentVulnCounts { return vulns[id] })
	require.Len(t, hosts, 2)

	h := hosts[0]
	require.Equal(t, "agent:a1", h.key)
	require.Equal(t, "a1", h.row.ID)
	require.Equal(t, "agent", h.row.Source)
	require.Equal(t, "web1", h.row.DisplayHost)
	require.Equal(t, "web1.internal", h.row.Hostname)
	require.Equal(t, &seen, h.row.LastSeenAt)
	require.Equal(t, map[string]string{"os": "ubuntu", "kernel": "6.8.0", "ip": "10.0.0.5"}, h.row.Facts)
	require.Equal(t, "web", h.row.Tags["role"])
	require.Equal(t, &ServerAgent{ID: "a1", Version: "0.9.2", EnrolledAt: serversNow.Add(-48 * time.Hour)}, h.row.Agent)
	require.Equal(t, &AgentVulnCounts{Actionable: 2, Total: 9}, h.row.Vulnerabilities)

	// No tags yet, revoked and silent; no vulnerability counts.
	h = hosts[1]
	require.True(t, h.row.Silent)
	require.True(t, h.row.Agent.Revoked)
	require.NotNil(t, h.row.Facts)
	require.NotNil(t, h.row.Tags)
	require.Empty(t, h.row.Facts)
	require.Nil(t, h.row.Vulnerabilities)
}

func TestServerRowsCountsAndStatus(t *testing.T) {
	hosts := []serverHost{
		srvHost("a1", "web1", time.Minute, nil),
		srvHost("a2", "db1", time.Minute, nil),
		srvHost("a3", "idle", time.Minute, nil),
		// A host of another source: no agent, no facts, no key of checks.
		{key: "push:node:edge1", row: ServerRow{ID: "push-edge1", Source: "push:node", DisplayHost: "edge1"}},
	}
	rows := []CheckStatus{
		srvRow("web1:agent", "agent", "a1", check.StatusUp),
		srvRow("web1:pm2:api", "pm2", "a1", check.StatusDown),
		srvRow("web1:disk:/", "disk", "a1", check.StatusWarning),
		srvRow("db1:agent", "agent", "a2", check.StatusUp),
		srvRow("db1:disk:/", "disk", "a2", check.StatusDown),
		srvRow("site", "http", "", check.StatusDown), // a config check: no server
		srvRow("gone:agent", "agent", "a9", check.StatusDown),
	}
	out := serverRows(hosts, rows)
	require.Equal(t, []string{"web1", "db1", "idle", "edge1"}, serverNames(out))

	require.Equal(t, "down", out[0].Status)
	require.Equal(t, "down", out[0].StatusLabel)
	require.Equal(t, StatusCounts{Total: 3, Up: 1, Warning: 1, Down: 1}, out[0].Counts)

	// db1 is down only through its disk: critical.
	require.Equal(t, "down", out[1].Status)
	require.Equal(t, "critical", out[1].StatusLabel)
	require.Equal(t, StatusCounts{Total: 2, Up: 1, Down: 1, Critical: 1}, out[1].Counts)

	// No checks: unknown, with zero counts.
	require.Equal(t, "unknown", out[2].Status)
	require.Equal(t, StatusCounts{}, out[2].Counts)

	// The non-agent server renders with empty maps and a nil agent.
	require.Equal(t, "unknown", out[3].Status)
	require.Nil(t, out[3].Agent)
	require.Equal(t, map[string]string{}, out[3].Facts)
	require.Equal(t, map[string]string{}, out[3].Tags)
}

func TestServerRowJSON(t *testing.T) {
	out := serverRows([]serverHost{
		srvHost("a1", "web1", time.Minute, map[string]string{"os": "ubuntu"}),
		{key: "push:node:edge1", row: ServerRow{ID: "push-edge1", Source: "push:node", DisplayHost: "edge1"}},
	}, nil)
	b, err := json.Marshal(out)
	require.NoError(t, err)
	var got []map[string]any
	require.NoError(t, json.Unmarshal(b, &got))
	require.Equal(t, "agent", got[0]["source"])
	require.Equal(t, map[string]any{"id": "a1", "version": "0.9.2", "revoked": false, "enrolled_at": "0001-01-01T00:00:00Z"},
		got[0]["agent"])
	require.Equal(t, map[string]any{"os": "ubuntu"}, got[0]["facts"])
	// Community: no counts, so no key at all.
	require.NotContains(t, got[0], "vulnerabilities")
	require.Equal(t, "push:node", got[1]["source"])
	require.Nil(t, got[1]["agent"])
	require.Contains(t, got[1], "agent")
	require.Nil(t, got[1]["last_seen_at"])
	require.Equal(t, map[string]any{}, got[1]["tags"])

	out[0].Vulnerabilities = &AgentVulnCounts{Actionable: 1, Total: 3}
	b, err = json.Marshal(out[0])
	require.NoError(t, err)
	require.Contains(t, string(b), `"vulnerabilities":{"actionable":1,"total":3}`)
}

// serversFixture is five servers: web1 (down: pm2), db1 (down: disk only,
// critical), cache (warning), new (never seen, no checks: unknown) and
// mail (up), with IP facts on web1.
func serversFixture() []ServerRow {
	hosts := []serverHost{
		srvHost("a1", "web1", 30*time.Second, map[string]string{"ip": "10.0.0.5", "ec2.public_ipv4": "3.4.5.6"}),
		srvHost("a2", "db1", 10*time.Minute, nil),
		srvHost("a3", "cache", time.Hour, nil),
		srvHost("a4", "new", -1, nil),
		srvHost("a5", "mail", 5*time.Second, nil),
	}
	rows := []CheckStatus{
		srvRow("web1:pm2:api", "pm2", "a1", check.StatusDown),
		srvRow("db1:disk:/", "disk", "a2", check.StatusDown),
		srvRow("db1:disk:/var", "disk", "a2", check.StatusDown),
		srvRow("cache:redis", "systemd", "a3", check.StatusWarning),
		srvRow("mail:agent", "agent", "a5", check.StatusUp),
	}
	return serverRows(hosts, rows)
}

func TestBuildServersSorts(t *testing.T) {
	q := ServersQuery{Sort: "problems", Page: 1, PerPage: 50}
	v := buildServers(serversFixture(), q)
	// Down before critical-only down, then warning, unknown, up.
	require.Equal(t, []string{"web1", "db1", "cache", "new", "mail"}, serverNames(v.Servers))
	require.Equal(t, StatusCounts{Total: 5, Up: 1, Warning: 1, Down: 2, Unknown: 1, Critical: 1}, v.Statuses)
	require.Equal(t, 5, v.Total)
	require.Equal(t, 5, v.Matched)

	q.Sort = "name"
	require.Equal(t, []string{"cache", "db1", "mail", "new", "web1"}, serverNames(buildServers(serversFixture(), q).Servers))

	q.Sort = "last_seen"
	require.Equal(t, []string{"new", "cache", "db1", "web1", "mail"}, serverNames(buildServers(serversFixture(), q).Servers))

	// More failing checks rank first within a status.
	rows := serverRows([]serverHost{srvHost("b1", "aa", 0, nil), srvHost("b2", "zz", 0, nil)}, []CheckStatus{
		srvRow("aa:x", "pm2", "b1", check.StatusDown),
		srvRow("zz:x", "pm2", "b2", check.StatusDown), srvRow("zz:y", "pm2", "b2", check.StatusWarning),
	})
	require.Equal(t, []string{"zz", "aa"}, serverNames(buildServers(rows, ServersQuery{Sort: "problems", Page: 1, PerPage: 5}).Servers))
}

func TestBuildServersFilters(t *testing.T) {
	q := ServersQuery{Sort: "name", Statuses: []string{"down"}, Page: 1, PerPage: 50}
	v := buildServers(serversFixture(), q)
	require.Equal(t, []string{"db1", "web1"}, serverNames(v.Servers))
	require.Equal(t, 2, v.Matched)
	// Statuses and Total ignore the filters.
	require.Equal(t, 5, v.Total)
	require.Equal(t, 5, v.Statuses.Total)

	q.Statuses = []string{"unknown", "up"}
	require.Equal(t, []string{"mail", "new"}, serverNames(buildServers(serversFixture(), q).Servers))

	for search, want := range map[string][]string{
		"WEB":      {"web1"},
		"internal": {"cache", "db1", "mail", "new", "web1"}, // the hostname
		"10.0.0":   {"web1"},
		"3.4.5.6":  {"web1"},
		"a2":       {"db1"}, // the id
		"nothing":  {},
	} {
		v := buildServers(serversFixture(), ServersQuery{Sort: "name", Q: search, Page: 1, PerPage: 50})
		require.Equal(t, want, serverNames(v.Servers), search)
		require.Equal(t, len(want), v.Matched, search)
	}
}

func TestBuildServersPaging(t *testing.T) {
	var hosts []serverHost
	for i := range 7 {
		hosts = append(hosts, srvHost(fmt.Sprintf("a%d", i), fmt.Sprintf("h%d", i), time.Minute, nil))
	}
	rows := serverRows(hosts, nil)
	q := ServersQuery{Sort: "name", Page: 1, PerPage: 3}
	require.Equal(t, []string{"h0", "h1", "h2"}, serverNames(buildServers(rows, q).Servers))
	q.Page = 3
	v := buildServers(rows, q)
	require.Equal(t, []string{"h6"}, serverNames(v.Servers))
	require.Equal(t, 7, v.Matched)
	q.Page = 4
	v = buildServers(rows, q)
	require.NotNil(t, v.Servers)
	require.Empty(t, v.Servers)

	// No servers at all still answers empty lists.
	v = buildServers(nil, ServersQuery{Sort: "problems", Page: 1, PerPage: 50})
	require.NotNil(t, v.Servers)
	require.Equal(t, 0, v.Total)
}

func TestFindServer(t *testing.T) {
	hosts := []serverHost{srvHost("a1", "web1", 0, nil), srvHost("a2", "db1", 0, nil)}
	h, ok := findServer(hosts, "a2")
	require.True(t, ok)
	require.Equal(t, "db1", h.row.DisplayHost)
	_, ok = findServer(hosts, "a3")
	require.False(t, ok)
	_, ok = findServer(nil, "")
	require.False(t, ok)
}

func TestBuildServerDetail(t *testing.T) {
	host := srvHost("a1", "web1", time.Minute, map[string]string{"os": "ubuntu"})
	since := serversNow.Add(-time.Hour)
	rows := []CheckStatus{
		srvRow("web1:agent", "agent", "a1", check.StatusUp),
		srvRow("web1:pm2:api", "pm2", "a1", check.StatusDown),
		srvRow("web1:disk:/", "disk", "a1", check.StatusWarning),
		srvRow("db1:pm2:api", "pm2", "a2", check.StatusDown),
		srvRow("site", "http", "", check.StatusDown),
	}
	rows[1].Since, rows[1].Muted = &since, true
	open := map[string]store.Incident{
		"web1:pm2:api": {ID: 7, Check: "web1:pm2:api", Level: check.StatusDown, OpenedAt: serversNow.Add(-time.Hour),
			Message: "stopped", HeldEvent: "opened"},
		"web1:disk:/": {ID: 9, Check: "web1:disk:/", Level: check.StatusWarning, OpenedAt: serversNow.Add(-time.Minute),
			Message: "intermittent", Intermittent: true, Channels: []string{"hook"}, AckedBy: "alice"},
		"db1:pm2:api": {ID: 8, Check: "db1:pm2:api", Level: check.StatusDown, OpenedAt: serversNow},
		"site":        {ID: 3, Check: "site", Level: check.StatusDown, OpenedAt: serversNow},
	}
	d := buildServerDetail(host, rows, open, serversNow)
	require.Equal(t, "a1", d.ID)
	require.Equal(t, "down", d.Status)
	require.Equal(t, StatusCounts{Total: 3, Up: 1, Warning: 1, Down: 1}, d.Counts)

	var names []string
	for _, c := range d.Checks {
		names = append(names, c.Name)
	}
	require.Equal(t, []string{"web1:pm2:api", "web1:disk:/", "web1:agent"}, names)

	require.Len(t, d.Incidents, 2)
	require.Equal(t, int64(9), d.Incidents[0].ID) // newest first
	require.Equal(t, "intermittent", d.Incidents[0].Kind)
	require.Equal(t, "disk", d.Incidents[0].Type)
	require.Equal(t, []string{"hook"}, d.Incidents[0].Channels)
	require.Equal(t, "alice", d.Incidents[0].AckedBy)
	require.Equal(t, int64(60000), d.Incidents[0].DurationMS)
	inc := d.Incidents[1]
	require.Equal(t, int64(7), inc.ID)
	require.Equal(t, "status", inc.Kind)
	require.Equal(t, "web1", inc.Host)
	require.Equal(t, "a1", inc.AgentID)
	require.True(t, inc.Held)
	require.True(t, inc.Muted)
	require.Equal(t, []string{}, inc.Channels)
	require.Nil(t, inc.Group)

	// A server with no checks has empty lists, not null.
	d = buildServerDetail(srvHost("a3", "idle", 0, nil), rows, open, serversNow)
	b, err := json.Marshal(d)
	require.NoError(t, err)
	require.Contains(t, string(b), `"checks":[]`)
	require.Contains(t, string(b), `"incidents":[]`)
	require.Contains(t, string(b), `"status":"unknown"`)
}

// TestServersAPI runs both routes on a database: two enrolled agents, one
// with a pm2 app, then one retired.
func TestServersAPI(t *testing.T) {
	e := newAgentEnv(t)
	key := e.enroll(t, agentID(1), "web1")
	e.push(t, key, pushReq(agentID(1), "web1", []agentproto.InventoryItem{pm2("api")}))
	e.enroll(t, agentID(2), "db1")

	code, body := admin(t, http.MethodGet, e.url+"/api/v1/servers?sort=name", "")
	require.Equal(t, http.StatusOK, code, body)
	var list ServersView
	require.NoError(t, json.Unmarshal([]byte(body), &list), body)
	require.Equal(t, 2, list.Total)
	require.Equal(t, []string{"db1", "web1"}, serverNames(list.Servers))
	for _, r := range list.Servers {
		require.Equal(t, "agent", r.Source)
		require.NotNil(t, r.Agent)
		require.Equal(t, r.ID, r.Agent.ID)
		require.Nil(t, r.Vulnerabilities)
	}

	code, body = admin(t, http.MethodGet, e.url+"/api/v1/servers?q=web", "")
	require.Equal(t, http.StatusOK, code, body)
	require.NoError(t, json.Unmarshal([]byte(body), &list), body)
	require.Equal(t, []string{"web1"}, serverNames(list.Servers))

	code, body = admin(t, http.MethodGet, e.url+"/api/v1/servers/"+agentID(1), "")
	require.Equal(t, http.StatusOK, code, body)
	var d ServerDetail
	require.NoError(t, json.Unmarshal([]byte(body), &d), body)
	require.Equal(t, "web1", d.DisplayHost)
	var names []string
	for _, c := range d.Checks {
		names = append(names, c.Name)
		require.Equal(t, agentID(1), c.AgentID)
		require.Len(t, c.History24h, 24)
	}
	require.Contains(t, names, "web1:agent")
	require.Equal(t, len(d.Checks), d.Counts.Total)
	require.NotNil(t, d.Incidents)

	code, body = admin(t, http.MethodGet, e.url+"/api/v1/servers/"+agentID(9), "")
	require.Equal(t, http.StatusNotFound, code, body)
	require.JSONEq(t, `{"error":"server not found"}`, body)

	code, body = admin(t, http.MethodGet, e.url+"/api/v1/servers?status=critical", "")
	require.Equal(t, http.StatusBadRequest, code, body)

	// A retired agent is no server any more.
	code, body = admin(t, http.MethodDelete, e.url+"/api/v1/agents/"+agentID(2), "")
	require.Equal(t, http.StatusNoContent, code, body)
	code, body = admin(t, http.MethodGet, e.url+"/api/v1/servers/"+agentID(2), "")
	require.Equal(t, http.StatusNotFound, code, body)
}

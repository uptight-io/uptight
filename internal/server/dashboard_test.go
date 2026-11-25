package server

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/agents"
	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/config"
	"github.com/brandonmc21/uptight/internal/store"
	"github.com/brandonmc21/uptight/internal/testutil"
)

// dashFixture is 1,000 agents a0000…a0999 with three up rows each (pm2:p,
// pm2:q and the heartbeat) plus five up config rows; a0777:pm2:q is down.
// Rows carry env:prod; cfg0 and the pm2:p rows of a0000…a0004 also carry
// role:web, and cfg2 carries role:web with env:staging.
func dashFixture() ([]CheckStatus, map[string]GroupAgent) {
	base := time.Date(2026, 11, 9, 12, 0, 0, 0, time.UTC)
	var rows []CheckStatus
	id := int64(0)
	row := func(name, typ, agent string, tags map[string]string) CheckStatus {
		id++
		since := base.Add(-time.Duration(id) * time.Minute)
		return CheckStatus{Name: name, Type: typ, Env: tags["env"], Severity: "critical", Status: check.StatusUp,
			Since: &since, Message: name + " ok", ID: id, AgentID: agent, Host: agent, Tags: tags, Services: []string{}}
	}
	for i := range 5 {
		tags := map[string]string{"env": "prod"}
		switch i {
		case 0:
			tags["role"] = "web"
		case 2:
			tags["env"], tags["role"] = "staging", "web"
		}
		r := row(fmt.Sprintf("cfg%d", i), "http", "", tags)
		r.Owner, r.Source = "git", "config"
		rows = append(rows, r)
	}
	ags := map[string]GroupAgent{}
	for a := range 1000 {
		host := fmt.Sprintf("a%04d", a)
		ags[host] = GroupAgent{ID: host, DisplayHost: host}
		for _, suffix := range []string{"pm2:p", "pm2:q", "agent"} {
			typ := "pm2"
			if suffix == "agent" {
				typ = "agent"
			}
			tags := map[string]string{"env": "prod", "agent": host, "host": host}
			if suffix == "pm2:p" && a < 5 {
				tags["role"] = "web"
			}
			r := row(host+":"+suffix, typ, host, tags)
			r.Owner, r.Source = "agent", "discovered"
			if r.Name == "a0777:pm2:q" {
				r.Status = check.StatusDown
				since := base
				r.Since = &since
			}
			rows = append(rows, r)
		}
	}
	return rows, ags
}

func groupByKey(v DashboardView, key string) (DashboardGroup, bool) {
	for _, g := range v.Groups {
		if g.Key == key {
			return g, true
		}
	}
	return DashboardGroup{}, false
}

func TestBuildDashboardProblemsFirstAndPaging(t *testing.T) {
	rows, ags := dashFixture()
	q := DashboardQuery{View: "server", Sort: "problems", Page: 1, PerPage: 50}
	view := buildDashboard(rows, ags, nil, q)

	require.Equal(t, 1001, view.TotalGroups)
	require.Equal(t, 3005, view.TotalChecks)
	require.Equal(t, 3005, view.MatchedChecks)
	require.Len(t, view.Groups, 50)
	g0 := view.Groups[0]
	require.Equal(t, "agent:a0777", g0.Key)
	require.Equal(t, "agent", g0.Kind)
	require.Equal(t, "a0777", g0.Title)
	require.Equal(t, "down", g0.Status)
	require.False(t, g0.Collapsed)
	require.Equal(t, check.StatusDown, g0.Rows[0].Status)
	require.Equal(t, "a0777:pm2:q", g0.Rows[0].Name)
	require.Len(t, g0.Rows, 3)
	require.Equal(t, StatusCounts{Total: 3, Up: 2, Down: 1}, g0.Counts)
	require.NotNil(t, g0.Agent)
	require.Equal(t, "a0777", g0.Agent.ID)

	require.Equal(t, "external", view.Groups[1].Key, `"External checks" sorts before lowercase hosts`)
	require.Equal(t, "External checks", view.Groups[1].Title)
	require.Equal(t, 5, view.Groups[1].RowsTotal)
	require.Nil(t, view.Groups[1].Agent)
	for _, g := range view.Groups[1:] {
		require.True(t, g.Collapsed, g.Key)
		require.NotNil(t, g.Rows, g.Key)
		require.Empty(t, g.Rows, g.Key)
		require.Equal(t, "up", g.Status, g.Key)
		if strings.HasPrefix(g.Key, "agent:") {
			require.Equal(t, 3, g.RowsTotal, g.Key)
		}
	}
	require.Equal(t, "agent:a0000", view.Groups[2].Key)

	b, err := json.Marshal(view)
	require.NoError(t, err)
	require.Less(t, len(b), 100_000)
	require.Contains(t, string(b), `"total_groups":1001`)
	require.Contains(t, string(b), `"rows_total":3`)
	require.Contains(t, string(b), `"counts":{"total":3,"up":2,"warning":0,"down":1,"unknown":0,"critical":0}`)
	require.Contains(t, string(b), `"waiting_systemd":{"count":0,"sample":[]}`)

	q.Page = 21
	view = buildDashboard(rows, ags, nil, q)
	require.Len(t, view.Groups, 1)
	require.Equal(t, 1001, view.TotalGroups)
	require.Equal(t, "agent:a0999", view.Groups[0].Key)

	q.Page = 22
	view = buildDashboard(rows, ags, nil, q)
	require.NotNil(t, view.Groups)
	require.Empty(t, view.Groups)
}

func TestBuildDashboardFilters(t *testing.T) {
	rows, ags := dashFixture()
	base := DashboardQuery{View: "server", Sort: "problems", Page: 1, PerPage: 50}

	q := base
	q.Statuses = []string{"down"}
	view := buildDashboard(rows, ags, nil, q)
	require.Equal(t, 1, view.TotalGroups)
	require.Equal(t, 1, view.MatchedChecks)
	require.Equal(t, "agent:a0777", view.Groups[0].Key)
	require.False(t, view.Groups[0].Collapsed)
	require.Equal(t, 1, view.Groups[0].RowsTotal)
	require.Len(t, view.Groups[0].Rows, 1)
	require.Equal(t, 3, view.Groups[0].Counts.Total, "counts cover every row of the group")

	q = base
	q.Tags = map[string][]string{"env": {"prod"}, "role": {"web"}}
	view = buildDashboard(rows, ags, nil, q)
	require.Equal(t, 6, view.MatchedChecks)
	require.Equal(t, 6, view.TotalGroups)
	n := 0
	for _, g := range view.Groups {
		require.Equal(t, 1, g.RowsTotal, g.Key)
		for _, r := range g.Rows {
			require.Equal(t, "prod", r.Tags["env"], r.Name)
			require.Equal(t, "web", r.Tags["role"], r.Name)
			n++
		}
	}
	require.Zero(t, n, "all-up groups stay collapsed under a tag filter")

	q = base
	q.Tags = map[string][]string{"env": {"prod", "staging"}, "role": {"web"}}
	view = buildDashboard(rows, ags, nil, q)
	require.Equal(t, 7, view.MatchedChecks, "OR within a key")

	q = base
	q.Q = "a0123"
	view = buildDashboard(rows, ags, nil, q)
	require.Equal(t, 1, view.TotalGroups)
	require.Equal(t, "agent:a0123", view.Groups[0].Key)
	require.False(t, view.Groups[0].Collapsed, "a q filter expands")
	require.Len(t, view.Groups[0].Rows, 3)

	q = base
	q.Q = "CFG3 OK"
	view = buildDashboard(rows, ags, nil, q)
	require.Equal(t, 1, view.MatchedChecks, "q matches the message, case-insensitively")
	require.Equal(t, "external", view.Groups[0].Key)

	q = base
	q.Types = []string{"agent"}
	view = buildDashboard(rows, ags, nil, q)
	require.Equal(t, 1000, view.MatchedChecks)
	require.Equal(t, 1000, view.TotalGroups)

	q = base
	q.Expand = []string{"agent:a0001"}
	view = buildDashboard(rows, ags, nil, q)
	g, ok := groupByKey(view, "agent:a0001")
	require.True(t, ok)
	require.False(t, g.Collapsed)
	require.Len(t, g.Rows, 3)
	g, ok = groupByKey(view, "agent:a0002")
	require.True(t, ok)
	require.True(t, g.Collapsed)

	// Service view: status and counts come from every member, before the filter.
	svcs := agents.CompileServices([]config.Service{{Name: "svc", Display: "Svc", MinUp: 2}})
	meta := []ServiceMeta{{Name: "svc", Display: "Svc",
		Rollup: func(ms []agents.MemberStatus) agents.ServiceStatus { return svcs.Rollup("svc", ms) }}}
	srows := []CheckStatus{
		{Name: "s1", Status: check.StatusUp, Services: []string{"svc"}},
		{Name: "s2", Status: check.StatusDown, Services: []string{"svc"}},
		{Name: "s3", Status: check.StatusUp, Services: []string{"svc"}},
	}
	q = DashboardQuery{View: "service", Sort: "problems", Page: 1, PerPage: 50, Statuses: []string{"down"}}
	view = buildDashboard(srows, nil, meta, q)
	require.Equal(t, 1, view.TotalGroups)
	g = view.Groups[0]
	require.Equal(t, "service:svc", g.Key)
	require.Equal(t, "degraded", g.Status)
	require.Equal(t, 3, g.Counts.Total)
	require.Equal(t, 1, g.Counts.Down)
	require.Equal(t, 1, g.RowsTotal)
	require.Len(t, g.Rows, 1)
	require.Equal(t, "s2", g.Rows[0].Name)
}

func TestBuildDashboardServiceViewAndAll(t *testing.T) {
	svcs := agents.CompileServices([]config.Service{{Name: "x", Display: "X Service"}, {Name: "y"}})
	rollup := func(name string) func([]agents.MemberStatus) agents.ServiceStatus {
		return func(ms []agents.MemberStatus) agents.ServiceStatus { return svcs.Rollup(name, ms) }
	}
	meta := []ServiceMeta{{Name: "x", Display: "X Service", Rollup: rollup("x")}, {Name: "y", Rollup: rollup("y")}}
	rows := []CheckStatus{
		{Name: "both", Status: check.StatusUp, Services: []string{"x", "y"}},
		{Name: "loose", Status: check.StatusDown, Services: []string{}},
		{Name: "xonly", Status: check.StatusDown, Services: []string{"x"}},
	}
	q := DashboardQuery{View: "service", Sort: "problems", Page: 1, PerPage: 50}
	view := buildDashboard(rows, nil, meta, q)
	require.Equal(t, 3, view.TotalGroups)
	require.Equal(t, 3, view.TotalChecks)
	keys := []string{}
	for _, g := range view.Groups {
		keys = append(keys, g.Key)
	}
	require.Equal(t, []string{"ungrouped", "service:x", "service:y"}, keys)

	un := view.Groups[0]
	require.Equal(t, "ungrouped", un.Kind)
	require.Equal(t, "Ungrouped", un.Title)
	require.Equal(t, "down", un.Status)
	require.True(t, un.Collapsed, "ungrouped is collapsed even with a problem")
	require.Empty(t, un.Rows)
	require.Equal(t, 1, un.RowsTotal)

	x := view.Groups[1]
	require.Equal(t, "service", x.Kind)
	require.Equal(t, "X Service", x.Title)
	require.Equal(t, "degraded", x.Status)
	require.Equal(t, []string{"xonly", "both"}, []string{x.Rows[0].Name, x.Rows[1].Name})

	y := view.Groups[2]
	require.Equal(t, "y", y.Title, "a service without display uses its name")
	require.Equal(t, "up", y.Status)
	require.True(t, y.Collapsed)
	require.Equal(t, 1, y.RowsTotal)

	q.Expand = []string{"service:y", "ungrouped"}
	view = buildDashboard(rows, nil, meta, q)
	y, _ = groupByKey(view, "service:y")
	require.Len(t, y.Rows, 1)
	require.Equal(t, "both", y.Rows[0].Name, "a check appears in each of its services")
	un, _ = groupByKey(view, "ungrouped")
	require.False(t, un.Collapsed)
	require.Len(t, un.Rows, 1)

	q = DashboardQuery{View: "service", Sort: "name", Page: 1, PerPage: 50}
	view = buildDashboard(rows, nil, meta, q)
	keys = keys[:0]
	for _, g := range view.Groups {
		keys = append(keys, g.Key)
	}
	require.Equal(t, []string{"ungrouped", "service:x", "service:y"}, keys, "titles ascending")

	big, ags := dashFixture()
	view = buildDashboard(big, ags, nil, DashboardQuery{View: "all", Sort: "problems", Page: 1, PerPage: 100})
	require.Equal(t, 1, view.TotalGroups)
	require.Len(t, view.Groups, 1)
	all := view.Groups[0]
	require.Equal(t, "all", all.Key)
	require.Equal(t, "All checks", all.Title)
	require.Equal(t, 3005, all.RowsTotal)
	require.Len(t, all.Rows, 100)
	require.Equal(t, "a0777:pm2:q", all.Rows[0].Name)

	view = buildDashboard(big, ags, nil, DashboardQuery{View: "all", Sort: "name", Page: 31, PerPage: 100})
	require.Len(t, view.Groups[0].Rows, 5)
	require.Equal(t, "cfg4", view.Groups[0].Rows[4].Name, "the last page holds the last names")
}

func TestBuildDashboardSorts(t *testing.T) {
	t0 := time.Date(2026, 11, 9, 12, 0, 0, 0, time.UTC)
	at := func(m int) *time.Time { v := t0.Add(time.Duration(m) * time.Minute); return &v }
	rows := []CheckStatus{
		{Name: "b", Type: "tcp", Status: check.StatusWarning, Since: at(1), AgentID: "h1"},
		{Name: "a", Type: "tcp", Status: check.StatusUp, Since: at(5), AgentID: "h1"},
		{Name: "c", Type: "http", Status: check.StatusDown, Since: at(2), AgentID: "h1"},
		{Name: "d", Type: "http", Status: check.StatusDown, Since: at(3), AgentID: "h1"},
		{Name: "e", Type: "http", Status: check.StatusUnknown, Since: at(9), AgentID: "h2"},
	}
	ags := map[string]GroupAgent{"h1": {ID: "h1", DisplayHost: "zeta"}, "h2": {ID: "h2"}}
	names := func(sort string) ([]string, []string) {
		v := buildDashboard(rows, ags, nil, DashboardQuery{View: "server", Sort: sort, Page: 1, PerPage: 50,
			Expand: []string{"agent:h1", "agent:h2"}})
		var gs, rs []string
		for _, g := range v.Groups {
			gs = append(gs, g.Title)
			if g.Key == "agent:h1" {
				for _, r := range g.Rows {
					rs = append(rs, r.Name)
				}
			}
		}
		return gs, rs
	}
	gs, rs := names("problems")
	require.Equal(t, []string{"zeta", "h2"}, gs, "an agent without a display host is titled by its id")
	require.Equal(t, []string{"d", "c", "b", "a"}, rs)
	gs, rs = names("name")
	require.Equal(t, []string{"h2", "zeta"}, gs)
	require.Equal(t, []string{"a", "b", "c", "d"}, rs)
	_, rs = names("type")
	require.Equal(t, []string{"c", "d", "a", "b"}, rs)
	gs, rs = names("change")
	require.Equal(t, []string{"h2", "zeta"}, gs)
	require.Equal(t, []string{"a", "d", "c", "b"}, rs)
}

func TestBuildDashboardExpandedCap(t *testing.T) {
	var rows []CheckStatus
	for i := range 150 {
		rows = append(rows, CheckStatus{Name: fmt.Sprintf("r%03d", i), Status: check.StatusUp, AgentID: "h"})
	}
	rows[140].Status = check.StatusDown
	v := buildDashboard(rows, nil, nil, DashboardQuery{View: "server", Sort: "name", Page: 1, PerPage: 50})
	g := v.Groups[0]
	require.Equal(t, 150, g.RowsTotal)
	require.Len(t, g.Rows, 100)
	require.Contains(t, g.Rows, rows[140], "the cap keeps problems first")
	require.Equal(t, "r000", g.Rows[0].Name, "kept rows follow the sort")
}

func TestBuildDashboardCollapse(t *testing.T) {
	t0 := time.Date(2026, 11, 9, 12, 0, 0, 0, time.UTC)
	rows := []CheckStatus{
		{Name: "a", Status: check.StatusDown, Since: &t0, AgentID: "h1"},
		{Name: "b", Status: check.StatusUp, Since: &t0, AgentID: "h1"},
		{Name: "c", Status: check.StatusUp, Since: &t0, AgentID: "h2"},
		{Name: "x", Status: check.StatusDown, Since: &t0},
	}
	ags := map[string]GroupAgent{"h1": {ID: "h1", DisplayHost: "one", LastSeenAt: &t0}, "h2": {ID: "h2"}}
	base := DashboardQuery{View: "server", Sort: "problems", Page: 1, PerPage: 50}

	v := buildDashboard(rows, ags, nil, base)
	g, ok := groupByKey(v, "agent:h1")
	require.True(t, ok)
	require.False(t, g.Collapsed, "a group with a problem opens by default")
	require.False(t, g.Hidden)

	q := base
	q.Collapse = []string{"agent:h1", "external", "agent:nope", "<script>"}
	v = buildDashboard(rows, ags, nil, q)
	require.Equal(t, 3, v.TotalGroups, "unknown keys are ignored")
	g, _ = groupByKey(v, "agent:h1")
	require.True(t, g.Collapsed, "hidden even with a down check")
	require.True(t, g.Hidden)
	require.Empty(t, g.Rows)
	require.NotNil(t, g.Rows)
	require.Equal(t, "down", g.Status, "the summary still shows the problem")
	require.Equal(t, StatusCounts{Total: 2, Up: 1, Down: 1}, g.Counts)
	require.Equal(t, 2, g.RowsTotal)
	require.Equal(t, &t0, g.Agent.LastSeenAt)
	ext, _ := groupByKey(v, "external")
	require.True(t, ext.Collapsed)
	require.True(t, ext.Hidden)
	require.Equal(t, 1, ext.Counts.Down)
	h2, _ := groupByKey(v, "agent:h2")
	require.True(t, h2.Collapsed, "all up: auto-collapsed")
	require.False(t, h2.Hidden, "auto-collapsed, not hidden")

	q.Q = "a"
	q.Statuses = []string{"down"}
	v = buildDashboard(rows, ags, nil, q)
	g, _ = groupByKey(v, "agent:h1")
	require.True(t, g.Collapsed, "hidden under a filter too")
	require.Equal(t, 1, g.RowsTotal)

	q = base
	q.Collapse = []string{"agent:h1", "agent:h2"}
	q.Expand = []string{"agent:h1", "agent:h2"}
	v = buildDashboard(rows, ags, nil, q)
	for _, k := range []string{"agent:h1", "agent:h2"} {
		g, _ = groupByKey(v, k)
		require.False(t, g.Collapsed, "expand wins: "+k)
		require.False(t, g.Hidden, k)
		require.Len(t, g.Rows, g.RowsTotal, k)
	}

	q = DashboardQuery{View: "service", Sort: "problems", Page: 1, PerPage: 50, Collapse: []string{"ungrouped"}}
	v = buildDashboard(rows, ags, nil, q)
	un, ok := groupByKey(v, "ungrouped")
	require.True(t, ok)
	require.True(t, un.Collapsed)
	require.True(t, un.Hidden)
}

func TestParseDashboardQueryErrors(t *testing.T) {
	q, err := parseDashboardQuery(url.Values{})
	require.NoError(t, err)
	require.Equal(t, DashboardQuery{View: "server", Sort: "problems", Page: 1, PerPage: 50}, q)

	q, err = parseDashboardQuery(url.Values{"view": {"all"}})
	require.NoError(t, err)
	require.Equal(t, 100, q.PerPage)

	for _, sort := range []string{"issues", "critical", "warning", "hosts"} {
		for _, v := range []string{"server", "service", "type", "all"} {
			q, err = parseDashboardQuery(url.Values{"view": {v}, "sort": {sort}})
			require.NoError(t, err, v+" "+sort)
			require.Equal(t, sort, q.Sort)
			require.Equal(t, v, q.View)
		}
	}
	q, err = parseDashboardQuery(url.Values{"view": {"type"}})
	require.NoError(t, err)
	require.Equal(t, DashboardQuery{View: "type", Sort: "problems", Page: 1, PerPage: 50}, q,
		"the type view pages groups and keeps problems the default")

	q, err = parseDashboardQuery(url.Values{"view": {"service"}, "sort": {"change"}, "type": {"http, tcp"},
		"status": {"down,warning"}, "tag": {"env:prod", "env:dev", "role:web:a"}, "q": {" web "}, "page": {"3"},
		"per_page": {"200"}, "expand": {"service:x", "ungrouped"}, "collapse": {"external", "agent:a"}})
	require.NoError(t, err)
	require.Equal(t, DashboardQuery{View: "service", Sort: "change", Types: []string{"http", "tcp"},
		Statuses: []string{"down", "warning"}, Tags: map[string][]string{"env": {"prod", "dev"}, "role": {"web:a"}},
		Q: "web", Page: 3, PerPage: 200, Expand: []string{"service:x", "ungrouped"},
		Collapse: []string{"external", "agent:a"}}, q)

	for _, tc := range []struct {
		v    url.Values
		want string
	}{
		{url.Values{"view": {"x"}}, "invalid view"},
		{url.Values{"sort": {"x"}}, "invalid sort"},
		{url.Values{"sort": {"Issues"}}, "invalid sort"},
		{url.Values{"sort": {"hosts_affected"}}, "invalid sort"},
		{url.Values{"view": {"types"}}, "invalid view"},
		{url.Values{"page": {"0"}}, "invalid page"},
		{url.Values{"page": {"x"}}, "invalid page"},
		{url.Values{"page": {"9223372036854775807"}}, "invalid page"},
		{url.Values{"per_page": {"0"}}, "invalid per_page"},
		{url.Values{"per_page": {"201"}}, "invalid per_page"},
		{url.Values{"status": {"up,bogus"}}, "invalid status"},
		{url.Values{"status": {"down,critical"}}, `invalid status "critical": use down (disk, cpu, memory and io checks show down as critical)`},
		{url.Values{"tag": {"env"}}, "invalid tag"},
		{url.Values{"tag": {":prod"}}, "invalid tag"},
		{url.Values{"tag": {"env:"}}, "invalid tag"},
	} {
		_, err := parseDashboardQuery(tc.v)
		require.EqualError(t, err, tc.want, tc.v.Encode())
	}
}

func TestHistoryString(t *testing.T) {
	now := time.Date(2026, 11, 9, 12, 34, 0, 0, time.UTC)
	hour := now.Truncate(time.Hour)
	got := historyString([]store.Bucket{
		{Start: hour.Add(-23 * time.Hour), Total: 2, Up: 1, Down: 1},
		{Start: hour, Total: 1, Up: 1},
	}, now)
	require.Equal(t, "d"+strings.Repeat("-", 22)+"o", got)
	require.Equal(t, strings.Repeat("-", 23)+"w",
		historyString([]store.Bucket{{Start: hour, Total: 2, Up: 1, Warning: 1},
			{Start: hour.Add(-24 * time.Hour), Total: 1, Down: 1}}, now), "older buckets are ignored")
	require.Equal(t, strings.Repeat("-", 24), historyString(nil, now))
}

// dashboard GETs /api/v1/dashboard with query and decodes the view.
func (e *agentEnv) dashboard(t *testing.T, query string) DashboardView {
	t.Helper()
	var v DashboardView
	e.adminGet(t, "/api/v1/dashboard?"+query, &v)
	return v
}

func TestDashboardHistoryCapManyProblemGroups(t *testing.T) {
	e := newAgentEnv(t)
	var items []agentproto.InventoryItem
	for i := range 29 {
		items = append(items, pm2(fmt.Sprintf("w%02d", i)))
	}
	now := time.Now()
	for a := range 60 {
		id, host := agentID(a+1), fmt.Sprintf("h%02d", a)
		key := e.enroll(t, id, host)
		e.push(t, key, pushReq(id, host, items))
		w := host + ":pm2:w00"
		e.push(t, key, pushReq(id, host, nil, status(w, check.StatusWarning, now.Add(-2*time.Second)),
			status(w, check.StatusWarning, now.Add(-time.Second)), status(w, check.StatusWarning, now)))
	}

	view := e.dashboard(t, "")
	require.Equal(t, 61, view.TotalGroups, "60 agents and external")
	require.Len(t, view.Groups, 50)
	var hist []bool
	for i, g := range view.Groups {
		require.Equal(t, fmt.Sprintf("h%02d", i), g.Title)
		require.Equal(t, "warning", g.Status)
		require.Len(t, g.Rows, 30, g.Key)
		for _, r := range g.Rows {
			if r.History24h != "" {
				require.Len(t, r.History24h, 24, r.Name)
			}
			hist = append(hist, r.History24h != "")
		}
	}
	require.Len(t, hist, 1500)
	for i, h := range hist {
		require.Equal(t, i < store.MaxHistoryIDs, h, "row %d", i)
	}
}

const webService = `services:
  - name: web
    display: Web
    members:
      checks: ["web1:*"]
`

func TestDashboardSilentAgentHeartbeatDown(t *testing.T) {
	clk := newFakeClock()
	e := newAgentEnvExtra(t, webService, clk.Now)
	const hb, worker = "web1:agent", "web1:pm2:worker"
	key := e.enroll(t, agentID(1), "web1")
	e.push(t, key, clockReq(clk, agentID(1), "web1", []agentproto.InventoryItem{pm2("worker")}))
	now := clk.Now()
	e.push(t, key, clockReq(clk, agentID(1), "web1", nil,
		status(worker, check.StatusUp, now.Add(-time.Second)), status(worker, check.StatusUp, now)))

	clk.Advance(60 * time.Second)
	e.s.manager.Sweep(context.Background())
	require.Eventually(t, func() bool { _, ok := openIncidentMessage(t, e.st, hb); return ok }, waitFor, tick)

	view := e.dashboard(t, "")
	g, ok := groupByKey(view, "agent:"+agentID(1))
	require.True(t, ok)
	require.Equal(t, "web1", g.Title)
	require.True(t, g.Agent.Silent)
	require.Equal(t, "down", g.Status)
	got := map[string]check.Status{}
	for _, r := range g.Rows {
		got[r.Name] = r.Status
	}
	require.Equal(t, map[string]check.Status{hb: check.StatusDown, worker: check.StatusUnknown}, got)

	var svcs []ServiceStatus
	e.adminGet(t, "/api/v1/services", &svcs)
	require.Len(t, svcs, 1)
	require.Equal(t, []MemberStatus{{Check: hb, Status: check.StatusDown}, {Check: worker, Status: check.StatusUnknown}},
		svcs[0].Members)
}

func TestDashboardWaitingAndAPIErrors(t *testing.T) {
	e := newAgentEnv(t)
	for i, host := range []string{"web1", "web2"} {
		key := e.enroll(t, agentID(i+1), host)
		var items []agentproto.InventoryItem
		for _, unit := range []string{"nginx.service", "cron.service", "redis.service", "sshd.service"} {
			items = append(items, agentproto.InventoryItem{Kind: "systemd", Identity: unit, Display: unit, State: "active"})
		}
		e.push(t, key, pushReq(agentID(i+1), host, items))
	}
	view := e.dashboard(t, "view=service")
	require.Equal(t, WaitingSummary{Count: 4, Sample: []string{"cron.service", "nginx.service", "redis.service"}},
		view.WaitingSystemd)

	code, body := admin(t, http.MethodGet, e.url+"/api/v1/dashboard?view=nope", "")
	require.Equal(t, http.StatusBadRequest, code)
	require.JSONEq(t, `{"error":"invalid view"}`, body)
}

// TestSummary runs check site against a failing target, with one agent on a
// fake clock that falls silent.
func TestSummary(t *testing.T) {
	clk := newFakeClock()
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusInternalServerError)
	rc := newReceiver(t)
	dir := t.TempDir()
	writeConfig(t, dir, configYAML([]string{checkYAML("site", tg.URL)}, rc.URL, catchAll))
	e := startAgentServerClock(t, st, dir, clk.Now)
	ctx := context.Background()
	key := e.enroll(t, agentID(1), "web1")
	e.push(t, key, clockReq(clk, agentID(1), "web1", nil))
	require.Eventually(t, func() bool { _, ok := openIncidentMessage(t, st, "site"); return ok }, waitFor, tick)
	clk.Advance(60 * time.Second) // silent, but no Sweep: the heartbeat stays up

	var sum SummaryView
	e.adminGet(t, "/api/v1/summary", &sum)
	require.Equal(t, 1, sum.Down)
	require.Equal(t, 2, sum.Up, "uptight-config and the heartbeat")
	require.Equal(t, 1, sum.AgentsTotal)
	require.Equal(t, 1, sum.AgentsSilent)
	require.Equal(t, 1, sum.OpenIncidents)
	require.True(t, sum.ConfigOK)
	require.Zero(t, sum.Muted)
	require.Zero(t, sum.FailedDeliveries)
	require.Zero(t, sum.RetryingDeliveries)
	require.Empty(t, sum.DeliveryChannels)

	createMute(t, e.url, `{"kind":"check","target":"site","duration":"1h"}`)
	e.adminGet(t, "/api/v1/summary", &sum)
	require.Equal(t, 1, sum.Muted)

	// Two copies of the opened row, scheduled far ahead so the dispatcher
	// never claims them.
	later := time.Now().Add(time.Hour)
	copyRow := func() int64 {
		var id int64
		require.NoError(t, st.Pool().QueryRow(ctx, `INSERT INTO outbox
			(incident_id, channel, event, payload, next_attempt_at, created_at, claim_epoch)
			SELECT incident_id, channel, event, payload, $1, now(), 0 FROM outbox ORDER BY id LIMIT 1
			RETURNING id`, later).Scan(&id))
		return id
	}
	require.NoError(t, st.MarkFailed(ctx, copyRow(), 0, "boom"))
	e.adminGet(t, "/api/v1/summary", &sum)
	require.Equal(t, 1, sum.FailedDeliveries)
	require.Zero(t, sum.RetryingDeliveries)
	require.Equal(t, []string{"hook"}, sum.DeliveryChannels)
	require.NoError(t, st.MarkRetry(ctx, copyRow(), 0, "boom", later))
	e.adminGet(t, "/api/v1/summary", &sum)
	require.Equal(t, 1, sum.FailedDeliveries)
	require.Equal(t, 1, sum.RetryingDeliveries)

	b, err := json.Marshal(sum)
	require.NoError(t, err)
	var raw map[string]any
	require.NoError(t, json.Unmarshal(b, &raw))
	for _, k := range []string{"up", "down", "warning", "unknown", "muted", "flapping", "waiting", "agents_total",
		"agents_silent", "open_incidents", "failed_deliveries", "retrying_deliveries", "config_ok", "delivery_channels",
		"vulnerabilities", "by_type"} {
		require.Contains(t, raw, k)
	}
	require.Len(t, raw, 16)
	require.Equal(t, []TypeProblems{{Type: "http", Title: "HTTP", Down: 1}}, sum.ByType)
}

func TestPageOfNeverOverflows(t *testing.T) {
	s := []int{1, 2, 3, 4, 5}
	require.Equal(t, []int{3, 4}, pageOf(s, 2, 2))
	require.Equal(t, []int{5}, pageOf(s, 3, 2))
	require.Equal(t, []int{}, pageOf(s, 4, 2))
	require.Equal(t, []int{}, pageOf(s, 0, 2))
	require.Equal(t, []int{}, pageOf([]int{}, 1, 50))
	// (MaxInt-1)*50 wraps negative; this used to panic.
	require.Equal(t, []int{}, pageOf(s, math.MaxInt, 50))
}

// factsTags are the tags web1 pushes in the facts tests.
var factsTags = map[string]string{"os": "ubuntu", "os_version": "24.04", "os_name": "Ubuntu 24.04.1 LTS",
	"virt": "ec2", "instance_type": "t3.large", "availability_zone": "us-east-1b", "role": "web"}

// pushFacts enrolls web1 and pushes a pm2 worker with factsTags.
func pushFacts(t *testing.T, e *agentEnv) {
	t.Helper()
	key := e.enroll(t, agentID(1), "web1")
	req := pushReq(agentID(1), "web1", []agentproto.InventoryItem{pm2("worker")})
	req.Tags = factsTags
	e.push(t, key, req)
}

func TestDashboardGroupAgentFacts(t *testing.T) {
	e := newAgentEnv(t)
	pushFacts(t, e)
	key2 := e.enroll(t, agentID(2), "web2")
	e.push(t, key2, pushReq(agentID(2), "web2", []agentproto.InventoryItem{pm2("worker")}))

	v := e.dashboard(t, "")
	g, ok := groupByKey(v, "agent:"+agentID(1))
	require.True(t, ok)
	require.NotNil(t, g.Agent)
	want := maps.Clone(factsTags)
	delete(want, "role")
	require.Equal(t, want, g.Agent.Facts)

	g, ok = groupByKey(v, "agent:"+agentID(2))
	require.True(t, ok)
	require.NotNil(t, g.Agent.Facts)
	require.Empty(t, g.Agent.Facts)

	code, body := admin(t, http.MethodGet, e.url+"/api/v1/dashboard", "")
	require.Equal(t, http.StatusOK, code, body)
	require.Contains(t, body, `"facts":{}`)
}

func TestDashboardTagFilterFacts(t *testing.T) {
	e := newAgentEnv(t)
	pushFacts(t, e)

	v := e.dashboard(t, "tag=os_version:24.04&expand=agent:"+agentID(1))
	g, ok := groupByKey(v, "agent:"+agentID(1))
	require.True(t, ok)
	require.Equal(t, 2, g.RowsTotal, "worker and heartbeat")
	var rows []string
	for _, r := range g.Rows {
		rows = append(rows, r.Name)
	}
	require.Contains(t, rows, "web1:pm2:worker")

	v = e.dashboard(t, "tag=os_version:24.04&collapse=agent:"+agentID(1))
	g, ok = groupByKey(v, "agent:"+agentID(1))
	require.True(t, ok)
	require.True(t, g.Collapsed)
	require.True(t, g.Hidden)
	require.Empty(t, g.Rows)
	require.Equal(t, 2, g.RowsTotal)

	v = e.dashboard(t, "tag=os_version:22.04")
	for _, g := range v.Groups {
		require.NotEqual(t, "agent", g.Kind, g.Key)
	}

	v = e.dashboard(t, "tag=os_name:Ubuntu%2024.04.1%20LTS")
	_, ok = groupByKey(v, "agent:"+agentID(1))
	require.True(t, ok)
}

func TestDashboardRunFromHint(t *testing.T) {
	tg := newTarget(t, http.StatusOK)
	e := startProbeServer(t, []string{probeCheckYAML("http://billing.qa.internal:8080/health", ""),
		checkYAML("site", tg.URL)}, nil, fakeQALocs)
	code, body := admin(t, http.MethodGet, e.url+"/api/v1/dashboard", "")
	require.Equal(t, http.StatusOK, code, body)
	var raw struct {
		Groups []struct {
			Key  string           `json:"key"`
			Rows []map[string]any `json:"rows"`
		} `json:"groups"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &raw), body)
	rows := map[string]map[string]any{}
	for _, g := range raw.Groups {
		for _, r := range g.Rows {
			require.Equal(t, "external", g.Key, "row %v", r["name"])
			rows[r["name"].(string)] = r
		}
	}
	probe, ok := rows[probeName]
	require.True(t, ok, body)
	require.Equal(t, "", probe["agent_id"])
	require.Equal(t, map[string]any{"locations": []any{"app-qa-01", "app-qa-02"}}, probe["run_from"])
	require.NotContains(t, rows["site"], "run_from")
}

func TestCountStatusesCritical(t *testing.T) {
	rows := []CheckStatus{
		{Name: "a", Type: "disk", Status: check.StatusDown},
		{Name: "b", Type: "cpu", Status: check.StatusDown},
		{Name: "c", Type: "pm2", Status: check.StatusDown},
		{Name: "d", Type: "disk", Status: check.StatusWarning},
		{Name: "e", Type: "http", Status: check.StatusUp},
	}
	require.Equal(t, StatusCounts{Total: 5, Up: 1, Warning: 1, Down: 3, Critical: 2}, countStatuses(rows))
}

func TestGroupStatusLabel(t *testing.T) {
	for _, tc := range []struct {
		kind, status string
		c            StatusCounts
		want         string
	}{
		{"agent", "down", StatusCounts{Down: 1, Critical: 1}, "critical"},
		{"agent", "down", StatusCounts{Down: 2, Critical: 1}, "down"},
		{"agent", "warning", StatusCounts{Warning: 1}, "warning"},
		{"external", "down", StatusCounts{Down: 1, Critical: 1}, "critical"},
		{"all", "down", StatusCounts{Down: 1, Critical: 1}, "critical"},
		{"ungrouped", "down", StatusCounts{Down: 1, Critical: 1}, "critical"},
		{"service", "down", StatusCounts{Down: 1, Critical: 1}, "down"},
		{"service", "degraded", StatusCounts{Down: 1, Critical: 1}, "degraded"},
		{"agent", "up", StatusCounts{}, "up"},
		{"agent", "unknown", StatusCounts{Unknown: 1}, "unknown"},
	} {
		require.Equal(t, tc.want, groupStatusLabel(tc.kind, tc.status, tc.c), "%+v", tc)
	}
}

func TestBuildDashboardCriticalCounts(t *testing.T) {
	q := DashboardQuery{View: "server", Sort: "problems", Page: 1, PerPage: 50}
	rows := func(pm2 check.Status) []CheckStatus {
		return []CheckStatus{
			{Name: "h1:disk:var", Type: "disk", Status: check.StatusDown, AgentID: "h1"},
			{Name: "h1:pm2:api", Type: "pm2", Status: pm2, AgentID: "h1"},
			{Name: "h1:cpu", Type: "cpu", Status: check.StatusUp, AgentID: "h1"},
		}
	}

	v := buildDashboard(rows(check.StatusDown), nil, nil, q)
	require.Len(t, v.Groups, 1)
	g := v.Groups[0]
	require.Equal(t, "agent:h1", g.Key)
	require.Equal(t, StatusCounts{Total: 3, Up: 1, Down: 2, Critical: 1}, g.Counts)
	require.Equal(t, "down", g.Status)
	require.Equal(t, "down", g.StatusLabel, "a pm2 app is down too")

	v = buildDashboard(rows(check.StatusUp), nil, nil, q)
	g = v.Groups[0]
	require.Equal(t, StatusCounts{Total: 3, Up: 2, Down: 1, Critical: 1}, g.Counts)
	require.Equal(t, "down", g.Status, "the status stays down")
	require.Equal(t, "critical", g.StatusLabel)

	all := q
	all.View = "all"
	v = buildDashboard(rows(check.StatusUp), nil, nil, all)
	require.Len(t, v.Groups, 1)
	require.Equal(t, "all", v.Groups[0].Key)
	require.Equal(t, "critical", v.Groups[0].StatusLabel)
	require.Equal(t, 1, v.Groups[0].Counts.Critical)
	require.Equal(t, "down", v.Groups[0].Status)

	down := q
	down.Statuses = []string{"down"}
	v = buildDashboard(rows(check.StatusUp), nil, nil, down)
	require.Len(t, v.Groups, 1)
	require.Equal(t, 1, v.Groups[0].RowsTotal)
	require.Equal(t, "h1:disk:var", v.Groups[0].Rows[0].Name, "status=down still selects the critical row")

	b, err := json.Marshal(v.Groups[0])
	require.NoError(t, err)
	require.Contains(t, string(b), `"status":"down","status_label":"critical"`)
}

func TestFactsOfIncludesIP(t *testing.T) {
	got := factsOf(map[string]string{"ip": "10.0.0.5", "ips": "10.0.0.5,10.0.0.6", "ec2.local_ipv4": "10.0.0.5",
		"ec2.public_ipv4": "54.1.2.3", "os": "ubuntu", "role": "web", "ec2.name": "x"})
	require.Equal(t, map[string]string{"ip": "10.0.0.5", "ips": "10.0.0.5,10.0.0.6", "ec2.local_ipv4": "10.0.0.5",
		"ec2.public_ipv4": "54.1.2.3", "os": "ubuntu"}, got)
}

// TestFactKeysMatchWeb keeps uptight-web's FACT_KEYS (the keys kept out of
// the Fleet Tags column) equal to agentproto.FactKeys, in order.
func TestFactKeysMatchWeb(t *testing.T) {
	require.Equal(t, agentproto.FactKeys, testutil.WebFactKeys(t))
}

// typeFixture is three agents and two outside checks with problems of
// several types: disk is down on h1 (twice) and h2 and warning on h3, cpu
// is warning on h1, pm2 is down on h1 and unknown on h2, the outside http
// check site is down; memory, systemd and zz-custom are all up.
func typeFixture() []CheckStatus {
	t0 := time.Date(2026, 11, 9, 12, 0, 0, 0, time.UTC)
	row := func(name, typ, agent string, s check.Status) CheckStatus {
		return CheckStatus{Name: name, Type: typ, Status: s, Since: &t0, AgentID: agent, Host: agent + ".example"}
	}
	site := row("site", "http", "", check.StatusDown)
	site.Host = "site.example"
	api := row("api", "http", "", check.StatusUp)
	api.Host = ""
	return []CheckStatus{
		row("h1:disk:/", "disk", "h1", check.StatusDown),
		row("h1:disk:/var", "disk", "h1", check.StatusDown),
		row("h1:cpu", "cpu", "h1", check.StatusWarning),
		row("h1:memory", "memory", "h1", check.StatusUp),
		row("h1:pm2:api", "pm2", "h1", check.StatusDown),
		row("h2:disk:/", "disk", "h2", check.StatusDown),
		row("h2:cpu", "cpu", "h2", check.StatusUp),
		row("h2:pm2:web", "pm2", "h2", check.StatusUnknown),
		row("h3:disk:/", "disk", "h3", check.StatusWarning),
		row("h3:systemd:x", "systemd", "h3", check.StatusUp),
		row("h3:custom", "zz-custom", "h3", check.StatusUp),
		site, api,
	}
}

func groupTitles(v DashboardView) []string {
	var out []string
	for _, g := range v.Groups {
		out = append(out, g.Title)
	}
	return out
}

func TestTypeTitle(t *testing.T) {
	for typ, want := range map[string]string{"disk": "Disk", "cpu": "CPU", "memory": "Memory", "io": "IO",
		"http": "HTTP", "pm2": "PM2", "systemd": "systemd", "agent": "Agent heartbeat", "zz-custom": "zz-custom",
		"<b>": "<b>", "": "No type"} {
		require.Equal(t, want, typeTitle(typ), typ)
	}
}

func TestHostsAffected(t *testing.T) {
	require.Zero(t, hostsAffected(nil))
	rows := []CheckStatus{
		{Status: check.StatusDown, AgentID: "a1", Host: "web1"},
		{Status: check.StatusWarning, AgentID: "a1", Host: "other"},
		{Status: check.StatusUnknown, AgentID: "a2"},
		{Status: check.StatusUp, AgentID: "a3"},
		{Status: check.StatusDown, Host: "site.example"},
		{Status: check.StatusDown, Host: "site.example"},
		{Status: check.StatusDown, Host: "a1"},
		{Status: check.StatusDown},
	}
	require.Equal(t, 4, hostsAffected(rows),
		"a1 and a2 by agent, site.example and a1 by host; up rows and rows without either do not count")
}

func TestTypeCounts(t *testing.T) {
	tc := typeCounts(typeFixture())
	var order []string
	for _, c := range tc {
		order = append(order, c.Type)
	}
	require.Equal(t, []string{"disk", "pm2", "http", "cpu", "memory", "systemd", "zz-custom"}, order,
		"most issues first, then most down, then title; types without issues stay listed")
	require.Equal(t, TypeCount{Type: "disk", Title: "Disk", HostsAffected: 3,
		Counts: StatusCounts{Total: 4, Warning: 1, Down: 3, Critical: 3}}, tc[0])
	require.Equal(t, TypeCount{Type: "pm2", Title: "PM2", HostsAffected: 2,
		Counts: StatusCounts{Total: 2, Down: 1, Unknown: 1}}, tc[1])
	require.Equal(t, TypeCount{Type: "http", Title: "HTTP", HostsAffected: 1,
		Counts: StatusCounts{Total: 2, Up: 1, Down: 1}}, tc[2], "an outside check counts its host")
	require.Equal(t, TypeCount{Type: "memory", Title: "Memory", Counts: StatusCounts{Total: 1, Up: 1}}, tc[4])

	require.NotNil(t, typeCounts(nil))
	require.Empty(t, typeCounts(nil))
}

func TestTypeProblems(t *testing.T) {
	got := typeProblems(typeCounts(typeFixture()))
	require.Equal(t, []TypeProblems{
		{Type: "disk", Title: "Disk", Down: 3, Warning: 1},
		{Type: "http", Title: "HTTP", Down: 1},
		{Type: "pm2", Title: "PM2", Down: 1},
		{Type: "cpu", Title: "CPU", Warning: 1},
	}, got, "most down, then most warning, then title; types with only up or unknown checks are left out")

	// A type with more warnings beats one with fewer at the same down count,
	// and the title breaks the remaining ties.
	got = typeProblems([]TypeCount{
		{Type: "b", Title: "B", Counts: StatusCounts{Down: 1, Warning: 1}},
		{Type: "a", Title: "A", Counts: StatusCounts{Down: 1}},
		{Type: "c", Title: "C", Counts: StatusCounts{Down: 1, Warning: 2}},
		{Type: "z", Title: "A", Counts: StatusCounts{Down: 1}},
		{Type: "u", Title: "U", Counts: StatusCounts{Unknown: 5, Up: 1}},
	})
	require.Equal(t, []string{"c", "b", "a", "z"}, func() []string {
		var out []string
		for _, p := range got {
			out = append(out, p.Type)
		}
		return out
	}())

	require.NotNil(t, typeProblems(nil))
	require.Empty(t, typeProblems(nil))

	v := buildDashboard(typeFixture(), nil, nil, DashboardQuery{View: "all", Sort: "problems", Types: []string{"cpu"},
		Statuses: []string{"up"}, Page: 1, PerPage: 50})
	require.Equal(t, typeProblems(typeCounts(typeFixture())), v.ByType, "by_type covers every row, whatever the filters")
	v = buildDashboard(nil, nil, nil, DashboardQuery{View: "server", Sort: "problems", Page: 1, PerPage: 50})
	require.NotNil(t, v.ByType)
}

func TestBuildDashboardTypeView(t *testing.T) {
	rows := typeFixture()
	q := DashboardQuery{View: "type", Sort: "problems", Page: 1, PerPage: 50}
	v := buildDashboard(rows, nil, nil, q)
	require.Equal(t, "type", v.View)
	require.Equal(t, 7, v.TotalGroups)
	require.Equal(t, []string{"Disk", "HTTP", "PM2", "CPU", "Memory", "systemd", "zz-custom"}, groupTitles(v))
	disk := v.Groups[0]
	require.Equal(t, "type:disk", disk.Key)
	require.Equal(t, "type", disk.Kind)
	require.Nil(t, disk.Agent)
	require.Equal(t, "down", disk.Status)
	require.Equal(t, "critical", disk.StatusLabel, "disk is down only through resource checks")
	require.Equal(t, StatusCounts{Total: 4, Warning: 1, Down: 3, Critical: 3}, disk.Counts)
	require.Equal(t, 3, disk.HostsAffected)
	require.False(t, disk.Collapsed)
	require.Len(t, disk.Rows, 4)
	require.Equal(t, check.StatusDown, disk.Rows[0].Status)
	pm2, _ := groupByKey(v, "type:pm2")
	require.Equal(t, "down", pm2.StatusLabel)
	require.Equal(t, 2, pm2.HostsAffected)
	mem, _ := groupByKey(v, "type:memory")
	require.True(t, mem.Collapsed, "an all-up type collapses")
	require.Zero(t, mem.HostsAffected)
	require.Len(t, v.TypeCounts, 7)

	b, err := json.Marshal(v)
	require.NoError(t, err)
	require.Contains(t, string(b), `"key":"type:disk","kind":"type","title":"Disk"`)
	require.Contains(t, string(b), `"hosts_affected":3`)
	require.Contains(t, string(b), `"type_counts":[{"type":"disk","title":"Disk","counts":{"total":4,"up":0,"warning":1,"down":3,"unknown":0,"critical":3},"hosts_affected":3}`)

	f := q
	f.Types, f.Statuses = []string{"disk"}, []string{"down"}
	v = buildDashboard(rows, nil, nil, f)
	require.Equal(t, 1, v.TotalGroups)
	require.Equal(t, 3, v.MatchedChecks)
	require.Equal(t, 3, v.Groups[0].RowsTotal)
	require.Equal(t, 4, v.Groups[0].Counts.Total, "counts cover every row of the type")
	require.Len(t, v.TypeCounts, 7, "type_counts ignores the filters")

	c := q
	c.Collapse = []string{"type:disk"}
	v = buildDashboard(rows, nil, nil, c)
	disk, _ = groupByKey(v, "type:disk")
	require.True(t, disk.Hidden)
	require.True(t, disk.Collapsed)
}

func TestBuildDashboardGroupSorts(t *testing.T) {
	rows := typeFixture()
	titles := func(view, sort string) []string {
		return groupTitles(buildDashboard(rows, nil, nil, DashboardQuery{View: view, Sort: sort, Page: 1, PerPage: 50}))
	}
	require.Equal(t, []string{"Disk", "PM2", "HTTP", "CPU", "Memory", "systemd", "zz-custom"}, titles("type", "issues"))
	require.Equal(t, []string{"Disk", "HTTP", "PM2", "CPU", "Memory", "systemd", "zz-custom"}, titles("type", "critical"))
	require.Equal(t, []string{"CPU", "Disk", "HTTP", "Memory", "PM2", "systemd", "zz-custom"}, titles("type", "warning"))
	require.Equal(t, []string{"Disk", "PM2", "CPU", "HTTP", "Memory", "systemd", "zz-custom"}, titles("type", "hosts"))

	// The same sorts work on the other grouped views.
	require.Equal(t, []string{"h1", "h2", "External checks", "h3"}, titles("server", "issues"))
	require.Equal(t, []string{"h1", "External checks", "h2", "h3"}, titles("server", "critical"))
	require.Equal(t, []string{"h1", "h3", "External checks", "h2"}, titles("server", "warning"))
	require.Equal(t, []string{"h1", "h2", "External checks", "h3"}, titles("server", "hosts"),
		"one host each: ties fall back to most issues, then title")

	// Rows inside a group, and the rows of view=all, sort as problems.
	v := buildDashboard(rows, nil, nil, DashboardQuery{View: "all", Sort: "hosts", Page: 1, PerPage: 100})
	require.Equal(t, check.StatusDown, v.Groups[0].Rows[0].Status)
	require.Equal(t, check.StatusUp, v.Groups[0].Rows[len(rows)-1].Status)
	require.Equal(t, 4, v.Groups[0].HostsAffected, "h1, h2, h3 and site.example")
	v = buildDashboard(rows, nil, nil, DashboardQuery{View: "type", Sort: "warning", Page: 1, PerPage: 50})
	cpu, _ := groupByKey(v, "type:cpu")
	require.Equal(t, "h1:cpu", cpu.Rows[0].Name)
}

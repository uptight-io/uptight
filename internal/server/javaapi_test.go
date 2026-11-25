package server

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/agents"
)

func javaItem(id, vendor, version, source string) agents.WaitingItem {
	return agents.WaitingItem{Kind: "java", Identity: id, Display: id, State: "running", Description: "pid 1",
		Vendor: vendor, Version: version, VendorSource: source}
}

// javaFixture is three servers: web1 (two java items, one watched by a
// discovered check, one ignored), web2 (one watched by an agent check) and
// db1 (no Output yet).
func javaFixture() ([]javaServer, map[string]agents.Output) {
	servers := []javaServer{{ID: "a2", Host: "web2"}, {ID: "a1", Host: "web1"}, {ID: "a3", Host: "db1"}}
	outs := map[string]agents.Output{
		"a1": {
			Java: []agents.WaitingItem{
				javaItem("orders.jar", "Eclipse Temurin", "17.0.9", agentproto.VendorSourceRelease),
				javaItem("batch.jar", "", "", ""),
			},
			Why: map[string]agents.Why{
				"java|orders.jar": {Action: "watch", Reason: agents.WhyDefault},
				"java|batch.jar":  {Action: "ignore", Reason: agents.WhyDecision},
			},
			Checks: []agents.CheckDef{
				{Name: "web1:agent", Source: "heartbeat"},
				{Name: "web1:java:orders.jar", Source: "discovered", Kind: "java", Identity: "orders.jar"},
				{Name: "web1:pm2:orders.jar", Source: "discovered", Kind: "pm2", Identity: "orders.jar"},
			},
		},
		"a2": {
			Java: []agents.WaitingItem{javaItem("billing.jar", "Azul Zulu", "21", agentproto.VendorSourcePath)},
			Why:  map[string]agents.Why{},
			Checks: []agents.CheckDef{
				{Name: "billing-up", Source: "agent_check", Kind: "java", Identity: "billing.jar"},
			},
		},
	}
	return servers, outs
}

func TestJavaRows(t *testing.T) {
	rows := javaRows(javaFixture())
	require.Equal(t, []JavaRow{
		{ServerID: "a1", Host: "web1", Identity: "batch.jar", Display: "batch.jar", State: "running", Description: "pid 1",
			Verdict: "ignore"},
		{ServerID: "a1", Host: "web1", Identity: "orders.jar", Display: "orders.jar", State: "running", Description: "pid 1",
			Vendor: "Eclipse Temurin", Version: "17.0.9", VendorSource: "release", Verdict: "watch", Watched: true,
			Check: "web1:java:orders.jar"},
		{ServerID: "a2", Host: "web2", Identity: "billing.jar", Display: "billing.jar", State: "running", Description: "pid 1",
			Vendor: "Azul Zulu", Version: "21", VendorSource: "path", Verdict: "waiting", Watched: true, Check: "billing-up"},
	}, rows)
	require.Equal(t, []JavaRow{}, javaRows(nil, nil), "never nil")
}

func TestBuildJavaFilters(t *testing.T) {
	rows := javaRows(javaFixture())
	q := func(raw string) JavaQuery {
		v, err := url.ParseQuery(raw)
		require.NoError(t, err)
		jq, err := parseJavaQuery(v)
		require.NoError(t, err)
		return jq
	}
	identities := func(v JavaView) []string {
		var out []string
		for _, r := range v.Rows {
			out = append(out, r.Identity)
		}
		return out
	}

	all := buildJava(rows, q(""))
	require.Equal(t, 3, all.Total)
	require.Equal(t, 3, all.Matched)
	require.Equal(t, 1, all.Page)
	require.Equal(t, javaPerPage, all.PerPage)
	require.Equal(t, []JavaVendorCount{{"", 1}, {"Azul Zulu", 1}, {"Eclipse Temurin", 1}}, all.Vendors)

	// vendor is case-insensitive; the counts ignore it
	v := buildJava(rows, q("vendor=azul+zulu"))
	require.Equal(t, []string{"billing.jar"}, identities(v))
	require.Equal(t, 1, v.Matched)
	require.Equal(t, all.Vendors, v.Vendors)
	require.Equal(t, []string{"batch.jar"}, identities(buildJava(rows, q("vendor=unknown"))))
	require.Empty(t, identities(buildJava(rows, q("vendor=Oracle"))))

	// host is a prefix; the counts follow it
	h := buildJava(rows, q("host=WEB1"))
	require.Equal(t, []string{"batch.jar", "orders.jar"}, identities(h))
	require.Equal(t, []JavaVendorCount{{"", 1}, {"Eclipse Temurin", 1}}, h.Vendors)
	require.Empty(t, identities(buildJava(rows, q("host=eb1"))))

	// q matches identity, vendor, version, check and host
	require.Equal(t, []string{"orders.jar"}, identities(buildJava(rows, q("q=temurin"))))
	require.Equal(t, []string{"billing.jar"}, identities(buildJava(rows, q("q=billing-up"))))
	require.Equal(t, []string{"orders.jar"}, identities(buildJava(rows, q("q=17.0"))))
	require.Equal(t, []string{"billing.jar"}, identities(buildJava(rows, q("q=web2"))))

	// paging
	p := buildJava(rows, q("per_page=2&page=2"))
	require.Equal(t, []string{"billing.jar"}, identities(p))
	require.Equal(t, 3, p.Matched)
	require.Equal(t, []JavaRow{}, buildJava(rows, q("page=9")).Rows)
}

func TestParseJavaQueryErrors(t *testing.T) {
	for raw, want := range map[string]error{
		"page=0":                             errInvalidPage,
		"per_page=201":                       errInvalidPerPage,
		"q=" + strings.Repeat("x", 257):      errInvalidJavaFilter,
		"host=" + strings.Repeat("x", 257):   errInvalidJavaFilter,
		"vendor=" + strings.Repeat("x", 257): errInvalidJavaFilter,
	} {
		v, err := url.ParseQuery(raw)
		require.NoError(t, err)
		_, err = parseJavaQuery(v)
		require.ErrorIs(t, err, want, raw)
	}
}

func TestVendorCountsOrder(t *testing.T) {
	require.Equal(t, []JavaVendorCount{{"B", 3}, {"", 1}, {"A", 1}},
		vendorCounts(map[string]int{"A": 1, "B": 3, "": 1}))
	require.Equal(t, []JavaVendorCount{}, vendorCounts(nil))
}

func TestCheckDetailDiscoveryJavaRuntime(t *testing.T) {
	lc := LiveCheck{Source: "discovered", AgentID: "a1", Kind: "java", Identity: "orders.jar"}
	out := agents.Output{
		Java: []agents.WaitingItem{javaItem("other.jar", "Azul Zulu", "", "path"),
			javaItem("orders.jar", "Eclipse Temurin", "17.0.9", "release")},
		Why: map[string]agents.Why{"java|orders.jar": {Action: "watch", Reason: agents.WhyDefault}},
	}
	d := discoveryOf(lc, out, true)
	require.Equal(t, "Eclipse Temurin", d.Vendor)
	require.Equal(t, "17.0.9", d.Version)
	require.Equal(t, "release", d.VendorSource)
	require.Equal(t, agents.WhyDefault, d.Reason)

	// a pm2 item of the same identity takes nothing from the java list
	lc.Kind = "pm2"
	require.Empty(t, discoveryOf(lc, out, true).Vendor)
}

// End to end: an agent's java runtime reaches GET /api/v1/java, the check
// detail's discovery block and the Discovered groups.
func TestJavaInventoryEndToEnd(t *testing.T) {
	e := newAgentEnv(t)
	java := func(id, vendor, version, source string) agentproto.InventoryItem {
		return agentproto.InventoryItem{Kind: "java", Identity: id, Display: id, State: "running",
			Description: "pid 42", Vendor: vendor, Version: version, VendorSource: source}
	}
	k1 := e.enroll(t, agentID(1), "web1")
	k2 := e.enroll(t, agentID(2), "web2")
	e.push(t, k1, pushReq(agentID(1), "web1", []agentproto.InventoryItem{
		java("orders.jar", "Eclipse Temurin", "17.0.9", "release"), pm2("worker")}))
	e.push(t, k2, pushReq(agentID(2), "web2", []agentproto.InventoryItem{
		java("orders.jar", "Azul Zulu", "21", "path"), java("old.jar", "", "", "")}))

	var view JavaView
	e.adminGet(t, "/api/v1/java", &view)
	require.Equal(t, 3, view.Total)
	require.Equal(t, []JavaVendorCount{{"", 1}, {"Azul Zulu", 1}, {"Eclipse Temurin", 1}}, view.Vendors)
	require.Len(t, view.Rows, 3)
	r := view.Rows[0]
	require.Equal(t, "web1", r.Host)
	require.Equal(t, agentID(1), r.ServerID)
	require.Equal(t, "orders.jar", r.Identity)
	require.Equal(t, "Eclipse Temurin", r.Vendor)
	require.Equal(t, "17.0.9", r.Version)
	require.Equal(t, "release", r.VendorSource)
	require.True(t, r.Watched, "java is watched by default")
	require.Equal(t, "web1:java:orders.jar", r.Check)

	e.adminGet(t, "/api/v1/java?vendor=azul%20zulu", &view)
	require.Len(t, view.Rows, 1)
	require.Equal(t, "web2", view.Rows[0].Host)
	code, body := admin(t, http.MethodGet, e.url+"/api/v1/java?page=0", "")
	require.Equal(t, http.StatusBadRequest, code)
	require.JSONEq(t, `{"error":"invalid page"}`, body)

	d, _ := e.discoveryOfCheck(t, "web2:java:orders.jar")
	require.NotNil(t, d.Discovery)
	require.Equal(t, "Azul Zulu", d.Discovery.Vendor)
	require.Equal(t, "path", d.Discovery.VendorSource)

	// ignored everywhere, the java group lists each host's runtime
	e.postDecision(t, `{"agent_id":"","kind":"java","identity":"orders.jar","action":"ignore"}`, "alice")
	var groups []DiscoveredGroup
	e.adminGet(t, "/api/v1/discovered?status=ignored", &groups)
	var g *DiscoveredGroup
	for i := range groups {
		if groups[i].Identity == "orders.jar" {
			g = &groups[i]
		}
	}
	require.NotNil(t, g)
	require.Equal(t, []JavaVendorCount{{"Azul Zulu", 1}, {"Eclipse Temurin", 1}}, g.Vendors)
	require.Len(t, g.Hosts, 2)
	require.Equal(t, DiscoveredHost{AgentID: agentID(1), DisplayHost: "web1", State: "running",
		Vendor: "Eclipse Temurin", Version: "17.0.9", VendorSource: "release"}, g.Hosts[0])
	e.adminGet(t, "/api/v1/java?vendor=unknown", &view)
	require.Len(t, view.Rows, 1)
	require.Equal(t, "old.jar", view.Rows[0].Identity)
	e.adminGet(t, "/api/v1/java?host=web1", &view)
	require.Len(t, view.Rows, 1)
	require.False(t, view.Rows[0].Watched, "ignored now")
	require.Equal(t, "ignore", view.Rows[0].Verdict)
}

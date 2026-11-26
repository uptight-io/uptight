package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/agents"
	"uptight.io/uptight/internal/store"
	"uptight.io/uptight/internal/testutil"
)

func TestParsePackagesQuery(t *testing.T) {
	q, err := parsePackagesQuery(url.Values{})
	require.NoError(t, err)
	require.Equal(t, PackagesQuery{Page: 1, PerPage: packagesPerPage}, q)

	q, err = parsePackagesQuery(url.Values{"q": {" ssl "}, "host": {"web"}, "version": {"1"}, "page": {"2"}, "per_page": {"10"}})
	require.NoError(t, err)
	require.Equal(t, PackagesQuery{Q: "ssl", Host: "web", Version: "1", Page: 2, PerPage: 10}, q)

	q, err = parsePackagesQuery(url.Values{"name": {"openssl"}})
	require.NoError(t, err)
	require.Equal(t, "openssl", q.Q, "q defaults to name")
	require.Equal(t, "openssl", q.Name)

	for _, v := range []url.Values{
		{"q": {strings.Repeat("x", 257)}}, {"name": {strings.Repeat("x", 257)}},
		{"host": {strings.Repeat("x", 257)}}, {"version": {strings.Repeat("x", 257)}},
		{"page": {"0"}}, {"per_page": {"x"}}, {"per_page": {"201"}},
	} {
		_, err := parsePackagesQuery(v)
		require.Error(t, err, v)
	}
	_, _, _, err = parseServerPackagesQuery(url.Values{"q": {strings.Repeat("x", 257)}})
	require.Error(t, err)
	sq, page, per, err := parseServerPackagesQuery(url.Values{"q": {" lib "}})
	require.NoError(t, err)
	require.Equal(t, "lib", sq)
	require.Equal(t, 1, page)
	require.Equal(t, serverPackagesPerPage, per)
}

func TestPackageScope(t *testing.T) {
	now := time.Now()
	list := []agents.AgentStatus{
		{Agent: store.Agent{ID: "c", DisplayHost: "web-2"}},
		{Agent: store.Agent{ID: "a", DisplayHost: "db-1"}},
		{Agent: store.Agent{ID: "b", DisplayHost: "Web-1"}},
		{Agent: store.Agent{ID: "d", DisplayHost: "web-3", RevokedAt: &now}},
	}
	require.Equal(t, []pkgServer{{"b", "Web-1"}, {"a", "db-1"}, {"c", "web-2"}}, packageScope(list, ""))
	require.Equal(t, []pkgServer{{"b", "Web-1"}, {"c", "web-2"}}, packageScope(list, "WEB"))
	require.Equal(t, []pkgServer{{"a", "db-1"}}, packageScope(list, "a"))
	require.Empty(t, packageScope(list, "web-3"), "a revoked agent is left out")
	require.NotNil(t, packageScope(nil, ""))
}

func TestVersionSpread(t *testing.T) {
	counts := []store.PackageVersionCount{
		{Version: "3.0.13-0ubuntu3.4", Servers: 2}, {Version: "1:2.0", Servers: 1},
		{Version: "3.0.13-0ubuntu3.10", Servers: 5}, {Version: "3.0.2~rc1", Servers: 1}, {Version: "3.0.2", Servers: 1},
	}
	require.Equal(t, []PackageVersion{
		{"1:2.0", 1}, {"3.0.13-0ubuntu3.10", 5}, {"3.0.13-0ubuntu3.4", 2}, {"3.0.2", 1}, {"3.0.2~rc1", 1},
	}, versionSpread(counts, 10), "newest first, the way dpkg compares")
	require.Len(t, versionSpread(counts, 2), 2)
	require.NotNil(t, versionSpread(nil, 2))
}

func TestPackageCoverage(t *testing.T) {
	scope := []pkgServer{{"a", "a"}, {"b", "b"}, {"c", "c"}, {"d", "d"}, {"e", "e"}}
	c := packageCoverage(scope, []store.PackageReportInfo{
		{AgentID: "a", Format: "dpkg", Count: 10, Indexed: true},
		{AgentID: "b", Format: "nix", Count: 10, Truncated: true},
		{AgentID: "c", Unsupported: "report_packages is false in agent.yaml"},
		{AgentID: "d", Unsupported: "macos has no supported package manager"},
	})
	require.Equal(t, PackageCoverage{Servers: 5, Reporting: 2, NoReport: 1, Truncated: 1, Building: 1, Unsupported: []PackageReason{
		{"macos has no supported package manager", 1}, {"report_packages is false in agent.yaml", 1},
	}}, c)
	c = packageCoverage(nil, nil)
	require.NotNil(t, c.Unsupported)
}

func TestBuildExactRows(t *testing.T) {
	at := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	rows := buildExactRows([]store.PackageItem{
		{AgentID: "a", Name: "bash", Version: "5.1", Arch: "amd64"},
		{AgentID: "b", Name: "bash", Version: "5.2", Arch: "amd64"},
		{AgentID: "a", Name: "bash", Version: "5.2", Arch: "amd64"},
	}, map[string]string{"a": "web-2", "b": "web-1"}, map[string]store.PackageReportInfo{"a": {Format: "dpkg", UpdatedAt: at}})
	require.Len(t, rows, 3)
	require.Equal(t, "web-1", rows[0].Host)
	require.Nil(t, rows[0].ReportedAt)
	require.Equal(t, "5.2", rows[1].Version, "newest first on one server")
	require.Equal(t, "5.1", rows[2].Version)
	require.Equal(t, "dpkg", rows[1].Format)
	require.Equal(t, at, *rows[1].ReportedAt)
}

// pushPackages pushes report as agent id's package report.
func (e *agentEnv) pushPackages(t *testing.T, key, id, host string, r agentproto.PackageReport) {
	t.Helper()
	req := pushReq(id, host, nil)
	req.Packages, req.PackagesHash = &r, agentproto.PackagesHash(r)
	e.push(t, key, req)
}

// TestPackagesAPI runs both routes on a database: three agents, two
// reporting packages and one that has report_packages off, one never
// reporting, then one retired.
func TestPackagesAPI(t *testing.T) {
	e := newAgentEnv(t)
	k1 := e.enroll(t, agentID(1), "web1")
	k2 := e.enroll(t, agentID(2), "web2")
	k3 := e.enroll(t, agentID(3), "db1")
	e.enroll(t, agentID(4), "mac1")
	ubuntu := func(pkgs ...agentproto.Package) agentproto.PackageReport {
		return agentproto.PackageReport{Format: "dpkg", OS: "ubuntu", Release: "24.04", Codename: "noble", Kernel: "6.8.0", Packages: pkgs}
	}
	ssl := func(v string) agentproto.Package {
		return agentproto.Package{Name: "libssl3t64", Version: v, Arch: "amd64", Source: "openssl"}
	}
	e.pushPackages(t, k1, agentID(1), "web1", ubuntu(ssl("3.0.13-0ubuntu3.4"), agentproto.Package{Name: "openssl", Version: "3.0.13-0ubuntu3.4", Arch: "amd64"},
		agentproto.Package{Name: "bash", Version: "5.2.21-2ubuntu4", Arch: "amd64"}))
	e.pushPackages(t, k2, agentID(2), "web2", ubuntu(ssl("3.0.13-0ubuntu3.5"), agentproto.Package{Name: "<script>", Version: "1", Arch: "all"}))
	e.pushPackages(t, k3, agentID(3), "db1", agentproto.PackageReport{Unsupported: "report_packages is false in agent.yaml"})

	var v PackagesView
	e.adminGet(t, "/api/v1/packages?q=ssl", &v)
	require.Equal(t, 2, v.Matched)
	require.Equal(t, PackageCoverage{Servers: 4, Reporting: 2, NoReport: 1,
		Unsupported: []PackageReason{{"report_packages is false in agent.yaml", 1}}}, v.Coverage)
	require.Equal(t, []PackageRow{
		{Name: "libssl3t64", Servers: 2, VersionCount: 2, Versions: []PackageVersion{{"3.0.13-0ubuntu3.5", 1}, {"3.0.13-0ubuntu3.4", 1}}},
		{Name: "openssl", Servers: 1, VersionCount: 1, Versions: []PackageVersion{{"3.0.13-0ubuntu3.4", 1}}},
	}, v.Packages)
	require.Nil(t, v.Exact)

	e.adminGet(t, "/api/v1/packages?name=libssl3t64", &v)
	require.Equal(t, "libssl3t64", v.Q)
	require.NotNil(t, v.Exact)
	require.Equal(t, 2, v.Exact.Servers)
	require.Equal(t, 2, v.Exact.RowsTotal)
	require.False(t, v.Exact.Truncated)
	require.Len(t, v.Exact.Rows, 2)
	r := v.Exact.Rows[0]
	require.Equal(t, agentID(1), r.ServerID)
	require.Equal(t, "web1", r.Host)
	require.Equal(t, "3.0.13-0ubuntu3.4", r.Version)
	require.Equal(t, "openssl", r.Source)
	require.Equal(t, "dpkg", r.Format)
	require.NotNil(t, r.ReportedAt)
	require.Equal(t, "web2", v.Exact.Rows[1].Host)

	// q equal to a name makes it the exact one; version and host narrow.
	e.adminGet(t, "/api/v1/packages?q=libssl3t64&version=3.0.13-0ubuntu3.5", &v)
	require.Equal(t, 1, v.Exact.RowsTotal)
	require.Equal(t, 2, v.Exact.Servers)
	require.Equal(t, "web2", v.Exact.Rows[0].Host)
	e.adminGet(t, "/api/v1/packages?q=libssl3t64&host=WEB2", &v)
	require.Equal(t, 1, v.Coverage.Servers)
	require.Equal(t, 1, v.Exact.Servers)
	require.Equal(t, []PackageRow{{Name: "libssl3t64", Servers: 1, VersionCount: 1,
		Versions: []PackageVersion{{"3.0.13-0ubuntu3.5", 1}}}}, v.Packages)

	// Paging: one name per page, the exact one first.
	e.adminGet(t, "/api/v1/packages?q=openssl&per_page=1", &v)
	require.Equal(t, 1, v.Matched)
	e.adminGet(t, "/api/v1/packages?per_page=2&page=2", &v)
	require.Equal(t, 4, v.Matched)
	require.Len(t, v.Packages, 2)
	require.Equal(t, []string{"libssl3t64", "openssl"}, []string{v.Packages[0].Name, v.Packages[1].Name})
	e.adminGet(t, "/api/v1/packages?q=nothing", &v)
	require.Zero(t, v.Matched)
	require.NotNil(t, v.Packages)
	require.Empty(t, v.Packages)

	// A name is data: JSON-encoded as any other string.
	code, body := admin(t, http.MethodGet, e.url+"/api/v1/packages?q=%3Cscript", "")
	require.Equal(t, http.StatusOK, code, body)
	require.Contains(t, body, `"name":"`+"\\u003cscript\\u003e"+`"`)

	code, body = admin(t, http.MethodGet, e.url+"/api/v1/packages?per_page=0", "")
	require.Equal(t, http.StatusBadRequest, code, body)

	// One server's packages.
	var sp ServerPackagesView
	e.adminGet(t, "/api/v1/servers/"+agentID(1)+"/packages?q=SSL&per_page=1", &sp)
	require.Equal(t, "web1", sp.Host)
	require.Equal(t, "1.0.0", sp.AgentVersion)
	require.True(t, sp.Reported)
	require.Equal(t, "dpkg", sp.Format)
	require.Equal(t, "ubuntu", sp.OS)
	require.Equal(t, "24.04", sp.Release)
	require.Equal(t, "noble", sp.Codename)
	require.Equal(t, 3, sp.Count)
	require.NotNil(t, sp.ReportedAt)
	require.Equal(t, 2, sp.Matched)
	require.Equal(t, []ServerPackage{{Name: "libssl3t64", Version: "3.0.13-0ubuntu3.4", Arch: "amd64", Source: "openssl"}}, sp.Packages)
	e.adminGet(t, "/api/v1/servers/"+agentID(1)+"/packages?q=SSL&per_page=1&page=2", &sp)
	require.Equal(t, "openssl", sp.Packages[0].Name)

	e.adminGet(t, "/api/v1/servers/"+agentID(3)+"/packages", &sp)
	require.True(t, sp.Reported)
	require.Empty(t, sp.Format)
	require.Equal(t, "report_packages is false in agent.yaml", sp.Unsupported)
	require.Empty(t, sp.Packages)

	e.adminGet(t, "/api/v1/servers/"+agentID(4)+"/packages", &sp)
	require.False(t, sp.Reported)
	require.Nil(t, sp.ReportedAt)
	require.NotNil(t, sp.Packages)

	code, body = admin(t, http.MethodGet, e.url+"/api/v1/servers/"+agentID(9)+"/packages", "")
	require.Equal(t, http.StatusNotFound, code, body)
	require.JSONEq(t, `{"error":"server not found"}`, body)
	code, body = admin(t, http.MethodGet, e.url+"/api/v1/servers/"+agentID(1)+"/packages?page=0", "")
	require.Equal(t, http.StatusBadRequest, code, body)

	// A new report replaces the rows.
	e.pushPackages(t, k1, agentID(1), "web1", ubuntu(ssl("3.0.13-0ubuntu3.5")))
	e.adminGet(t, "/api/v1/packages?name=libssl3t64", &v)
	require.Equal(t, []PackageVersion{{"3.0.13-0ubuntu3.5", 2}}, v.Exact.Versions)

	// find_package answers what the API does.
	cs := testutil.MCPSession(t, mcpURL(e.url), testMCPToken)
	res := testutil.MCPCall(t, cs, "find_package", map[string]any{"name": "libssl3t64", "host": "web"})
	require.False(t, res.IsError)
	code, body = admin(t, http.MethodGet, e.url+"/api/v1/packages?name=libssl3t64&host=web&per_page=50", "")
	require.Equal(t, http.StatusOK, code, body)
	require.JSONEq(t, body, testutil.MCPText(t, res, 0))
	require.Contains(t, body, `"server_id":"`+agentID(1)+`"`)

	// A retired agent's packages are gone from the search.
	code, body = admin(t, http.MethodDelete, e.url+"/api/v1/agents/"+agentID(2), "")
	require.Equal(t, http.StatusNoContent, code, body)
	e.adminGet(t, "/api/v1/packages?name=libssl3t64", &v)
	require.Equal(t, 1, v.Exact.Servers)
	require.Equal(t, 3, v.Coverage.Servers)
	code, _ = admin(t, http.MethodGet, e.url+"/api/v1/servers/"+agentID(2)+"/packages", "")
	require.Equal(t, http.StatusNotFound, code)

	// Rows left stale (by the upgrade, or an older central) are rebuilt in
	// the background: the search answers at once, counting the server as
	// building, and kicks the rebuild.
	_, err := e.st.Pool().Exec(t.Context(), `DELETE FROM agent_package_items; UPDATE agent_packages SET items_hash = ''`)
	require.NoError(t, err)
	e.adminGet(t, "/api/v1/packages?name=libssl3t64", &v)
	require.Equal(t, 1, v.Coverage.Building)
	require.Equal(t, 1, v.Coverage.Reporting)
	require.Nil(t, v.Exact, "the stale rows are not searched")
	require.Eventually(t, func() bool {
		e.adminGet(t, "/api/v1/packages?name=libssl3t64", &v)
		return v.Coverage.Building == 0 && v.Exact != nil && v.Exact.Servers == 1
	}, waitFor, tick)

	// A server's page rebuilds its own rows before it answers.
	_, err = e.st.Pool().Exec(t.Context(), `DELETE FROM agent_package_items WHERE agent_id = $1`, agentID(1))
	require.NoError(t, err)
	_, err = e.st.Pool().Exec(t.Context(), `UPDATE agent_packages SET items_hash = '' WHERE agent_id = $1`, agentID(1))
	require.NoError(t, err)
	e.adminGet(t, "/api/v1/servers/"+agentID(1)+"/packages", &sp)
	require.Equal(t, 1, sp.Matched)
	require.Equal(t, "libssl3t64", sp.Packages[0].Name)

	// A revoked agent's page lists nothing and says why; the search
	// leaves it out.
	code, body = admin(t, http.MethodPost, e.url+"/api/v1/agents/"+agentID(1)+"/revoke", "")
	require.Equal(t, http.StatusNoContent, code, body)
	sp = ServerPackagesView{}
	e.adminGet(t, "/api/v1/servers/"+agentID(1)+"/packages", &sp)
	require.True(t, sp.Revoked)
	require.False(t, sp.Reported)
	require.Equal(t, "web1", sp.Host)
	require.NotNil(t, sp.Packages)
	require.Empty(t, sp.Packages)
	e.adminGet(t, "/api/v1/packages?name=libssl3t64", &v)
	require.Nil(t, v.Exact)
	require.Equal(t, 2, v.Coverage.Servers)

	b, err := json.Marshal(PackagesView{})
	require.NoError(t, err)
	require.Contains(t, string(b), `"exact":null`)
}

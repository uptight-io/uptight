package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/edition"
	"uptight.io/uptight/internal/edition/editiontest"
	"uptight.io/uptight/internal/mcpserver"
	"uptight.io/uptight/internal/store"
	"uptight.io/uptight/internal/testutil"
)

// initBody is a 2025-06-18 initialize request.
const initBody = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18",` +
	`"capabilities":{},"clientInfo":{"name":"raw","version":"1"}}}`

func mcpURL(base string) string { return base + "/mcp" }

// mcpPost POSTs body as a JSON-RPC message to url, with Authorization set to
// auth unless it is "", then each name/value pair of headers.
func mcpPost(t *testing.T, url, auth, body string, headers ...string) (int, http.Header, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, resp.Header, string(b)
}

// mcpSampleArgs gives every required param of tl a value: the first enum
// value, 1 for an integer, "x" otherwise.
func mcpSampleArgs(tl mcpserver.Tool) map[string]any {
	args := map[string]any{}
	for _, p := range tl.Params {
		if !p.Required {
			continue
		}
		switch {
		case len(p.Enum) > 0:
			args[p.Name] = p.Enum[0]
		case p.Kind == mcpserver.KindInt:
			args[p.Name] = 1
		default:
			args[p.Name] = "x"
		}
	}
	return args
}

func buildArgs(t *testing.T, tl mcpserver.Tool, args map[string]any) (*http.Request, error) {
	t.Helper()
	b, err := json.Marshal(args)
	require.NoError(t, err)
	req, _, err := mcpserver.BuildRequest(t.Context(), tl, b, "mcp:t")
	return req, err
}

func TestMCPToolRoutesAreGETHandlers(t *testing.T) {
	e := newConfigEnv(t)
	mux := e.s.apiMux()
	require.Len(t, mcpserver.Tools, mcpToolCount)
	for _, tl := range mcpserver.Tools {
		require.True(t, strings.HasPrefix(tl.Route, "/api/v1/"), tl.Name)
		req, err := buildArgs(t, tl, mcpSampleArgs(tl))
		require.NoError(t, err, tl.Name)
		require.Equal(t, http.MethodGet, req.Method, tl.Name)
		_, pat := mux.Handler(req)
		require.Equal(t, "GET "+tl.Route, pat, tl.Name)
	}
}

func TestMCPHostileArgsStayOnRoute(t *testing.T) {
	e := newConfigEnv(t)
	mux := e.s.apiMux()
	hostile := []string{"../config/reload", "x/test", ".", "..", "x/../../config/reload", "%2e%2e", "a?b=1",
		"a#b", "x%2Ftest", " ", "\u0000", strings.Repeat("a", 2000)}
	for _, tl := range mcpserver.Tools {
		for _, p := range tl.Params {
			if !p.Path {
				continue
			}
			for _, v := range hostile {
				args := mcpSampleArgs(tl)
				args[p.Name] = v
				req, err := buildArgs(t, tl, args)
				if err != nil {
					continue
				}
				require.Equal(t, http.MethodGet, req.Method)
				_, pat := mux.Handler(req)
				require.Equal(t, "GET "+tl.Route, pat, "%s %s=%q: %s", tl.Name, p.Name, v, req.URL.EscapedPath())
			}
		}
	}
}

// TestMCPCannotRunNow pins that no MCP tool reaches POST
// /api/v1/checks/{name}/test (Test now, and Run now on agent checks): every
// tool request is a GET that resolves to its own GET route, whatever a path
// argument holds.
func TestMCPCannotRunNow(t *testing.T) {
	e := newConfigEnv(t)
	mux := e.s.apiMux()
	const runNow = "POST /api/v1/checks/{name}/test"
	post := httptest.NewRequest(http.MethodPost, "/api/v1/checks/web-1:pm2:worker/test", nil)
	_, pat := mux.Handler(post)
	require.Equal(t, runNow, pat, "the Run now route exists")
	for _, tl := range mcpserver.Tools {
		require.False(t, strings.HasSuffix(tl.Route, "/test"), tl.Name)
		for _, v := range []string{"web-1:pm2:worker/test", "x/test", "x%2Ftest", "../x/test", "x/test/"} {
			args := mcpSampleArgs(tl)
			for _, p := range tl.Params {
				if p.Path {
					args[p.Name] = v
				}
			}
			req, err := buildArgs(t, tl, args)
			if err != nil {
				continue
			}
			require.Equal(t, http.MethodGet, req.Method, tl.Name)
			_, pat := mux.Handler(req)
			require.NotEqual(t, runNow, pat, "%s %q", tl.Name, v)
			require.Equal(t, "GET "+tl.Route, pat, "%s %q: %s", tl.Name, v, req.URL.EscapedPath())
		}
	}
}

func TestMCPAuth(t *testing.T) {
	e := newConfigEnv(t)
	for _, auth := range []string{"", "Bearer " + testToken, "Bearer nope-nope-nope-nope"} {
		code, h, body := mcpPost(t, mcpURL(e.url), auth, initBody)
		require.Equal(t, http.StatusUnauthorized, code, auth)
		require.JSONEq(t, `{"error":"unauthorized"}`, body, auth)
		require.Equal(t, `Bearer realm="uptight-mcp"`, h.Get("WWW-Authenticate"))
	}
	code, body := get(t, e.url+"/api/v1/summary", testMCPToken)
	require.Equal(t, http.StatusUnauthorized, code, "an MCP token is not an API token")
	require.JSONEq(t, `{"error":"unauthorized","reason":"no_credentials"}`, body)

	code, _, body = mcpPost(t, mcpURL(e.url), "bearer "+testMCPToken, initBody)
	require.Equal(t, http.StatusOK, code, body)
	require.Contains(t, body, `"serverInfo"`)
}

func TestMCPOffIs404(t *testing.T) {
	e := newConfigEnv(t)
	e.s.sc.MCP = config.MCPConfig{}
	hs := httptest.NewServer(e.s.Handler())
	t.Cleanup(hs.Close)

	code, nope := get(t, hs.URL+"/nope", "")
	require.Equal(t, http.StatusNotFound, code)
	require.Equal(t, "404 page not found\n", nope)

	code, _, body := mcpPost(t, mcpURL(hs.URL), "Bearer "+testMCPToken, initBody)
	require.Equal(t, http.StatusNotFound, code)
	require.Equal(t, nope, body)
	code, body = get(t, mcpURL(hs.URL), "")
	require.Equal(t, http.StatusNotFound, code)
	require.Equal(t, nope, body)
}

// newMCPEnv is the config of TestConfigChannelsRedactSecrets plus the UI
// channel ui-hook. With incident, site fails until its incident is open and
// the incident's id is returned.
func newMCPEnv(t *testing.T, incident bool) (*cfgEnv, int64) {
	t.Helper()
	t.Setenv("UPTIGHT_SECRET_K", "resolved-header-value")
	e := newConfigEnvYAML(t, func(tgURL string) string {
		return "checks:\n" + checkYAML("site", tgURL) + `channels:
  - name: hook
    type: webhook
    url: http://127.0.0.1:9/hook?k=literal
    headers:
      X-K: ${secret:k}
alert_rules:
` + catchAll
	})
	code, body := e.do(t, http.MethodPost, "/api/v1/config/channels",
		specBody(t, "name: ui-hook\ntype: webhook\nurl: ${secret:k}\n"))
	require.Equal(t, http.StatusCreated, code, body)
	if !incident {
		return e, 0
	}
	e.tg.code.Store(http.StatusInternalServerError)
	require.Eventually(t, func() bool { _, ok := openIncidentMessage(t, e.st, "site"); return ok }, waitFor, tick)
	code, body = e.do(t, http.MethodGet, "/api/v1/incidents", "")
	require.Equal(t, http.StatusOK, code, body)
	var list struct {
		Items []IncidentView `json:"items"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &list), body)
	require.NotEmpty(t, list.Items)
	return e, list.Items[0].ID
}

// mcpDisabledVulns reports whether text is get_vulnerability's answer on
// the MCP test server, which has vulnerability detection off.
func mcpDisabledVulns(tool, text string) bool {
	return tool == "get_vulnerability" && strings.Contains(text, "vulnerability scanning is disabled")
}

// mcpNoServer reports whether text is get_server's answer on the MCP test
// server, which has no agents and so no servers: the route answered, with
// its 404.
func mcpNoServer(tool, text string) bool {
	return tool == "get_server" && strings.TrimSpace(text) == `{"error":"server not found"}`
}

// mcpToolArgs are the arguments TestMCPTools calls tool name with.
func mcpToolArgs(name string, incidentID int64) map[string]any {
	switch name {
	case "get_check", "check_results", "check_history":
		return map[string]any{"name": "site"}
	case "get_incident", "incident_escalation":
		return map[string]any{"id": incidentID}
	case "list_config":
		return map[string]any{"kind": "channels"}
	case "export_config":
		return map[string]any{"kind": "channels", "name": "ui-hook"}
	case "get_vulnerability":
		return map[string]any{"cve": "CVE-2024-6387"}
	case "get_server":
		return map[string]any{"id": agentID(1)}
	}
	return nil
}

func TestMCPTools(t *testing.T) {
	editiontest.With(t, edition.AuditLog)
	e, incID := newMCPEnv(t, true)
	cs := testutil.MCPSession(t, mcpURL(e.url), testMCPToken)

	parity := map[string]string{
		"list_config":        "/api/v1/config/channels",
		"list_services":      "/api/v1/services",
		"list_maintenance":   "/api/v1/maintenance",
		"list_status_pages":  "/api/v1/status-pages",
		"list_mutes":         "/api/v1/mutes",
		"audit_log":          "/api/v1/audit?limit=50",
		"list_agents":        "/api/v1/agents?limit=50",
		"list_servers":       "/api/v1/servers?per_page=50",
		"list_disks":         "/api/v1/inventory/disks?per_page=50",
		"list_containers":    "/api/v1/inventory/containers?per_page=50",
		"find_package":       "/api/v1/packages?per_page=50",
		"get_agent_upgrades": "/api/v1/agent-upgrades",
		"list_discovered":    "/api/v1/discovered?hosts_limit=20",
		"list_decisions":     "/api/v1/discovery/decisions",
		"config_status":      "/api/v1/config/status",
		"who_is_on_call":     "/api/v1/oncall",
	}
	texts := map[string]string{}
	for _, tl := range mcpserver.Tools {
		res := testutil.MCPCall(t, cs, tl.Name, mcpToolArgs(tl.Name, incID))
		text := testutil.MCPText(t, res, 0)
		if mcpDisabledVulns(tl.Name, text) || mcpNoServer(tl.Name, text) {
			continue
		}
		require.False(t, res.IsError, "%s: %s", tl.Name, text)
		texts[tl.Name] = text
		if tl.Name == "export_config" {
			// The export is a pasteable file: the object under its kind's key.
			var m map[string][]map[string]any
			require.NoError(t, yaml.Unmarshal([]byte(text), &m), text)
			require.Len(t, m["channels"], 1, text)
			require.Equal(t, "ui-hook", m["channels"][0]["name"])
			continue
		}
		var v any
		require.NoError(t, json.Unmarshal([]byte(text), &v), "%s: %s", tl.Name, text)
	}
	for name, route := range parity {
		code, body := admin(t, http.MethodGet, e.url+route, "")
		require.Equal(t, http.StatusOK, code, body)
		require.JSONEq(t, body, texts[name], name)
	}
	code, body := admin(t, http.MethodGet, e.url+"/api/v1/config/channels/ui-hook/export", "")
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, strings.TrimSuffix(body, "\n"), texts["export_config"])

	// check_history is not in parity: site runs every 200ms, so its counts
	// move between the two calls. Its shape must match the API's.
	type history struct {
		Range, Step string
		Buckets     []map[string]any
	}
	var viaMCP, viaAPI history
	require.NoError(t, json.Unmarshal([]byte(texts["check_history"]), &viaMCP))
	code, body = admin(t, http.MethodGet, e.url+"/api/v1/checks/site/history", "")
	require.Equal(t, http.StatusOK, code, body)
	require.NoError(t, json.Unmarshal([]byte(body), &viaAPI))
	require.Equal(t, viaAPI.Range, viaMCP.Range)
	require.Equal(t, viaAPI.Step, viaMCP.Step)
	require.NotEmpty(t, viaMCP.Buckets)
	require.NotEmpty(t, viaAPI.Buckets)
	keys := slices.Sorted(maps.Keys(viaAPI.Buckets[0]))
	require.Contains(t, keys, "max_value")
	require.Contains(t, keys, "max_value2")
	for _, b := range append(slices.Clone(viaMCP.Buckets), viaAPI.Buckets...) {
		require.Equal(t, keys, slices.Sorted(maps.Keys(b)))
		require.Nil(t, b["max_value"], "site is an http check")
		require.Nil(t, b["max_value2"])
	}
	var detail map[string]json.RawMessage
	var esc map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(texts["incident_escalation"]), &esc))
	require.JSONEq(t, "[]", string(esc["chains"]))
	require.Equal(t, strconv.FormatInt(incID, 10), string(esc["incident_id"]))
	require.NoError(t, json.Unmarshal([]byte(texts["get_check"]), &detail))
	require.Equal(t, "null", string(detail["disk_spec"]))

	var incs map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(texts["list_incidents"]), &incs))
	require.Contains(t, incs, "next_cursor")
	var items []json.RawMessage
	require.NoError(t, json.Unmarshal(incs["items"], &items))
	require.NotEmpty(t, items)

	res := testutil.MCPCall(t, cs, "get_check", map[string]any{"name": "nope"})
	require.True(t, res.IsError)
	require.JSONEq(t, `{"error":"check not found"}`, testutil.MCPText(t, res, 0))

	res = testutil.MCPCall(t, cs, "export_config", map[string]any{"kind": "channels", "name": "hook"})
	require.True(t, res.IsError)
	require.True(t, strings.HasPrefix(testutil.MCPText(t, res, 1), "The Uptight API answered HTTP 409 Conflict"),
		testutil.MCPText(t, res, 1))
}

func TestMCPSecretsStayScrubbed(t *testing.T) {
	e, _ := newMCPEnv(t, false)
	cs := testutil.MCPSession(t, mcpURL(e.url), testMCPToken)
	text := func(name string, args map[string]any) string {
		t.Helper()
		res := testutil.MCPCall(t, cs, name, args)
		s := testutil.MCPText(t, res, 0)
		require.False(t, res.IsError, s)
		for _, secret := range []string{"resolved-header-value", "literal", testMCPToken} {
			require.NotContains(t, s, secret, name)
		}
		return s
	}
	list := text("list_config", map[string]any{"kind": "channels"})
	require.Contains(t, list, "${secret:k}")
	require.Contains(t, list, "[redacted]")
	exp := text("export_config", map[string]any{"kind": "channels", "name": "ui-hook"})
	require.Contains(t, exp, "${secret:k}")
	text("get_check", map[string]any{"name": "site"})
	text("config_status", nil)
}

func TestMCPReadOnly(t *testing.T) {
	editiontest.With(t, edition.AuditLog)
	e, incID := newMCPEnv(t, true)
	ctx := context.Background()
	snapshot := func() string {
		t.Helper()
		rows, err := e.st.ListAudit(ctx, store.AuditFilter{Limit: 1000})
		require.NoError(t, err)
		code, channels := admin(t, http.MethodGet, e.url+"/api/v1/config/channels", "")
		require.Equal(t, http.StatusOK, code, channels)
		code, mutes := admin(t, http.MethodGet, e.url+"/api/v1/mutes", "")
		require.Equal(t, http.StatusOK, code, mutes)
		return fmt.Sprintf("audit rows %d\n%s\n%s", len(rows), channels, mutes)
	}
	before := snapshot()
	cs := testutil.MCPSession(t, mcpURL(e.url), testMCPToken)
	for range 2 {
		for _, tl := range mcpserver.Tools {
			res := testutil.MCPCall(t, cs, tl.Name, mcpToolArgs(tl.Name, incID))
			if text := testutil.MCPText(t, res, 0); mcpDisabledVulns(tl.Name, text) || mcpNoServer(tl.Name, text) {
				continue
			}
			require.False(t, res.IsError, "%s: %s", tl.Name, testutil.MCPText(t, res, 0))
		}
	}
	require.Equal(t, before, snapshot())
}

func TestMCPActor(t *testing.T) {
	sum, ok := mcpserver.ToolByName("summary")
	require.True(t, ok)
	req, _, err := mcpserver.BuildRequest(t.Context(), sum, nil, mcpserver.ActorPrefix+"alice")
	require.NoError(t, err)
	require.Equal(t, "mcp:alice", actor(req))
}

func TestMCPListMaintenanceIncludesWindows(t *testing.T) {
	e := newWindowEnv(t, windowOpts{})
	v := openWindowAs(t, jenkins, e.url, fclWindow)
	cs := testutil.MCPSession(t, mcpURL(e.url), testMCPToken)
	res := testutil.MCPCall(t, cs, "list_maintenance", nil)
	text := testutil.MCPText(t, res, 0)
	require.False(t, res.IsError, text)
	name := fmt.Sprintf("#%d", v.ID)
	require.Contains(t, text, `"`+name+`"`)
	var list listResponse[MaintenanceView]
	require.NoError(t, json.Unmarshal([]byte(text), &list), text)
	found := false
	for _, it := range list.Items {
		if it.Name == name {
			found = true
			require.Equal(t, "jenkins", it.CreatedBy)
		}
	}
	require.True(t, found, text)

	// The MCP server has no tool that writes a window.
	for _, tl := range mcpserver.Tools {
		require.NotContains(t, tl.Route, "/maintenance/windows", tl.Name)
	}
}

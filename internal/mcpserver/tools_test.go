package mcpserver

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/config"
)

func tool(t *testing.T, name string) Tool {
	t.Helper()
	tl, ok := ToolByName(name)
	require.True(t, ok, name)
	return tl
}

func build(t *testing.T, name string, args any) (*http.Request, []string, error) {
	t.Helper()
	var raw json.RawMessage
	switch a := args.(type) {
	case nil:
	case string:
		raw = json.RawMessage(a)
	default:
		b, err := json.Marshal(a)
		require.NoError(t, err)
		raw = b
	}
	return BuildRequest(context.Background(), tool(t, name), raw, "mcp:alice")
}

func mustBuild(t *testing.T, name string, args any) *http.Request {
	t.Helper()
	req, _, err := build(t, name, args)
	require.NoError(t, err)
	return req
}

func uiKindSlugs() []string {
	var s []string
	for _, k := range config.UIKinds {
		s = append(s, k.Slug)
	}
	return s
}

var wildcardRE = regexp.MustCompile(`\{([^}]+)\}`)

func TestToolRoutes(t *testing.T) {
	for _, tl := range Tools {
		require.True(t, strings.HasPrefix(tl.Route, "/api/v1/"), tl.Name)
		require.NotContains(t, tl.Route, " ", tl.Name)
		require.NotContains(t, tl.Route, "?", tl.Name)
		require.NotContains(t, tl.Route, "#", tl.Name)

		var wild, pathParams []string
		for _, m := range wildcardRE.FindAllStringSubmatch(tl.Route, -1) {
			wild = append(wild, m[1])
		}
		for _, p := range tl.Params {
			if p.Path {
				pathParams = append(pathParams, p.Name)
				require.True(t, p.Required, "%s %s", tl.Name, p.Name)
			}
		}
		sort.Strings(wild)
		sort.Strings(pathParams)
		require.Equal(t, wild, pathParams, tl.Name)
	}
	require.Equal(t, "/api/v1/cluster", tool(t, "cluster_status").Route)
	require.Equal(t, "/api/v1/maintenance", tool(t, "list_maintenance").Route)
	require.Equal(t, "/api/v1/status-pages", tool(t, "list_status_pages").Route)
	require.Equal(t, "/api/v1/discovery/decisions", tool(t, "list_decisions").Route)
	require.Equal(t, "/api/v1/oncall", tool(t, "who_is_on_call").Route)
	require.Equal(t, "/api/v1/agent-upgrades", tool(t, "get_agent_upgrades").Route)
	require.Empty(t, tool(t, "get_agent_upgrades").Params)
	require.Contains(t, tool(t, "list_agents").Description, "its upgrade state (ring, target version")
	require.Equal(t, "/api/v1/incidents/{id}/escalation", tool(t, "incident_escalation").Route)
	require.Contains(t, tool(t, "list_config").Description, "escalations, oncall")
}

func TestToolSchemas(t *testing.T) {
	for _, tl := range Tools {
		s := tl.InputSchema()
		require.Equal(t, "object", s["type"], tl.Name)
		require.Equal(t, false, s["additionalProperties"], tl.Name)
		props := s["properties"].(map[string]any)
		var keys, names, required []string
		for k := range props {
			keys = append(keys, k)
		}
		for _, p := range tl.Params {
			names = append(names, p.Name)
			if p.Required {
				required = append(required, p.Name)
			}
		}
		sort.Strings(keys)
		sort.Strings(names)
		require.Equal(t, names, keys, tl.Name)
		if len(required) == 0 {
			_, ok := s["required"]
			require.False(t, ok, tl.Name)
		} else {
			require.Equal(t, required, s["required"], tl.Name)
		}
		_, err := json.Marshal(s)
		require.NoError(t, err, tl.Name)
	}

	prop := func(name, param string) string {
		props := tool(t, name).InputSchema()["properties"].(map[string]any)
		b, err := json.Marshal(props[param])
		require.NoError(t, err)
		return string(b)
	}
	require.JSONEq(t, `{"type":"integer","minimum":1,"maximum":500,"default":50,
		"description":"maximum items to return (default 50, at most 500)"}`, prop("list_checks", "limit"))

	var kind map[string]any
	require.NoError(t, json.Unmarshal([]byte(prop("list_config", "kind")), &kind))
	var enum []string
	for _, v := range kind["enum"].([]any) {
		enum = append(enum, v.(string))
	}
	require.Equal(t, uiKindSlugs(), enum)

	var tag map[string]any
	require.NoError(t, json.Unmarshal([]byte(prop("dashboard", "tag")), &tag))
	require.Equal(t, "array", tag["type"])
	require.Equal(t, map[string]any{"type": "string"}, tag["items"])

	var id map[string]any
	require.NoError(t, json.Unmarshal([]byte(prop("get_incident", "id")), &id))
	require.Equal(t, "integer", id["type"])
}

func TestToolDescriptions(t *testing.T) {
	for _, tl := range Tools {
		if tl.Name == "get_check" {
			require.Contains(t, tl.Description, "run_from")
			require.Contains(t, tl.Description, "max_ms")
		}
		require.NotEmpty(t, tl.Title, tl.Name)
		require.GreaterOrEqual(t, len(tl.Description), 80, tl.Name)
		require.NotEmpty(t, tl.Narrow, tl.Name)
		for _, p := range tl.Params {
			require.NotEmpty(t, p.Description, "%s %s", tl.Name, p.Name)
		}
	}
}

func TestBuildRequestPathEscaping(t *testing.T) {
	require.Equal(t, "/api/v1/checks/a%20b%2Fc", mustBuild(t, "get_check", map[string]any{"name": "a b/c"}).URL.EscapedPath())
	require.Equal(t, "/api/v1/incidents/42", mustBuild(t, "get_incident", map[string]any{"id": 42}).URL.EscapedPath())
	require.Equal(t, "/api/v1/incidents/42", mustBuild(t, "get_incident", map[string]any{"id": "42"}).URL.EscapedPath())
	require.Equal(t, "/api/v1/config/channels/ui-hook/export",
		mustBuild(t, "export_config", map[string]any{"kind": "channels", "name": "ui-hook"}).URL.EscapedPath())
	req := mustBuild(t, "check_results", map[string]any{"name": "x", "limit": 10, "problems": true, "before": "2026-11-10T00:00:00Z"})
	require.Equal(t, "/api/v1/checks/x/results", req.URL.EscapedPath())
	require.Equal(t, "before=2026-11-10T00%3A00%3A00Z&limit=10&problems=1", req.URL.RawQuery)
	require.Equal(t, "/api/v1/checks/web-1:disk:var", mustBuild(t, "get_check", map[string]any{"name": "web-1:disk:var"}).URL.EscapedPath())
}

func TestBuildRequestQuery(t *testing.T) {
	require.Equal(t, "limit=50", mustBuild(t, "list_checks", map[string]any{}).URL.RawQuery)
	require.Equal(t, "limit=50&status=down%2Cwarning",
		mustBuild(t, "list_checks", `{"status":"down,warning","q":null}`).URL.RawQuery)
	require.Equal(t, "limit=50", mustBuild(t, "list_agents", map[string]any{}).URL.RawQuery)
	require.Equal(t, "hosts_limit=20", mustBuild(t, "list_discovered", map[string]any{}).URL.RawQuery)

	q := mustBuild(t, "dashboard", map[string]any{"tag": []string{"env:prod", "role:db"}, "expand": []string{"agent:x"},
		"collapse": []string{"external", "agent:y"}}).URL.Query()
	require.Equal(t, []string{"env:prod", "role:db"}, q["tag"])
	require.Equal(t, []string{"agent:x"}, q["expand"])
	require.Equal(t, []string{"external", "agent:y"}, q["collapse"])
	require.Equal(t, "10", q.Get("per_page"))
	for _, sort := range []string{"issues", "critical", "warning", "hosts"} {
		q = mustBuild(t, "dashboard", map[string]any{"view": "type", "sort": sort}).URL.Query()
		require.Equal(t, "type", q.Get("view"))
		require.Equal(t, sort, q.Get("sort"))
	}

	require.Equal(t, "", mustBuild(t, "list_mutes", map[string]any{"active": false}).URL.RawQuery)
	require.Equal(t, "active=1", mustBuild(t, "list_mutes", map[string]any{"active": true}).URL.RawQuery)
	require.Equal(t, "active=1", mustBuild(t, "list_mutes", map[string]any{"active": "true"}).URL.RawQuery)

	for _, args := range []any{nil, "null", map[string]any{}} {
		req := mustBuild(t, "summary", args)
		require.Equal(t, "", req.URL.RawQuery)
		require.Equal(t, "/api/v1/summary", req.URL.Path)
	}
}

func TestBuildRequestClamp(t *testing.T) {
	sent := func(tool, param string, args any) (string, []string) {
		t.Helper()
		req, notes, err := build(t, tool, args)
		require.NoError(t, err)
		return req.URL.Query().Get(param), notes
	}

	v, notes := sent("list_checks", "limit", map[string]any{"limit": 10000})
	require.Equal(t, "500", v)
	require.Equal(t, []string{"limit 10000 is outside 1..500; 500 was used."}, notes)
	v, notes = sent("list_checks", "limit", map[string]any{"limit": 0})
	require.Equal(t, "50", v)
	require.Equal(t, []string{"limit 0 is outside 1..500; 50 was used."}, notes)
	v, notes = sent("list_checks", "limit", map[string]any{"limit": -5})
	require.Equal(t, "50", v)
	require.Equal(t, []string{"limit -5 is outside 1..500; 50 was used."}, notes)
	for _, args := range []any{map[string]any{}, `{"limit":null}`} {
		v, notes = sent("list_checks", "limit", args)
		require.Equal(t, "50", v)
		require.Empty(t, notes)
	}
	v, notes = sent("list_checks", "limit", map[string]any{"limit": 7})
	require.Equal(t, "7", v)
	require.Empty(t, notes)

	for _, name := range []string{"check_results", "list_incidents", "audit_log", "list_agents"} {
		args := map[string]any{}
		if name == "check_results" {
			args["name"] = "x"
		}
		v, _ = sent(name, "limit", args)
		require.Equal(t, "50", v, name)
		args["limit"] = 501
		v, notes = sent(name, "limit", args)
		require.Equal(t, "500", v, name)
		require.Len(t, notes, 1, name)
	}

	v, _ = sent("dashboard", "per_page", map[string]any{"per_page": 1000})
	require.Equal(t, "200", v)
	v, _ = sent("dashboard", "per_page", map[string]any{"per_page": 0})
	require.Equal(t, "10", v)
	v, _ = sent("dashboard", "per_page", map[string]any{})
	require.Equal(t, "10", v)

	v, _ = sent("list_discovered", "hosts_limit", map[string]any{"hosts_limit": 9999})
	require.Equal(t, "500", v)
	v, _ = sent("list_discovered", "hosts_limit", map[string]any{"hosts_limit": 0})
	require.Equal(t, "20", v)
	v, _ = sent("list_discovered", "hosts_limit", map[string]any{})
	require.Equal(t, "20", v)
}

func TestBuildRequestRejects(t *testing.T) {
	long := strings.Repeat("a", 1025)
	cases := []struct {
		tool string
		args any
		err  string
	}{
		{"summary", `[1]`, "arguments must be a JSON object"},
		{"summary", `"x"`, "arguments must be a JSON object"},
		{"summary", `{"bogus":1}`, `unknown argument "bogus"`},
		{"get_check", `{}`, "name is required"},
		{"get_check", `{"name":null}`, "name is required"},
		{"get_check", map[string]any{"name": ""}, "invalid name"},
		{"get_check", map[string]any{"name": "."}, "invalid name"},
		{"get_check", map[string]any{"name": ".."}, "invalid name"},
		{"get_check", map[string]any{"name": "a\u0000b"}, "invalid name"},
		{"get_check", map[string]any{"name": "a\nb"}, "invalid name"},
		{"get_check", map[string]any{"name": long}, "invalid name"},
		{"get_check", map[string]any{"name": 5}, "name must be a string"},
		{"list_checks", map[string]any{"limit": "abc"}, "limit must be an integer"},
		{"list_checks", map[string]any{"limit": 1.5}, "limit must be an integer"},
		{"list_checks", map[string]any{"limit": true}, "limit must be an integer"},
		{"dashboard", map[string]any{"view": "grid"}, "view must be one of server, service, type, all"},
		{"dashboard", map[string]any{"sort": "most"},
			"sort must be one of problems, name, type, change, issues, critical, warning, hosts"},
		{"list_config", map[string]any{"kind": "secrets"},
			"kind must be one of checks, channels, alert-rules, escalations, oncall, services, discovery-rules, tag-rules, maintenance, status-pages"},
		{"dashboard", map[string]any{"tag": "x"}, "tag must be an array of strings"},
		{"dashboard", map[string]any{"tag": []any{"x", 1}}, "tag must be an array of strings"},
		{"check_results", map[string]any{"name": "x", "problems": "maybe"}, "problems must be true or false"},
		{"list_checks", map[string]any{"q": long}, "q is too long"},
		{"list_checks", map[string]any{"q": 5}, "q must be a string"},
		{"dashboard", map[string]any{"tag": []any{strings.Repeat("a", 600), strings.Repeat("b", 600)}}, "tag is too long"},
	}
	for _, c := range cases {
		_, _, err := build(t, c.tool, c.args)
		require.Error(t, err, "%s %v", c.tool, c.args)
		require.Contains(t, err.Error(), c.err, "%s %v", c.tool, c.args)
	}
}

// TestBuildRequestLimitsArePerArgument pins that maxArgLen caps each
// argument, not the encoded query string: several values just under the cap
// together build a query far longer than maxArgLen.
func TestBuildRequestLimitsArePerArgument(t *testing.T) {
	v := strings.Repeat("a", maxArgLen)
	req, _, err := build(t, "list_checks", map[string]any{"q": v, "env": v, "owner": v})
	require.NoError(t, err)
	require.Greater(t, len(req.URL.RawQuery), 3*maxArgLen)
	require.Equal(t, v, req.URL.Query().Get("q"))
	require.Equal(t, v, req.URL.Query().Get("env"))
	require.Equal(t, v, req.URL.Query().Get("owner"))
}

type ctxKey struct{}

func TestBuildRequestHeaders(t *testing.T) {
	ctx := context.WithValue(context.Background(), ctxKey{}, "v")
	req, notes, err := BuildRequest(ctx, tool(t, "get_check"), json.RawMessage(`{"name":"x"}`), "mcp:alice")
	require.NoError(t, err)
	require.Empty(t, notes)
	require.Equal(t, "GET", req.Method)
	require.True(t, req.Body == nil || req.Body == http.NoBody)
	require.Equal(t, "mcp", req.RemoteAddr)
	require.Equal(t, http.Header{"X-Forwarded-User": {"mcp:alice"}}, req.Header)
	require.Equal(t, "v", req.Context().Value(ctxKey{}))
}

func TestToolDescriptionsMentionHost(t *testing.T) {
	require.Contains(t, tool(t, "get_check").Description, "host_spec")
	require.Contains(t, tool(t, "get_check").Description, "cpu, memory and io")
	require.Contains(t, tool(t, "check_results").Description, "disk or host measurement")
	require.Contains(t, tool(t, "check_history").Description, "cpu, memory and io")
	require.Contains(t, tool(t, "list_discovered").Description, "cpu")
}

func TestToolDescriptionsMentionIP(t *testing.T) {
	d := tool(t, "list_agents").Description
	require.Contains(t, d, "ip (the server's primary private IPv4)")
	require.Contains(t, d, "ec2.public_ipv4")
	require.Contains(t, d, "tag=ip:")
}

func TestBuildCheckResultsWindow(t *testing.T) {
	q := mustBuild(t, "check_results", map[string]any{"name": "x", "from": "2026-11-10T14:00:00Z", "to": "2026-11-10T15:00:00Z"}).URL.Query()
	require.Equal(t, "2026-11-10T14:00:00Z", q.Get("from"))
	require.Equal(t, "2026-11-10T15:00:00Z", q.Get("to"))
}

func TestToolDescriptionsMentionLabels(t *testing.T) {
	for _, name := range []string{"list_checks", "get_check", "dashboard", "check_results"} {
		require.Contains(t, tool(t, name).Description, "status_label", name)
	}
	require.Contains(t, tool(t, "dashboard").Description, "counts.critical")
	require.Contains(t, tool(t, "dashboard").Description, "type_counts")
	require.Contains(t, tool(t, "dashboard").Description, "hosts_affected")
	require.Contains(t, tool(t, "check_history").Description, "peak_level_label")
	for _, name := range []string{"list_incidents", "get_incident"} {
		require.Contains(t, tool(t, name).Description, "level_label", name)
		require.Contains(t, tool(t, name).Description, "unrelated to level_label", name)
	}
	require.Contains(t, tool(t, "get_incident").Description, "timeline entries carry level_label")
	for _, name := range []string{"list_checks", "dashboard"} {
		var status string
		for _, p := range tool(t, name).Params {
			if p.Name == "status" {
				status = p.Description
			}
		}
		require.Contains(t, status, "critical is a label, not a status", name)
		require.Contains(t, status, "status=down", name)
	}
}

func TestToolDescriptionsMentionIntermittent(t *testing.T) {
	for _, name := range []string{"get_check", "list_checks", "dashboard", "list_incidents", "get_incident", "summary"} {
		require.Contains(t, tool(t, name).Description, "INTERMITTENT", name)
	}
	require.Contains(t, tool(t, "get_check").Description, "settings.intermittent")
	for _, name := range []string{"list_incidents", "get_incident"} {
		require.Contains(t, tool(t, name).Description, "kind (status, or intermittent", name)
	}
}

func TestServerTools(t *testing.T) {
	require.Equal(t, "/api/v1/servers", tool(t, "list_servers").Route)
	require.Equal(t, "/api/v1/servers/{id}", tool(t, "get_server").Route)
	require.Contains(t, tool(t, "list_servers").Description, `source is "agent"`)

	q := mustBuild(t, "list_servers", map[string]any{}).URL.Query()
	require.Equal(t, "50", q.Get("per_page"))
	require.Len(t, q, 1)
	q = mustBuild(t, "list_servers", map[string]any{"sort": "last_seen", "status": "down,warning", "q": "web",
		"page": 2, "per_page": 999}).URL.Query()
	require.Equal(t, "last_seen", q.Get("sort"))
	require.Equal(t, "down,warning", q.Get("status"))
	require.Equal(t, "web", q.Get("q"))
	require.Equal(t, "2", q.Get("page"))
	require.Equal(t, "200", q.Get("per_page"))
	_, _, err := build(t, "list_servers", map[string]any{"sort": "change"})
	require.Error(t, err)

	id := "0123456789abcdef0123456789abcdef"
	require.Equal(t, "/api/v1/servers/"+id, mustBuild(t, "get_server", map[string]any{"id": id}).URL.EscapedPath())
	require.Equal(t, "/api/v1/servers/a%2Fb", mustBuild(t, "get_server", map[string]any{"id": "a/b"}).URL.EscapedPath())
	_, _, err = build(t, "get_server", map[string]any{})
	require.ErrorContains(t, err, "id is required")
}

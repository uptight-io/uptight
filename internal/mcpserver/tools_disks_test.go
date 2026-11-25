package mcpserver

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestDiskTool: list_disks is a read-only GET of the disk inventory with
// the API's own parameters.
func TestDiskTool(t *testing.T) {
	tl := tool(t, "list_disks")
	require.Equal(t, "/api/v1/inventory/disks", tl.Route)
	require.Contains(t, tl.Description, "threshold_source")
	require.Contains(t, tl.Description, "discovery_rule")
	require.Contains(t, tl.Description, "server_id (for get_server)")

	q := mustBuild(t, "list_disks", map[string]any{}).URL.Query()
	require.Equal(t, "50", q.Get("per_page"))
	require.Len(t, q, 1)
	q = mustBuild(t, "list_disks", map[string]any{"sort": "free", "status": "down,warning", "q": "/var",
		"page": 2, "per_page": 999}).URL.Query()
	require.Equal(t, "free", q.Get("sort"))
	require.Equal(t, "down,warning", q.Get("status"))
	require.Equal(t, "/var", q.Get("q"))
	require.Equal(t, "2", q.Get("page"))
	require.Equal(t, "200", q.Get("per_page"))
	for _, s := range []string{"used", "free", "host", "mount"} {
		require.Equal(t, s, mustBuild(t, "list_disks", map[string]any{"sort": s}).URL.Query().Get("sort"))
	}
	_, _, err := build(t, "list_disks", map[string]any{"sort": "problems"})
	require.Error(t, err)
	_, _, err = build(t, "list_disks", map[string]any{"limit": 10})
	require.ErrorContains(t, err, "unknown argument")

	schema := tl.InputSchema()
	props := schema["properties"].(map[string]any)
	require.ElementsMatch(t, []string{"sort", "status", "q", "page", "per_page"}, keys(props))
	require.NotContains(t, schema, "required")
}

func keys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

package mcpserver

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestContainerTool: list_containers is a read-only GET of the container
// inventory with the API's own parameters.
func TestContainerTool(t *testing.T) {
	tl := tool(t, "list_containers")
	require.Equal(t, "/api/v1/inventory/containers", tl.Route)
	require.Contains(t, tl.Description, "server_id (for get_server)")
	require.Contains(t, tl.Description, "check (the check name, for get_check)")
	require.NotEmpty(t, tl.Narrow)

	q := mustBuild(t, "list_containers", map[string]any{}).URL.Query()
	require.Equal(t, "50", q.Get("per_page"))
	require.Len(t, q, 1)
	q = mustBuild(t, "list_containers", map[string]any{"sort": "restarts", "status": "down,warning",
		"state": "running", "health": "unhealthy", "verdict": "watch", "server": "a1", "host": "app-", "project": "shop",
		"image": "oauth2-proxy/*", "q": "web", "page": 2, "per_page": 999}).URL.Query()
	for k, v := range map[string]string{"sort": "restarts", "status": "down,warning", "state": "running",
		"health": "unhealthy", "verdict": "watch", "server": "a1", "host": "app-", "project": "shop", "image": "oauth2-proxy/*",
		"q": "web", "page": "2", "per_page": "200"} {
		require.Equal(t, v, q.Get(k), k)
	}
	for _, s := range []string{"status", "host", "name", "image", "restarts"} {
		require.Equal(t, s, mustBuild(t, "list_containers", map[string]any{"sort": s}).URL.Query().Get("sort"))
	}
	_, _, err := build(t, "list_containers", map[string]any{"sort": "used"})
	require.Error(t, err)
	_, _, err = build(t, "list_containers", map[string]any{"limit": 10})
	require.ErrorContains(t, err, "unknown argument")

	schema := tl.InputSchema()
	props := schema["properties"].(map[string]any)
	require.ElementsMatch(t, []string{"sort", "status", "state", "health", "verdict", "server", "host", "project", "image",
		"q", "page", "per_page"}, keys(props))
	require.NotContains(t, schema, "required")
}

package mcpserver

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestPackageTool: find_package is a read-only GET of the package
// inventory with the API's own parameters.
func TestPackageTool(t *testing.T) {
	tl := tool(t, "find_package")
	require.Equal(t, "/api/v1/packages", tl.Route)
	for _, s := range []string{"report_packages: false", "server_id (for get_server)", "coverage", "NixOS",
		"not macOS, Windows or FreeBSD", "rows_total"} {
		require.Contains(t, tl.Description, s)
	}

	q := mustBuild(t, "find_package", map[string]any{}).URL.Query()
	require.Equal(t, "50", q.Get("per_page"))
	require.Len(t, q, 1)
	q = mustBuild(t, "find_package", map[string]any{"q": "ssl", "name": "openssl", "host": "web-",
		"version": "3.0.13-0ubuntu3.4", "page": 2, "per_page": 999}).URL.Query()
	require.Equal(t, "ssl", q.Get("q"))
	require.Equal(t, "openssl", q.Get("name"))
	require.Equal(t, "web-", q.Get("host"))
	require.Equal(t, "3.0.13-0ubuntu3.4", q.Get("version"))
	require.Equal(t, "2", q.Get("page"))
	require.Equal(t, "200", q.Get("per_page"))
	_, _, err := build(t, "find_package", map[string]any{"limit": 10})
	require.ErrorContains(t, err, "unknown argument")

	schema := tl.InputSchema()
	props := schema["properties"].(map[string]any)
	require.ElementsMatch(t, []string{"q", "name", "host", "version", "page", "per_page"}, keys(props))
	require.NotContains(t, schema, "required")
}

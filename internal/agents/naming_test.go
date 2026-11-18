package agents

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSlug(t *testing.T) {
	require.Equal(t, "opt-app-server.js", Slug("/opt/App/Server.js"))
	require.Equal(t, "billing-svc.jar", Slug("billing-svc.jar"))
	require.Equal(t, "x", Slug(""))
	require.Equal(t, "x", Slug("///"))
	require.Len(t, Slug(strings.Repeat("a", 200)), 80)
}

func TestNameBuilders(t *testing.T) {
	require.Equal(t, "h:node:opt-a.js", DiscoveredName("h", "node", "/opt/a.js"))
	require.Equal(t, "h:disk", AgentCheckName("h", "disk"))
	require.Equal(t, "h:agent", HeartbeatName("h"))
}

func TestDisambiguate(t *testing.T) {
	out := Disambiguate(map[string]string{
		"/a/b.js": "h:node:a-b.js",
		"/a-b.js": "h:node:a-b.js",
		"/c.js":   "h:node:c.js",
	})
	require.Len(t, out, 3)
	require.NotEqual(t, out["/a/b.js"], out["/a-b.js"])
	require.True(t, strings.HasPrefix(out["/a/b.js"], "h:node:a-b.js-"))
	require.True(t, strings.HasPrefix(out["/a-b.js"], "h:node:a-b.js-"))
	require.Equal(t, "h:node:c.js", out["/c.js"])
}

func TestDiscoveredNameDisk(t *testing.T) {
	for mount, want := range map[string]string{
		"/":               "app-01:disk:root",
		"/var":            "app-01:disk:var",
		"/root":           "app-01:disk:root-dir",
		"/var/lib/docker": "app-01:disk:var-lib-docker",
		"/mnt/My Data":    "app-01:disk:mnt-my-data",
		"/boot/efi":       "app-01:disk:boot-efi",
	} {
		require.Equal(t, want, DiscoveredName("app-01", "disk", mount), mount)
	}
	require.Equal(t, "app-01:pm2:api", DiscoveredName("app-01", "pm2", "api"))
	require.Equal(t, "app-01:pm2:root", DiscoveredName("app-01", "pm2", "root"), "only disks rename root")
}

func TestDiscoveredNameHost(t *testing.T) {
	for _, k := range []string{"cpu", "memory", "io"} {
		require.Equal(t, "app-01:"+k, DiscoveredName("app-01", k, k))
	}
	require.Equal(t, "app-01:cpu:x", DiscoveredName("app-01", "cpu", "x"), "only identity == kind is shortened")
	require.Equal(t, "app-01:pm2:cpu", DiscoveredName("app-01", "pm2", "cpu"))
}

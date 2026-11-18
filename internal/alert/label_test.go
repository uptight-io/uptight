package alert

import (
	"testing"

	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/config"
	"github.com/brandonmc21/uptight/internal/testutil"
	"github.com/stretchr/testify/require"
)

// TestResourceTypesMatchWeb pins the web UI's RESOURCE_TYPES to
// config.ResourceCheckTypes, so Go and JS label the same types critical.
func TestResourceTypesMatchWeb(t *testing.T) {
	require.Equal(t, config.ResourceCheckTypes, testutil.WebResourceTypes(t))
}

func TestLevelLabel(t *testing.T) {
	require.Equal(t, "critical", LabelCritical)
	for _, tc := range []struct {
		typ  string
		s    check.Status
		want string
	}{
		{"disk", check.StatusDown, "critical"},
		{"cpu", check.StatusDown, "critical"},
		{"memory", check.StatusDown, "critical"},
		{"io", check.StatusDown, "critical"},

		{"disk", check.StatusWarning, "warning"},
		{"disk", check.StatusUp, "up"},
		{"disk", check.StatusUnknown, "unknown"},
		{"cpu", check.StatusWarning, "warning"},

		{"http", check.StatusDown, "down"},
		{"http-flow", check.StatusDown, "down"},
		{"pm2", check.StatusDown, "down"},
		{"systemd", check.StatusDown, "down"},
		{"agent", check.StatusDown, "down"},
		{"agent-tcp", check.StatusDown, "down"},
		{"agent-http", check.StatusDown, "down"},
		{"internal", check.StatusDown, "down"},
		{"", check.StatusDown, "down"},
		{"Disk", check.StatusDown, "down"},
	} {
		require.Equal(t, tc.want, LevelLabel(tc.typ, tc.s), "%s %s", tc.typ, tc.s)
	}
}

package discover

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agentproto"
)

// The remediation unit is an idle oneshot like the upgrade unit: never
// listed as waiting, never watched.
func TestSystemdInventoryIgnoresRemediateUnit(t *testing.T) {
	inv := SystemdInventory([]Unit{
		{"uptight-agent-remediate.service", "loaded", "inactive", "dead", "Uptight agent vulnerability remediation"},
	})
	require.Len(t, inv, 1)
	require.Equal(t, agentproto.StateIgnoredBuiltin, inv[0].State)
}

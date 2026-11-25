//go:build !pro

package agents

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/config"
)

// TestPlanRolloutIgnoresRings: the open source build plans no ring, so a
// configured ring upgrades nothing and every agent is in no ring.
func TestPlanRolloutIgnoresRings(t *testing.T) {
	now := time.Date(2026, 3, 2, 12, 0, 0, 0, time.UTC)
	rings := []config.AgentUpgradeRing{upRing("all", rHostAll, rCanary(0))}
	ro := PlanRollout(rings, "0.8.1", []RolloutAgent{upAgent("web-01", "0.8.0"), upAgent("web-02", "0.8.0")}, now)
	require.Empty(t, ro.Rings)
	require.Equal(t, 2, ro.Unmatched)
	require.Len(t, ro.Agents, 2)
	for id, up := range ro.Agents {
		require.Equal(t, UpgradeNone, up.State, id)
		require.Empty(t, up.Send, id)
	}
}

// TestPlanRolloutCommunityManual: the open source build's Fleet shows why
// an agent does not upgrade by itself.
func TestPlanRolloutCommunityManual(t *testing.T) {
	now := time.Date(2026, 3, 2, 12, 0, 0, 0, time.UTC)
	ro := PlanRollout(nil, "0.10.1", []RolloutAgent{
		upAgent("off", "0.10.0", aAutoOff),
		upAgent("nokey", "0.10.0", aUnsupported("this build has no release key")),
		upAgent("ok", "0.10.0"),
	}, now)
	require.Equal(t, UpgradeDisabled, ro.Agents["off"].State)
	require.Equal(t, "auto_upgrade: false in agent.yaml", ro.Agents["off"].Reason)
	require.Equal(t, UpgradeUnmanaged, ro.Agents["nokey"].State)
	require.Equal(t, "this build has no release key", ro.Agents["nokey"].Reason)
	require.Equal(t, UpgradeNone, ro.Agents["ok"].State)
}

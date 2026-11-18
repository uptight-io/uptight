//go:build !pro

package agents

import (
	"slices"
	"time"

	"github.com/brandonmc21/uptight/internal/config"
)

// PlanRollout decides every agent's upgrade state. The open source build
// has no upgrade rings (the Pro edition plans them): the agent_upgrades
// rings of the config are ignored, every agent is in no ring and only a
// manual Upgrade now is followed. It is pure: now is the only clock, and
// agents is not modified.
func PlanRollout(_ []config.AgentUpgradeRing, central string, agents []RolloutAgent, now time.Time) Rollout {
	out := Rollout{CentralVersion: central, Rings: []RingStatus{}, Agents: make(map[string]AgentUpgrade, len(agents))}
	sorted := slices.Clone(agents)
	slices.SortStableFunc(sorted, byHost)
	for _, a := range sorted {
		out.Unmatched++
		out.Agents[a.ID] = planUnmatched(a, now)
	}
	return out
}

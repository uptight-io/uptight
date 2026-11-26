package kinds

import (
	"time"

	"uptight.io/uptight/internal/agentproto"
)

// HostSince is the first agent release that runs cpu, memory and io
// checks (0.6.0).
const HostSince = "0.6.0"

// The original kinds register through a package variable, so they precede
// every kind a feature file registers from init.
var _ = registerBuiltin()

func registerBuiltin() bool {
	process := func(name string, verdict func(agentproto.InventoryItem) Verdict) Kind {
		return Kind{Name: name, Discovery: true, AgentCheck: true, Runs: RunsGlob, HealthURL: true, Expect: true,
			DefaultVerdict: verdict}
	}
	waiting := func(agentproto.InventoryItem) Verdict { return Verdict{Action: ActionWaiting} }
	Register(
		process("pm2", nil),
		process("java", nil),
		process("node", nil),
		// systemd units wait for a decision: a host runs dozens.
		process("systemd", waiting),
		Kind{Name: "tcp", CheckType: "agent-tcp", AgentCheck: true, Expect: true},
		Kind{Name: "http", CheckType: "agent-http", AgentCheck: true, Expect: true},
		// Resource checks measure over minutes: every 60s, down after 2.
		Kind{Name: "disk", Discovery: true, AgentCheck: true, Interval: time.Minute, FailThreshold: 2},
	)
	for _, k := range agentproto.HostKinds {
		Register(Kind{Name: k, Discovery: true, AgentCheck: true, FixedIdentity: true, MinAgent: HostSince,
			DefaultSeverity: "critical", Interval: time.Minute, FailThreshold: 2})
	}
	return true
}

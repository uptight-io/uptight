package kinds

import (
	"time"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/check"
)

// ContainersSince is the first agent release that runs container and
// container-runtime checks. It must equal the release VERSION that first
// ships them: scripts/build.sh refuses to build a VERSION older than it
// (TestMinAgentReleased), so bump the Makefile's VERSION with it.
const ContainersSince = "0.10.0"

// The systemd units a container-runtime item of RuntimeDocker covers: with
// the daemon watched as <host>:docker-daemon, they default to ignored.
var dockerUnits = []string{"docker.service", "containerd.service"}

func init() {
	Register(
		Kind{
			Name: agentproto.ContainerKind, Discovery: true, AgentCheck: true,
			// runs names the bare kind only: a per-identity entry would flip
			// the host's tags each time the daemon or a container goes.
			Runs:     RunsBare,
			MinAgent: ContainersSince, DefaultSeverity: "critical",
			Interval: time.Minute, FailThreshold: 2, RecoveryThreshold: 2,
			Missing:        MissingKeep,
			MissingOf:      containerMissing,
			DefaultVerdict: containerVerdict,
			Spec:           containerSpec,
			Title:          "Container",
		},
		Kind{
			Name: agentproto.ContainerRuntimeKind, Discovery: true,
			Runs:     RunsBare,
			MinAgent: ContainersSince, DefaultSeverity: "critical",
			Missing:        MissingKeep,
			DefaultVerdict: runtimeVerdict,
			Covers:         runtimeCovers,
			CheckName:      RuntimeCheckName,
			Title:          "Container runtime",
		},
	)
}

// containerVerdict watches a container item whose uptight.watch label is
// true (a choice, like a rule), ignores one whose label is false, watches
// one meant to run until stopped (restart policy always or
// unless-stopped), and leaves the rest waiting: compose-only and
// on-failure containers, so review apps and CI stacks never page.
func containerVerdict(it agentproto.InventoryItem) Verdict {
	switch it.Container.WatchVerdict() {
	case ActionWatch:
		return Verdict{Action: ActionWatch, Chosen: true, Note: "label uptight.watch=true"}
	case ActionIgnore:
		return Verdict{Action: ActionIgnore, Chosen: true, Note: "label uptight.watch=false"}
	}
	if it.Container.RunsUntilStopped() {
		return Verdict{Action: ActionWatch, Note: "restart policy always or unless-stopped"}
	}
	return Verdict{Action: ActionWaiting, Note: "no restart policy keeps it running"}
}

// RemovedGrace is how long the check of a default-watched container (no
// rule, decision or label chose it) is kept once its containers are all
// gone, reporting "removed" as a warning, before it is retired: a review
// app or CI stack torn down warns for a while and then goes, while a
// chosen watch stays (down) until a decision or rule ignores it.
const RemovedGrace = time.Hour

// ReasonContainersOff is the resolve reason of the container checks of an
// agent whose containers.enabled is false.
const ReasonContainersOff = "containers turned off on the agent (containers.enabled: false)"

// containerMissing is the container kind's missing-item policy: every
// check is retired at once when the agent reports its runtime disabled; a
// default watch (its last spec's RemovedLevel a warning) is retired after
// RemovedGrace; a chosen one, or one whose spec is unknown, is kept.
func containerMissing(prev *agentproto.CheckSpec, inv []agentproto.InventoryItem) (Missing, time.Duration, string) {
	if ContainersDisabled(inv) {
		return MissingRetireAfter, 0, ReasonContainersOff
	}
	if prev != nil && prev.Container != nil && prev.Container.RemovedLevel == check.StatusWarning {
		return MissingRetireAfter, RemovedGrace, ""
	}
	return MissingKeep, 0, ""
}

// ContainersDisabled reports whether inv has a container-runtime item in
// state disabled: the agent watches no container (containers.enabled:
// false).
func ContainersDisabled(inv []agentproto.InventoryItem) bool {
	for _, it := range inv {
		if it.Kind == agentproto.ContainerRuntimeKind && it.State == agentproto.ContainerStateDisabled {
			return true
		}
	}
	return false
}

// runtimeVerdict ignores a runtime the agent reports disabled and watches
// every other one.
func runtimeVerdict(it agentproto.InventoryItem) Verdict {
	if it.State == agentproto.ContainerStateDisabled {
		return Verdict{Action: ActionIgnore, Note: "containers.enabled: false on this host"}
	}
	return Verdict{Action: ActionWatch}
}

// containerSpec sets RemovedLevel: down when the watch was chosen, a
// warning when it is a default.
func containerSpec(spec *agentproto.CheckSpec, chosen bool) {
	level := check.StatusWarning
	if chosen {
		level = check.StatusDown
	}
	spec.Container = &agentproto.ContainerSpec{RemovedLevel: level}
}

// RuntimeCheckName names a container-runtime check <host>:<runtime>-daemon
// (<host>:docker-daemon), which collides neither with an agent check named
// docker nor with <host>:systemd:docker.service. An identity that is not a
// plain lower-case word keeps the standard name ("").
func RuntimeCheckName(host, identity string) string {
	if identity == "" {
		return ""
	}
	for _, r := range identity {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') {
			return ""
		}
	}
	return host + ":" + identity + "-daemon"
}

// runtimeCovers makes docker.service and containerd.service default to
// ignored on a host whose Docker runtime item is watched.
func runtimeCovers(host string, inv []agentproto.InventoryItem) map[string]string {
	for _, it := range inv {
		if it.Kind == agentproto.ContainerRuntimeKind && it.Identity == agentproto.RuntimeDocker {
			note := "covered by " + RuntimeCheckName(host, agentproto.RuntimeDocker)
			out := make(map[string]string, len(dockerUnits))
			for _, u := range dockerUnits {
				out["systemd|"+u] = note
			}
			return out
		}
	}
	return nil
}

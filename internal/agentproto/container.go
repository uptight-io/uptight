package agentproto

import (
	"slices"

	"uptight.io/uptight/internal/check"
)

// The container inventory kinds. A container item is one compose service
// (its replicas grouped) or one standalone container; its Identity is the
// uptight.name label, else "<project>/<service>", else the container name,
// never containing "|". A container-runtime item is one container engine;
// its Identity is the runtime's name (RuntimeDocker). Agents before
// containers shipped never report either kind; centrals before then drop
// them (an unknown kind).
const (
	ContainerKind        = "container"
	ContainerRuntimeKind = "container-runtime"
)

// RuntimeDocker is the Runtime (and the container-runtime Identity) of the
// Docker Engine.
const RuntimeDocker = "docker"

// The State of a container InventoryItem: coarse on purpose, so that a
// restart or a recreate never changes the inventory hash. A container item
// is running when any of its replicas runs.
const (
	ContainerStateRunning = "running"
	ContainerStateStopped = "stopped"
)

// The restart policies of a ContainerReplica (Docker HostConfig.RestartPolicy.Name;
// "" reads as RestartNo).
const (
	RestartNo            = "no"
	RestartAlways        = "always"
	RestartUnlessStopped = "unless-stopped"
	RestartOnFailure     = "on-failure"
)

// Container limits, kept by both the agent and central: at most
// MaxContainerReplicas replicas per item (the agent keeps the first by
// Name), and every text field of a ContainerItem, ContainerReplica or
// check.ContainerInfo at most MaxContainerField bytes.
const (
	MaxContainerReplicas = 32
	MaxContainerField    = 256
)

// ContainerItem is the container part of an InventoryItem of kind
// ContainerKind or ContainerRuntimeKind (nil on every other kind; centrals
// drop it there). It carries only fields that are stable while nothing is
// deployed, so the inventory hash survives restarts, crash loops and a
// recreate of the same image: no container ID, restart count, start time
// or per-replica state (those travel in check.ContainerInfo with results).
type ContainerItem struct {
	// Runtime is the engine that runs the item (RuntimeDocker).
	Runtime string `json:"runtime"`

	// Image is the image reference of a container item as the container
	// was created with it (Config.Image, such as "nginx:1.25.4"), with any
	// userinfo stripped; that of the first replica by Name when replicas
	// differ.
	Image string `json:"image,omitempty"`
	// Project and Service are the compose labels
	// (com.docker.compose.project and .service); "" for a standalone
	// container.
	Project string `json:"project,omitempty"`
	Service string `json:"service,omitempty"`
	// Watch is the uptight.watch label of any replica: "true", "false" or
	// "" (unset or anything else).
	Watch string `json:"watch,omitempty"`
	// Replicas are the item's containers, sorted by Name, at most
	// MaxContainerReplicas.
	Replicas []ContainerReplica `json:"replicas,omitempty"`

	// Version and APIVersion are a container-runtime item's engine version
	// and the API version the agent speaks to it; Socket is the path of the
	// socket it reached the engine at.
	Version    string `json:"version,omitempty"`
	APIVersion string `json:"api_version,omitempty"`
	Socket     string `json:"socket,omitempty"`
}

// ContainerReplica is one container of a container item.
type ContainerReplica struct {
	// Name is the container name without Docker's leading "/".
	Name string `json:"name"`
	// RestartPolicy is one of the Restart* values.
	RestartPolicy string `json:"restart_policy,omitempty"`
}

// WatchVerdict reports the uptight.watch label of a ContainerItem as a
// verdict: "watch" for "true", "ignore" for "false", "" otherwise (and for
// a nil item).
func (c *ContainerItem) WatchVerdict() string {
	if c == nil {
		return ""
	}
	switch c.Watch {
	case "true":
		return "watch"
	case "false":
		return "ignore"
	}
	return ""
}

// RunsUntilStopped reports whether any replica has restart policy always
// or unless-stopped: a container meant to run until someone stops it.
func (c *ContainerItem) RunsUntilStopped() bool {
	if c == nil {
		return false
	}
	return slices.ContainsFunc(c.Replicas, func(r ContainerReplica) bool {
		return r.RestartPolicy == RestartAlways || r.RestartPolicy == RestartUnlessStopped
	})
}

// ContainerSpec holds a container check's settings (CheckSpec.Container).
// Agents before containers shipped never receive one (the version gate).
type ContainerSpec struct {
	// RemovedLevel is the status when every container of the identity is
	// gone: StatusWarning for an item watched by default, StatusDown for
	// one a rule, a decision or the uptight.watch label chose. The zero
	// value (unknown, omitted) reads as StatusWarning.
	RemovedLevel check.Status `json:"removed_level,omitempty"`
}

// The BuiltinCounts keys of containers the agent never inventories, by
// reason ("<kind>:<reason>"). The agent counts the containers it skipped
// at its last listing; an agent that runs no container engine sends none.
const (
	BuiltinContainerKubernetes   = "container:kubernetes"     // io.kubernetes.* labels
	BuiltinContainerSwarm        = "container:swarm"          // a swarm task (orchestrated)
	BuiltinContainerOneOff       = "container:one-off"        // compose run
	BuiltinContainerCI           = "container:ci"             // GitLab runner, BuildKit, Testcontainers
	BuiltinContainerDevcontainer = "container:devcontainer"   // a dev container
	BuiltinContainerSelf         = "container:self"           // the agent's own container
	BuiltinContainerAutoRemove   = "container:auto-remove"    // docker run --rm
	BuiltinContainerGenerated    = "container:generated-name" // a generated name and no compose or uptight label
)

// MaxBuiltinCounts bounds PushRequest.BuiltinCounts: at most this many
// keys, each at most MaxBuiltinCountKey bytes; central drops the rest.
const (
	MaxBuiltinCounts   = 32
	MaxBuiltinCountKey = 64
)

// The capabilities a central advertises (EnrollResponse.Capabilities and
// PushResponse.Capabilities). A component that needs one checks for it
// and stays idle, saying so, when central lacks it: centrals that predate
// a capability never send it.
const (
	// CapabilityContainers: central keeps container and
	// container-runtime items and assigns container checks.
	CapabilityContainers = "containers"
)

// HasCapability reports whether caps holds c.
func HasCapability(caps []string, c string) bool { return slices.Contains(caps, c) }

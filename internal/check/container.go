package check

import "time"

// ContainerInfo is the detail of one container or container-runtime check
// result. Kind tells which: "container" or "container-runtime" (central
// drops an info whose Kind is not the check's). It carries no environment,
// command or mount: the agent never decodes them.
type ContainerInfo struct {
	Kind    string `json:"kind"`    // container|container-runtime
	Runtime string `json:"runtime"` // "docker"

	// A container check (Kind "container"):

	// Image is the reference the newest replica was created with, with any
	// userinfo stripped; ImageVersion and ImageRevision are its
	// org.opencontainers.image.version and .revision labels.
	Image         string `json:"image,omitempty"`
	ImageVersion  string `json:"image_version,omitempty"`
	ImageRevision string `json:"image_revision,omitempty"`
	// Project and Service are the compose labels; "" for a standalone
	// container.
	Project string `json:"project,omitempty"`
	Service string `json:"service,omitempty"`
	// Running of Total replicas run (paused counts as not running). Total
	// is the containers that exist, with no compose-file parsing.
	Running int `json:"running"`
	Total   int `json:"total"`
	// Health is the item's health: "healthy", "unhealthy", "starting" or
	// "" (no health check). Over replicas it is the worst one.
	Health string `json:"health,omitempty"`
	// HealthOutput is the last health-check output of an unhealthy (or
	// starting) replica, at most 200 bytes, scrubbed of secrets. It is shown
	// only in the detail, never in a result's Message.
	HealthOutput string `json:"health_output,omitempty"`
	// Runs is the number of runs (a RestartCount step or a new container ID
	// for the identity) in the last RunsWindowS seconds: the crash-loop
	// count.
	Runs        int `json:"runs"`
	RunsWindowS int `json:"runs_window_s,omitempty"`
	// OOMKilled is set when a replica's last exit was an out-of-memory kill.
	OOMKilled bool `json:"oom_killed,omitempty"`
	// Removed is set when every container of the identity is gone.
	Removed bool `json:"removed,omitempty"`
	// Recreated describes a recreate the agent saw since the previous
	// result, such as "nginx:1.25.3 -> 1.25.4"; a quiet event, never a
	// status change by itself.
	Recreated string `json:"recreated,omitempty"`
	// Replicas are the item's containers, sorted by Name, at most
	// agentproto.MaxContainerReplicas.
	Replicas []ContainerReplicaInfo `json:"replicas,omitempty"`
	// CPUPct and MemPct are the item's CPU and memory use, nil when not
	// measured. MemOfHost is set when MemPct is of the host's memory (no
	// limit is set).
	CPUPct    *int `json:"cpu_pct,omitempty"`
	MemPct    *int `json:"mem_pct,omitempty"`
	MemOfHost bool `json:"mem_of_host,omitempty"`

	// A container-runtime check (Kind "container-runtime"):

	// Version and APIVersion are the engine's version and the API version
	// the agent speaks; Socket is the socket path the agent uses.
	Version    string `json:"version,omitempty"`
	APIVersion string `json:"api_version,omitempty"`
	Socket     string `json:"socket,omitempty"`
}

// ContainerReplicaInfo is one container of a container check's detail.
type ContainerReplicaInfo struct {
	Name string `json:"name"`
	// ID is the first 12 hex digits of the container ID.
	ID    string `json:"id"`
	Image string `json:"image,omitempty"`
	// State is Docker's State.Status: created, running, paused, restarting,
	// removing, exited or dead.
	State  string `json:"state"`
	Health string `json:"health,omitempty"`
	// ExitCode is the last exit code of a container that is not running.
	ExitCode     *int       `json:"exit_code,omitempty"`
	OOMKilled    bool       `json:"oom_killed,omitempty"`
	RestartCount int        `json:"restart_count"`
	StartedAt    *time.Time `json:"started_at,omitempty"`
	FinishedAt   *time.Time `json:"finished_at,omitempty"`
}

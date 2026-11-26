package agent

import (
	"fmt"
	"strings"

	"go.yaml.in/yaml/v3"
)

// ContainersConfig is agent.yaml's containers: block.
//
//	containers:
//	  enabled: auto   # auto | true | false
//
// auto (the default) watches Docker on Linux when /var/run/docker.sock
// exists and qualifies: owned by root, group root or docker, and not
// world-writable. true reports a missing or refused socket as the
// container runtime being down; false turns containers off. Containers are
// watched on Linux only.
type ContainersConfig struct {
	Enabled ContainersEnabled `yaml:"enabled"`
}

// ContainersEnabled is containers.enabled: ContainersAuto ("" reads as
// auto), ContainersOn or ContainersOff.
type ContainersEnabled string

const (
	ContainersAuto ContainersEnabled = "auto"
	ContainersOn   ContainersEnabled = "true"
	ContainersOff  ContainersEnabled = "false"
)

// UnmarshalYAML takes auto, true or false (unquoted or quoted, any case).
func (e *ContainersEnabled) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.ScalarNode {
		return fmt.Errorf("line %d: containers.enabled must be auto, true or false", n.Line)
	}
	switch v := ContainersEnabled(strings.ToLower(strings.TrimSpace(n.Value))); v {
	case ContainersAuto, ContainersOn, ContainersOff:
		*e = v
		return nil
	}
	return fmt.Errorf("line %d: containers.enabled must be auto, true or false, not %q", n.Line, n.Value)
}

// mode is the setting with "" read as auto.
func (e ContainersEnabled) mode() ContainersEnabled {
	if e == "" {
		return ContainersAuto
	}
	return e
}

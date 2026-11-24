//go:build !windows && !darwin && !freebsd

package agent

// Default locations on Linux and other Unix systems.
const (
	DefaultConfigPath  = "/etc/uptight/agent.yaml"
	DefaultStateDir    = "/var/lib/uptight-agent"
	defaultSecretsFile = "/etc/uptight/secrets.yaml"
	DefaultLogFile     = "/var/log/uptight-agent/uptight-agent.log"
)

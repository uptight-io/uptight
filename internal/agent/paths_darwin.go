//go:build darwin

package agent

// Default locations on macOS: the agent runs as a launchd daemon (root),
// so it keeps its files in the system-wide Library.
const (
	DefaultConfigPath  = "/Library/Application Support/Uptight/agent.yaml"
	DefaultStateDir    = "/Library/Application Support/Uptight/state"
	defaultSecretsFile = "/Library/Application Support/Uptight/secrets.yaml"
	DefaultLogFile     = "/Library/Logs/Uptight/uptight-agent.log"
)

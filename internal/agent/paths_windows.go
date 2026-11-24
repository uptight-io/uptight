//go:build windows

package agent

// Default locations on Windows: the agent runs as a service (LocalSystem)
// and keeps its files under ProgramData.
const (
	DefaultConfigPath  = `C:\ProgramData\Uptight\agent.yaml`
	DefaultStateDir    = `C:\ProgramData\Uptight\state`
	defaultSecretsFile = `C:\ProgramData\Uptight\secrets.yaml`
	DefaultLogFile     = `C:\ProgramData\Uptight\logs\uptight-agent.log`
)

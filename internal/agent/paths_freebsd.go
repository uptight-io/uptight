//go:build freebsd

package agent

// Default locations on FreeBSD (hier(7): local config under /usr/local/etc,
// daemon state under /var/db).
const (
	DefaultConfigPath  = "/usr/local/etc/uptight/agent.yaml"
	DefaultStateDir    = "/var/db/uptight-agent"
	defaultSecretsFile = "/usr/local/etc/uptight/secrets.yaml"
	DefaultLogFile     = "/var/log/uptight-agent.log"
)

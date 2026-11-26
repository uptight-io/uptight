// Package agent implements the Uptight host agent.
package agent

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"uptight.io/uptight/internal/agent/rootsafe"
	"uptight.io/uptight/internal/agent/selfupdate"
	"uptight.io/uptight/internal/config"
)

// Config is the agent.yaml file.
type Config struct {
	CentralURL        string            `yaml:"central_url"`
	EnrollmentToken   string            `yaml:"enrollment_token"`
	Tags              map[string]string `yaml:"tags"`
	StateDir          string            `yaml:"state_dir"`
	SecretsFile       string            `yaml:"secrets_file"`
	CAFile            string            `yaml:"ca_file"`
	AllowInsecureHTTP bool              `yaml:"allow_insecure_http"`
	DiscoveryInterval config.Duration   `yaml:"discovery_interval"`
	ObserveInterval   config.Duration   `yaml:"observe_interval"`
	LongRunning       config.Duration   `yaml:"long_running"`
	AWSMetadata       *bool             `yaml:"aws_metadata"`
	AutoUpgrade       *bool             `yaml:"auto_upgrade"` // default true; see upgrade.go
	// UpgradeURL overrides the release download URL built into the agent
	// (selfupdate.DefaultBaseURL); https unless AllowInsecureHTTP. Only
	// self-updating installs use it.
	UpgradeURL string `yaml:"upgrade_url"`
	// ReportPackages sends the installed OS packages to central (default
	// true); PackagesInterval is how often they are read (default 1h, at
	// least 10m). See packages.go.
	ReportPackages   *bool           `yaml:"report_packages"`
	PackagesInterval config.Duration `yaml:"packages_interval"`
	Probes           ProbeConfig     `yaml:"probes"`
	// Remediation lets central upgrade vulnerable packages (default off);
	// see remediate.go.
	Remediation RemediationConfig `yaml:"remediation"`
	// Containers watches the host's Docker containers (config_containers.go).
	Containers ContainersConfig `yaml:"containers"`
}

// geteuid is os.Geteuid; tests replace it.
var geteuid = os.Geteuid

// LoadConfig reads and validates agent.yaml (unknown keys are errors).
//
// Running as root, it refuses agent.yaml, the secrets file and ca_file when
// any is not root-owned or is group- or world-writable: another user could
// otherwise point the agent at a fake central or feed it secrets.
func LoadConfig(path string) (*Config, error) {
	asRoot := geteuid() == 0
	if asRoot {
		// A missing file says so, not that it is not root-owned.
		if _, err := os.Stat(path); err != nil {
			return nil, err
		}
		if err := rootOwned(path); err != nil {
			return nil, err
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxConfigBytes))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	var c Config
	if err := config.DecodeStrict(data, &c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if v := os.Getenv("UPTIGHT_ENROLLMENT_TOKEN"); v != "" {
		c.EnrollmentToken = v
	}
	if c.StateDir == "" {
		c.StateDir = DefaultStateDir
	}
	if c.SecretsFile == "" {
		if _, err := os.Stat(defaultSecretsFile); err == nil {
			c.SecretsFile = defaultSecretsFile
		}
	}
	if c.DiscoveryInterval.Duration == 0 {
		c.DiscoveryInterval.Duration = 60 * time.Second
	}
	if c.ObserveInterval.Duration == 0 {
		c.ObserveInterval.Duration = 10 * time.Second
	}
	if c.LongRunning.Duration == 0 {
		c.LongRunning.Duration = 5 * time.Minute
	}
	if c.AWSMetadata == nil {
		t := true
		c.AWSMetadata = &t
	}
	if c.AutoUpgrade == nil {
		c.AutoUpgrade = new(true)
	}
	if c.ReportPackages == nil {
		c.ReportPackages = new(true)
	}
	if c.PackagesInterval.Duration == 0 {
		c.PackagesInterval.Duration = defaultPackagesInterval
	}
	c.Containers.Enabled = c.Containers.Enabled.mode()
	if asRoot {
		for _, p := range []string{c.SecretsFile, c.CAFile} {
			if p == "" {
				continue
			}
			if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
				continue // its reader reports a missing file
			}
			if err := rootOwned(p); err != nil {
				return nil, err
			}
		}
	}
	if c.CentralURL == "" {
		return nil, errors.New("central_url is required")
	}
	if !c.AllowInsecureHTTP && !strings.HasPrefix(strings.ToLower(c.CentralURL), "https://") {
		return nil, errors.New("central_url must use https (set allow_insecure_http: true to override)")
	}
	if c.UpgradeURL != "" {
		if _, err := selfupdate.ValidateBaseURL(c.UpgradeURL, c.AllowInsecureHTTP); err != nil {
			return nil, err
		}
	}
	for _, d := range []struct {
		key string
		v   time.Duration
	}{
		{"discovery_interval", c.DiscoveryInterval.Duration},
		{"observe_interval", c.ObserveInterval.Duration},
		{"long_running", c.LongRunning.Duration},
	} {
		if d.v < 0 {
			return nil, fmt.Errorf("%s must not be negative", d.key)
		}
	}
	if c.PackagesInterval.Duration < minPackagesInterval {
		return nil, errors.New("packages_interval must be at least 10m")
	}
	if err := c.Remediation.validate(); err != nil {
		return nil, err
	}
	for k := range c.Tags {
		if lk := strings.ToLower(k); lk == "host" || lk == "agent" {
			return nil, errors.New(`tags: "host" and "agent" are reserved`)
		}
	}
	return &c, nil
}

func rootOwned(path string) error {
	if bad := rootsafe.Unsafe(path); bad != "" {
		return fmt.Errorf("%s must be root-owned and not group- or world-writable when the agent runs as root", bad)
	}
	return nil
}

// maxConfigBytes bounds how much of agent.yaml is read.
const maxConfigBytes = 1 << 20

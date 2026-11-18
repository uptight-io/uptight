package agent

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agent/rootsafe"
)

func writeCfg(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "agent.yaml")
	require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
	return p
}

func TestLoadConfigDefaults(t *testing.T) {
	t.Setenv("UPTIGHT_ENROLLMENT_TOKEN", "")
	c, err := LoadConfig(writeCfg(t, "central_url: https://c.example.com\nenrollment_token: tok\ntags:\n  env: prod\n"))
	require.NoError(t, err)
	require.Equal(t, "/var/lib/uptight-agent", c.StateDir)
	require.Equal(t, 60*time.Second, c.DiscoveryInterval.Duration)
	require.Equal(t, 10*time.Second, c.ObserveInterval.Duration)
	require.Equal(t, 5*time.Minute, c.LongRunning.Duration)
	require.NotNil(t, c.AWSMetadata)
	require.True(t, *c.AWSMetadata)
	require.Equal(t, "tok", c.EnrollmentToken)
	require.Equal(t, map[string]string{"env": "prod"}, c.Tags)
	if _, err := os.Stat("/etc/uptight/secrets.yaml"); err != nil {
		require.Equal(t, "", c.SecretsFile)
	}
}

func TestLoadConfigOverrides(t *testing.T) {
	t.Setenv("UPTIGHT_ENROLLMENT_TOKEN", "fromenv")
	c, err := LoadConfig(writeCfg(t, "central_url: http://c.example.com\nallow_insecure_http: true\nenrollment_token: tok\nobserve_interval: 3s\naws_metadata: false\nsecrets_file: /x/s.yaml\n"))
	require.NoError(t, err)
	require.Equal(t, "fromenv", c.EnrollmentToken)
	require.Equal(t, 3*time.Second, c.ObserveInterval.Duration)
	require.False(t, *c.AWSMetadata)
	require.Equal(t, "/x/s.yaml", c.SecretsFile)

	c, err = LoadConfig(writeCfg(t, "central_url: https://c\nprobes:\n  allow_hosts: [\"*.example.com\"]\n  allow_link_local: true\n  secret_hosts: [api.example.com]\n"))
	require.NoError(t, err)
	require.Equal(t, []string{"*.example.com"}, c.Probes.AllowHosts)
	require.True(t, c.Probes.AllowLinkLocal)
	require.Equal(t, []string{"api.example.com"}, c.Probes.SecretHosts)
	_, err = LoadConfig(writeCfg(t, "central_url: https://c\nprobes:\n  bogus: 1\n"))
	require.ErrorContains(t, err, "bogus")
}

func TestLoadConfigErrors(t *testing.T) {
	t.Setenv("UPTIGHT_ENROLLMENT_TOKEN", "")
	cases := map[string]struct{ body, want string }{
		"missing url":    {"enrollment_token: t\n", "central_url is required"},
		"http":           {"central_url: http://c\n", "central_url must use https (set allow_insecure_http: true to override)"},
		"reserved host":  {"central_url: https://c\ntags:\n  host: x\n", `tags: "host" and "agent" are reserved`},
		"reserved agent": {"central_url: https://c\ntags:\n  agent: x\n", `tags: "host" and "agent" are reserved`},
		"unknown key":    {"central_url: https://c\nbogus: 1\n", "bogus"},
		// F38 (ledger T10)
		"reserved Host":         {"central_url: https://c\ntags:\n  Host: x\n", `tags: "host" and "agent" are reserved`},
		"reserved AGENT":        {"central_url: https://c\ntags:\n  AGENT: x\n", `tags: "host" and "agent" are reserved`},
		"negative observe":      {"central_url: https://c\nobserve_interval: -1s\n", "observe_interval must not be negative"},
		"negative discovery":    {"central_url: https://c\ndiscovery_interval: -5s\n", "discovery_interval must not be negative"},
		"negative long_running": {"central_url: https://c\nlong_running: -1m\n", "long_running must not be negative"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := LoadConfig(writeCfg(t, tc.body))
			require.ErrorContains(t, err, tc.want)
		})
	}
	_, err := LoadConfig(filepath.Join(t.TempDir(), "nope.yaml"))
	require.Error(t, err)
}

// F28: running as root, the agent refuses config files another user could
// have written.
func TestLoadConfigRefusesUnsafeFilesAsRoot(t *testing.T) {
	t.Setenv("UPTIGHT_ENROLLMENT_TOKEN", "")
	oldEUID, oldOwner := geteuid, rootsafe.StatOwner
	t.Cleanup(func() { geteuid, rootsafe.StatOwner = oldEUID, oldOwner })
	geteuid = func() int { return 0 }
	owner := uint32(0)
	rootsafe.StatOwner = func(os.FileInfo) (uint32, bool) { return owner, true }

	dir := t.TempDir()
	sec := filepath.Join(dir, "secrets.yaml")
	ca := filepath.Join(dir, "ca.pem")
	require.NoError(t, os.WriteFile(sec, []byte("a: b\n"), 0o600))
	require.NoError(t, os.WriteFile(ca, []byte("x"), 0o644))
	cfg := writeCfg(t, "central_url: https://c\nsecrets_file: "+sec+"\nca_file: "+ca+"\n")

	_, err := LoadConfig(cfg)
	require.NoError(t, err, "root-owned 0600/0644 files are accepted")

	require.NoError(t, os.Chmod(cfg, 0o620))
	_, err = LoadConfig(cfg)
	require.ErrorContains(t, err, cfg+" must be root-owned and not group- or world-writable")
	require.NoError(t, os.Chmod(cfg, 0o600))

	require.NoError(t, os.Chmod(sec, 0o606))
	_, err = LoadConfig(cfg)
	require.ErrorContains(t, err, sec)
	require.NoError(t, os.Chmod(sec, 0o600))

	require.NoError(t, os.Chmod(ca, 0o664))
	_, err = LoadConfig(cfg)
	require.ErrorContains(t, err, ca)
	require.NoError(t, os.Chmod(ca, 0o644))

	owner = 1000
	_, err = LoadConfig(cfg)
	require.ErrorContains(t, err, "must be root-owned")

	geteuid = func() int { return 1000 }
	_, err = LoadConfig(cfg)
	require.NoError(t, err, "not checked when not running as root")
}

// An uncommented example line that keeps its leading spaces starts the YAML
// document indented; the parser then stops there and silently drops every
// line after it (the token included). The loader must say so instead.
func TestLoadConfigRejectsIndentedSettings(t *testing.T) {
	t.Setenv("UPTIGHT_ENROLLMENT_TOKEN", "")
	body := "# For QA, use:\n" +
		"   central_url: http://uptight.qa.example.com\n" +
		"   allow_insecure_http: true\n" +
		"central_url: https://uptight.example.com\n" +
		"\n" +
		"enrollment_token: \"tok\"\n"
	_, err := LoadConfig(writeCfg(t, body))
	require.Error(t, err)
	require.ErrorContains(t, err, "line 2 starts with spaces")
	require.ErrorContains(t, err, "remove the spaces left after uncommenting")

	_, err = LoadConfig(writeCfg(t, "central_url: https://c\nenrollment_token: t\n---\nprobes: {}\n"))
	require.ErrorContains(t, err, "only one YAML document")

	// A file indented throughout is still one valid document.
	c, err := LoadConfig(writeCfg(t, "  central_url: https://c\n  enrollment_token: t\n"))
	require.NoError(t, err)
	require.Equal(t, "t", c.EnrollmentToken)
}

func TestLoadConfigAutoUpgrade(t *testing.T) {
	t.Setenv("UPTIGHT_ENROLLMENT_TOKEN", "")
	c, err := LoadConfig(writeCfg(t, "central_url: https://c.example.com\nenrollment_token: tok\n"))
	require.NoError(t, err)
	require.NotNil(t, c.AutoUpgrade)
	require.True(t, *c.AutoUpgrade, "auto_upgrade defaults to true")
	c, err = LoadConfig(writeCfg(t, "central_url: https://c.example.com\nenrollment_token: tok\nauto_upgrade: false\n"))
	require.NoError(t, err)
	require.False(t, *c.AutoUpgrade)
}

func TestLoadConfigPackages(t *testing.T) {
	t.Setenv("UPTIGHT_ENROLLMENT_TOKEN", "")
	c, err := LoadConfig(writeCfg(t, "central_url: https://c.example.com\n"))
	require.NoError(t, err)
	require.NotNil(t, c.ReportPackages)
	require.True(t, *c.ReportPackages)
	require.Equal(t, time.Hour, c.PackagesInterval.Duration)

	_, err = LoadConfig(writeCfg(t, "central_url: https://c.example.com\npackages_interval: 5m\n"))
	require.EqualError(t, err, "packages_interval must be at least 10m")

	c, err = LoadConfig(writeCfg(t, "central_url: https://c.example.com\nreport_packages: false\npackages_interval: 2h\n"))
	require.NoError(t, err)
	require.False(t, *c.ReportPackages)
	require.Equal(t, 2*time.Hour, c.PackagesInterval.Duration)
}

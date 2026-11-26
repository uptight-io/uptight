package config

import (
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const diskConfigFile = `discovery:
  severity: { disk: warning }
  disk: { warn_pct: 80 }
  rules:
    - name: ignore-efi
      action: ignore
      kind: disk
      identity: /boot/efi
    - name: data-tighter
      action: watch
      kind: disk
      identity: ["/data*"]
      disk: { crit_pct: 90 }
agent_checks:
  - name: srv-disk
    kind: disk
    target: /srv
    severity: critical
    on: { host: "db-*" }
    disk: { warn_pct: 70, inode_crit_pct: 99 }
`

func TestLoadDiskConfig(t *testing.T) {
	cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": diskConfigFile}))
	require.NoError(t, err)
	require.Equal(t, "warning", cfg.Discovery.Severity["disk"])
	require.NotNil(t, cfg.Discovery.Disk)
	require.Equal(t, 80, *cfg.Discovery.Disk.WarnPct)
	require.Nil(t, cfg.Discovery.Disk.CritPct)
	require.Len(t, cfg.Discovery.Rules, 2)
	require.Nil(t, cfg.Discovery.Rules[0].Disk)
	require.Equal(t, StringList{"/boot/efi"}, cfg.Discovery.Rules[0].Identity)
	require.Equal(t, 90, *cfg.Discovery.Rules[1].Disk.CritPct)
	require.Nil(t, cfg.Discovery.Rules[1].Disk.WarnPct)
	require.Len(t, cfg.AgentChecks, 1)
	require.Equal(t, 70, *cfg.AgentChecks[0].Disk.WarnPct)
	require.Equal(t, 99, *cfg.AgentChecks[0].Disk.InodeCritPct)
	require.Equal(t, "/srv", cfg.AgentChecks[0].Target)

	_, err = Validate(cfg, ValidateOptions{})
	require.NoError(t, err)
}

func TestDiskBlockStrict(t *testing.T) {
	for _, tc := range []struct{ name, yaml string }{
		{"discovery rule", "discovery:\n  rules:\n    - name: x\n      action: watch\n      kind: disk\n      disk: {warn: 80}\n"},
		{"agent check", "agent_checks:\n  - name: x\n    kind: disk\n    target: /var\n    disk: {warn: 80}\n"},
		{"discovery", "discovery:\n  disk: {warn: 80}\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadDir(writeDir(t, map[string]string{"a.yaml": tc.yaml}))
			require.ErrorContains(t, err, `unknown key "warn"`)
		})
	}
}

func TestEffectiveDisk(t *testing.T) {
	require.Equal(t, DefaultDisk, EffectiveDisk())
	require.Equal(t, DefaultDisk, EffectiveDisk(nil, nil))
	require.Equal(t, DiskThresholds{WarnPct: 80, CritPct: 90, InodeWarnPct: 85, InodeCritPct: 95},
		EffectiveDisk(&DiskPatch{WarnPct: new(80)}, &DiskPatch{CritPct: new(90)}))
	require.Equal(t, 70, EffectiveDisk(&DiskPatch{WarnPct: new(80)}, &DiskPatch{WarnPct: new(70)}).WarnPct)
	require.Equal(t, DiskThresholds{WarnPct: 85, CritPct: 95, InodeWarnPct: 50, InodeCritPct: 60},
		EffectiveDisk(nil, &DiskPatch{InodeWarnPct: new(50), InodeCritPct: new(60)}))
}

func TestEffectiveDiskBuiltins(t *testing.T) {
	require.Equal(t, Settings{Interval: 60 * time.Second, Timeout: 10 * time.Second, FailThreshold: 2, RecoveryThreshold: 2, MaxRedirects: 10, CertWarnDays: DefaultCertWarnDays,
		Intermittent: Intermittent{Failures: 3, Of: 10}, ConfigQuiet: DefaultConfigQuiet},
		Effective(Defaults{}, Check{Type: "disk"}))
	d := Defaults{ByType: map[string]SettingsPatch{"disk": {Interval: &Duration{5 * time.Minute}}}}
	require.Equal(t, 5*time.Minute, Effective(d, Check{Type: "disk"}).Interval)
	require.Equal(t, 30*time.Second, Effective(Defaults{}, Check{Type: "pm2"}).Interval)
	require.Equal(t, 3, Effective(Defaults{}, Check{Type: "pm2"}).FailThreshold)
	require.Contains(t, AgentCheckTypes, "disk")
}

func TestValidateDisk(t *testing.T) {
	const ch = okChannel + okRule
	rule := func(kind, action, extra string) string {
		return ch + "discovery:\n  rules:\n    - name: r\n      action: " + action + "\n      kind: " + kind + "\n      identity: [/data]\n" + extra
	}
	ac := func(kind, target, extra string) string {
		return ch + "agent_checks:\n  - name: ac\n    kind: " + kind + "\n    target: " + target + "\n    severity: info\n    on: {host: h}\n" + extra
	}
	const r = `a.yaml: discovery_rule "r": `
	const a = `a.yaml: agent_check "ac": `
	for _, tc := range []struct{ name, yaml, want string }{
		{"rule kind", rule("docker", "watch", ""), r + "kind must be one of pm2, java, node, systemd, disk, cpu, memory, io, container, container-runtime"},
		{"agent check kind", ac("docker", "/x", ""), a + "kind must be one of pm2, java, node, systemd, tcp, http, disk, cpu, memory, io, container"},
		{"rule disk on pm2", rule("pm2", "watch", "      disk: {warn_pct: 80}\n"), r + "disk is only allowed for kind disk"},
		{"agent check disk on tcp", ac("tcp", "h:1", "    disk: {warn_pct: 80}\n"), a + "disk is only allowed for kind disk"},
		{"ignore rule disk", rule("disk", "ignore", "      disk: {warn_pct: 80}\n"), r + "disk is only allowed on watch rules"},
		{"rule health_url", rule("disk", "watch", "      health_url: http://127.0.0.1/h\n"), r + "health_url is not supported for disk checks"},
		{"rule expect", rule("disk", "watch", "      expect: {status: 200}\n"), r + "expect is not supported for disk checks"},
		{"agent check expect", ac("disk", "/var", "    expect: {status: 200}\n"), a + "expect is not supported for disk checks"},
		{"agent check health_url", ac("disk", "/var", "    health_url: http://127.0.0.1/h\n"), a + "health_url is only allowed for pm2, java, node and systemd"},
		{"target relative", ac("disk", "var", ""), a + "target must be an absolute mount point path, like /var"},
		{"target trailing slash", ac("disk", "/var/", ""), a + "target must be an absolute mount point path, like /var"},
		{"target dotdot", ac("disk", "/var/../etc", ""), a + "target must be an absolute mount point path, like /var"},
		{"target double slash", ac("disk", "//var", ""), a + "target must be an absolute mount point path, like /var"},
		{"target secret", ac("disk", `"/${secret:x}"`, ""), a + "target must be an absolute mount point path, like /var"},
		{"rule warn range", rule("disk", "watch", "      disk: {warn_pct: 0}\n"), r + "disk: warn_pct must be between 1 and 100"},
		{"rule crit range", rule("disk", "watch", "      disk: {crit_pct: 101}\n"), r + "disk: crit_pct must be between 1 and 100"},
		{"agent check inode warn range", ac("disk", "/var", "    disk: {inode_warn_pct: -1}\n"), a + "disk: inode_warn_pct must be between 1 and 100"},
		{"agent check inode crit range", ac("disk", "/var", "    disk: {inode_crit_pct: 200}\n"), a + "disk: inode_crit_pct must be between 1 and 100"},
		{"rule warn above inherited crit", rule("disk", "watch", "      disk: {warn_pct: 96}\n"), r + "disk: warn_pct (96) must be below crit_pct (95)"},
		{"rule warn equals crit", rule("disk", "watch", "      disk: {warn_pct: 90, crit_pct: 90}\n"), r + "disk: warn_pct (90) must be below crit_pct (90)"},
		{"agent check inode pair", ac("disk", "/var", "    disk: {inode_warn_pct: 90, inode_crit_pct: 80}\n"), a + "disk: inode_warn_pct (90) must be below inode_crit_pct (80)"},
		{"discovery pair", ch + "discovery:\n  disk: {warn_pct: 96}\n", "discovery: disk: warn_pct (96) must be below crit_pct (95)"},
		{"discovery inode pair", ch + "discovery:\n  disk: {inode_crit_pct: 80}\n", "discovery: disk: inode_warn_pct (85) must be below inode_crit_pct (80)"},
		{"discovery range", ch + "discovery:\n  disk: {crit_pct: 101}\n", "discovery: disk: crit_pct must be between 1 and 100"},
		{"cross-level", ch + "discovery:\n  disk: {crit_pct: 90}\n  rules:\n    - name: r\n      action: watch\n      kind: disk\n      identity: [/data]\n      disk: {warn_pct: 92}\n",
			r + "disk: warn_pct (92) must be below crit_pct (90)"},
		{"cross-level agent check", ch + "discovery:\n  disk: {inode_warn_pct: 70}\n" + "agent_checks:\n  - name: ac\n    kind: disk\n    target: /var\n    severity: info\n    on: {host: h}\n    disk: {inode_crit_pct: 60}\n",
			a + "disk: inode_warn_pct (70) must be below inode_crit_pct (60)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": tc.yaml}))
			require.NoError(t, err)
			_, err = Validate(cfg, ValidateOptions{})
			var ve *ValidationError
			require.True(t, errors.As(err, &ve), "want a ValidationError, got %v", err)
			require.Contains(t, ve.Problems, tc.want)
		})
	}

	t.Run("valid", func(t *testing.T) {
		y := ch + "discovery:\n  severity: {disk: warning}\n  rules:\n" +
			"    - {name: data-tight, action: watch, kind: disk, identity: [\"/data*\"], disk: {warn_pct: 70, crit_pct: 80}}\n" +
			"    - {name: efi, action: ignore, kind: disk, identity: /boot/efi}\n" +
			"agent_checks:\n  - {name: data-disk, kind: disk, target: /data, severity: warning, on: {host: \"db-*\"}}\n" +
			"  - {name: root-disk, kind: disk, target: /, severity: critical, on: {host: \"db-*\"}, disk: {crit_pct: 100}}\n"
		cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": y}))
		require.NoError(t, err)
		_, err = Validate(cfg, ValidateOptions{})
		require.NoError(t, err)
	})

	t.Run("cross-level only when the item sets disk", func(t *testing.T) {
		// discovery.disk is itself invalid; a rule that sets no disk block
		// does not repeat the problem.
		y := ch + "discovery:\n  disk: {warn_pct: 96}\n  rules:\n    - {name: r, action: watch, kind: disk, identity: [/data]}\n"
		cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": y}))
		require.NoError(t, err)
		_, err = Validate(cfg, ValidateOptions{})
		var ve *ValidationError
		require.True(t, errors.As(err, &ve))
		require.Equal(t, []string{"discovery: disk: warn_pct (96) must be below crit_pct (95)"}, ve.Problems)
	})
}

func TestLoadDirDiscoveryDiskOnce(t *testing.T) {
	dir := writeDir(t, map[string]string{
		"a.yaml": "discovery:\n  disk: {warn_pct: 80}\n",
		"b.yaml": "discovery:\n  disk: {crit_pct: 90}\n",
	})
	_, err := LoadDir(dir)
	require.EqualError(t, err, "discovery.disk defined in both a.yaml and b.yaml")

	// Rules may still come from several files next to one discovery.disk.
	dir = writeDir(t, map[string]string{
		"a.yaml": "discovery:\n  disk: {warn_pct: 80}\n",
		"b.yaml": "discovery:\n  rules:\n    - {name: r, action: ignore, kind: disk, identity: /boot/efi}\n",
	})
	cfg, err := LoadDir(dir)
	require.NoError(t, err)
	require.Equal(t, 80, *cfg.Discovery.Disk.WarnPct)
	require.Len(t, cfg.Discovery.Rules, 1)
}

func TestMergeKeepsGitDiscoveryDisk(t *testing.T) {
	git := &Config{Discovery: Discovery{
		Disk:  &DiskPatch{WarnPct: new(80)},
		Rules: []DiscoveryRule{{Name: "g", Action: "ignore", Kind: "disk", Identity: StringList{"/boot/efi"}, File: "g.yaml"}},
	}}
	ui := &Config{Discovery: Discovery{
		Disk:  &DiskPatch{WarnPct: new(10)},
		Rules: []DiscoveryRule{{Name: "u", Action: "watch", Kind: "disk", Identity: StringList{"/data"}, Disk: &DiskPatch{CritPct: new(90)}, File: UIFile}},
	}}
	out, sup := Merge(git, ui)
	require.Empty(t, sup)
	require.Same(t, git.Discovery.Disk, out.Discovery.Disk)
	require.Len(t, out.Discovery.Rules, 2)
	require.Equal(t, "g", out.Discovery.Rules[0].Name)
	require.Equal(t, "u", out.Discovery.Rules[1].Name)
	require.Equal(t, 90, *out.Discovery.Rules[1].Disk.CritPct)
}

func TestDiscoveryRuleDiskRoundTrip(t *testing.T) {
	cfg, err := DecodeObject("discovery_rule", []byte("name: data\naction: watch\nkind: disk\nidentity: [/data]\ndisk:\n  warn_pct: 75\n"))
	require.NoError(t, err)
	r := cfg.Discovery.Rules[0]
	require.Equal(t, 75, *r.Disk.WarnPct)
	require.Nil(t, r.Disk.CritPct)

	out, err := ObjectYAML(r)
	require.NoError(t, err)
	require.Contains(t, string(out), "disk:\n  warn_pct: 75\n")
	require.NotContains(t, string(out), "crit_pct")
	again, err := DecodeObject("discovery_rule", out)
	require.NoError(t, err)
	require.Equal(t, r, again.Discovery.Rules[0])

	// A rule without disk exports no disk key.
	cfg, err = DecodeObject("discovery_rule", []byte("name: p\naction: watch\nkind: pm2\nidentity: [x]\n"))
	require.NoError(t, err)
	out, err = ObjectYAML(cfg.Discovery.Rules[0])
	require.NoError(t, err)
	require.NotContains(t, string(out), "disk")
}

package agents

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/config"
)

// diskOriginOf computes app-01's Output under cfg with inventory and
// decisions and returns the origin of check name's thresholds.
func diskOriginOf(t *testing.T, cfg *config.Config, name string, decisions []Decision, mounts ...string) DiskOrigin {
	t.Helper()
	o := Compute(cfg, AgentInput{ID: "a1", DisplayHost: "app-01", Inventory: diskInv(mounts...)}, decisions)
	return DiskThresholdOrigin(cfg, o, find(t, o, name))
}

func TestDiskPatchSets(t *testing.T) {
	require.False(t, DiskPatchSets(nil))
	require.False(t, DiskPatchSets(&config.DiskPatch{}))
	require.True(t, DiskPatchSets(&config.DiskPatch{WarnPct: new(80)}))
	require.True(t, DiskPatchSets(&config.DiskPatch{InodeCritPct: new(99)}))
}

func TestDefaultDiskOrigin(t *testing.T) {
	require.Equal(t, DiskOrigin{Source: DiskFromDefault}, DefaultDiskOrigin(nil))
	require.Equal(t, DiskOrigin{Source: DiskFromDefault}, DefaultDiskOrigin(&config.Config{}))
	// An empty discovery.disk block sets nothing.
	cfg := &config.Config{Discovery: config.Discovery{Disk: &config.DiskPatch{}}}
	require.Equal(t, DiskOrigin{Source: DiskFromDefault}, DefaultDiskOrigin(cfg))
	cfg.Discovery.Disk.CritPct = new(97)
	require.Equal(t, DiskOrigin{Source: DiskFromDefault, Name: DiscoveryDiskName}, DefaultDiskOrigin(cfg))
}

func TestDiskThresholdOriginDiscovered(t *testing.T) {
	cfg := &config.Config{Discovery: config.Discovery{
		Disk: &config.DiskPatch{WarnPct: new(80)},
		Rules: []config.DiscoveryRule{
			{Name: "big-disks", Action: "watch", Kind: "disk", Identity: config.StringList{"/data*"},
				Disk: &config.DiskPatch{CritPct: new(90)}, File: "discovery.yaml"},
			// A watch rule without thresholds is no origin.
			{Name: "logs", Action: "watch", Kind: "disk", Identity: config.StringList{"/logs"}, Severity: "warning"},
		},
	}}
	// No rule: discovery.disk is the default level.
	require.Equal(t, DiskOrigin{Source: DiskFromDefault, Name: DiscoveryDiskName},
		diskOriginOf(t, cfg, "app-01:disk:root", nil, "/", "/data", "/logs"))
	require.Equal(t, DiskOrigin{Source: DiskFromRule, Name: "big-disks", File: "discovery.yaml"},
		diskOriginOf(t, cfg, "app-01:disk:data", nil, "/", "/data", "/logs"))
	require.Equal(t, DiskOrigin{Source: DiskFromDefault, Name: DiscoveryDiskName},
		diskOriginOf(t, cfg, "app-01:disk:logs", nil, "/", "/data", "/logs"))

	// Without discovery.disk the default is the built-in values.
	plain := &config.Config{}
	require.Equal(t, DiskOrigin{Source: DiskFromDefault}, diskOriginOf(t, plain, "app-01:disk:root", nil, "/"))
}

func TestDiskThresholdOriginDecision(t *testing.T) {
	// An ignore rule matches /data first; a decision watches it anyway and
	// takes the first matching watch rule's thresholds, as Compute does.
	cfg := &config.Config{Discovery: config.Discovery{Rules: []config.DiscoveryRule{
		{Name: "no-data", Action: "ignore", Kind: "disk", Identity: config.StringList{"/data"}},
		{Name: "data-watch", Action: "watch", Kind: "disk", Identity: config.StringList{"/data"},
			Disk: &config.DiskPatch{WarnPct: new(60)}, File: "ui"},
	}}}
	dec := []Decision{{ID: 7, AgentID: "a1", Kind: "disk", Identity: "/data", Action: "watch"}}
	o := Compute(cfg, AgentInput{ID: "a1", DisplayHost: "app-01", Inventory: diskInv("/data")}, dec)
	d := find(t, o, "app-01:disk:data")
	require.Equal(t, 60, d.Spec.Disk.WarnPct)
	require.Equal(t, WhyDecision, o.Why["disk|/data"].Reason)
	require.Equal(t, DiskOrigin{Source: DiskFromRule, Name: "data-watch", File: "ui"}, DiskThresholdOrigin(cfg, o, d))

	// With no watch rule a decision-watched disk has the defaults.
	cfg.Discovery.Rules = cfg.Discovery.Rules[:1]
	require.Equal(t, DiskOrigin{Source: DiskFromDefault}, diskOriginOf(t, cfg, "app-01:disk:data", dec, "/data"))
}

func TestDiskThresholdOriginKeptDisk(t *testing.T) {
	// A watched disk the agent no longer reports keeps the rule's
	// thresholds while the rule still matches.
	cfg := &config.Config{Discovery: config.Discovery{Rules: []config.DiscoveryRule{
		{Name: "data", Action: "watch", Kind: "disk", Identity: config.StringList{"/data"}, Disk: &config.DiskPatch{WarnPct: new(70)}},
	}}}
	o := Compute(cfg, AgentInput{ID: "a1", DisplayHost: "app-01",
		Previous: map[string]string{"disk|/data": "app-01:disk:data"}}, nil)
	require.Equal(t, DiskOrigin{Source: DiskFromRule, Name: "data"}, DiskThresholdOrigin(cfg, o, find(t, o, "app-01:disk:data")))
}

func TestDiskThresholdOriginAgentCheck(t *testing.T) {
	cfg := &config.Config{AgentChecks: []config.AgentCheck{
		{Name: "data-disk", Kind: "disk", Target: "/data", On: sel("app-*", nil),
			Disk: &config.DiskPatch{WarnPct: new(70)}, File: "agents.yaml"},
		{Name: "scratch", Kind: "disk", Target: "/scratch", On: sel("app-*", nil)},
		{Name: "web", Kind: "tcp", Target: "127.0.0.1:80", On: sel("app-*", nil)},
	}}
	require.Equal(t, DiskOrigin{Source: DiskFromAgentCheck, Name: "data-disk", File: "agents.yaml"},
		diskOriginOf(t, cfg, "app-01:data-disk", nil))
	require.Equal(t, DiskOrigin{Source: DiskFromDefault}, diskOriginOf(t, cfg, "app-01:scratch", nil))

	// Not a disk check, and an agent check gone from the config: default.
	o := Compute(cfg, AgentInput{ID: "a1", DisplayHost: "app-01"}, nil)
	require.Equal(t, DiskOrigin{Source: DiskFromDefault}, DiskThresholdOrigin(cfg, o, find(t, o, "app-01:web")))
	data := find(t, o, "app-01:data-disk")
	require.Equal(t, DiskOrigin{Source: DiskFromDefault}, DiskThresholdOrigin(&config.Config{}, o, data))
	require.Equal(t, DiskOrigin{Source: DiskFromDefault}, DiskThresholdOrigin(nil, o, data))
}

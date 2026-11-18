package config

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestDecodeObjectStrict(t *testing.T) {
	cfg, err := DecodeObject("check", []byte("name: a\ntype: http\nenv: prod\nseverity: info\nurl: https://x\n"))
	require.NoError(t, err)
	require.Len(t, cfg.Checks, 1)
	require.Equal(t, UIFile, cfg.Checks[0].File)

	cfg, err = DecodeObject("check", []byte(`{"name":"a","type":"tcp","env":"p","severity":"info","host":"h","port":1}`))
	require.NoError(t, err)
	require.Equal(t, 1, cfg.Checks[0].Port)

	_, err = DecodeObject("check", []byte("bogus: 1\n"))
	require.ErrorContains(t, err, "ui:")
	require.ErrorContains(t, err, "bogus")

	_, err = DecodeObject("check", []byte("- a\n"))
	require.EqualError(t, err, "ui: object must be a mapping")

	_, err = DecodeObject("nope", []byte("name: a\n"))
	require.EqualError(t, err, `unknown config kind "nope"`)

	cfg, err = DecodeObject("discovery_rule", []byte("name: r\naction: ignore\nkind: pm2\nidentity: x\n"))
	require.NoError(t, err)
	require.Equal(t, UIFile, cfg.Discovery.Rules[0].File)
}

func TestMergeGitWinsAndAppends(t *testing.T) {
	git := &Config{
		Checks:      []Check{{Name: "a", File: "g.yaml"}, {Name: "b", File: "g.yaml"}},
		TagRules:    []TagRule{{Name: "t1", File: "g.yaml"}},
		AgentChecks: []AgentCheck{{Name: "ac", File: "g.yaml"}},
	}
	ui := &Config{
		Checks:   []Check{{Name: "b", File: UIFile}, {Name: "c", File: UIFile}},
		TagRules: []TagRule{{Name: "t2", File: UIFile}},
	}
	merged, sup := Merge(git, ui)
	var names []string
	for _, c := range merged.Checks {
		names = append(names, c.Name)
	}
	require.Equal(t, []string{"a", "b", "c"}, names)
	require.Equal(t, "g.yaml", merged.Checks[1].File)
	require.Equal(t, []Superseded{{Kind: "check", Name: "b", GitFile: "g.yaml"}}, sup)
	require.Equal(t, "t1", merged.TagRules[0].Name)
	require.Equal(t, "t2", merged.TagRules[1].Name)
	merged.Checks = append(merged.Checks, Check{Name: "z"})
	require.Len(t, git.Checks, 2)
	require.NotSame(t, &merged.AgentChecks[0], &git.AgentChecks[0])
}

func TestObjectsOrderAndKinds(t *testing.T) {
	cfg, err := LoadDir("testdata/basic")
	require.NoError(t, err)
	objs := Objects(cfg, "alert_rule")
	require.Len(t, objs, 2)
	require.Equal(t, "default", objs[0].Name)
	require.Equal(t, "prod-critical", objs[1].Name)
	require.Equal(t, "alert_rule", objs[0].Kind)
	require.Equal(t, "alerting.yaml", objs[0].File)
	require.IsType(t, AlertRule{}, objs[0].Value)
	require.Empty(t, Objects(cfg, "nope"))

	k, ok := KindBySlug("alert-rules")
	require.True(t, ok)
	require.Equal(t, "rule", k.Item)
	k, ok = KindByDB("discovery_rule")
	require.True(t, ok)
	require.Equal(t, "discovery", k.YAMLKey)
	_, ok = KindBySlug("nope")
	require.False(t, ok)

	objs = Objects(cfg, "escalation")
	require.Len(t, objs, 1)
	require.Equal(t, "prod-critical", objs[0].Name)
	require.Equal(t, "alerting.yaml", objs[0].File)
	require.IsType(t, Escalation{}, objs[0].Value)
	objs = Objects(cfg, "oncall")
	require.Len(t, objs, 2)
	require.Equal(t, "sre-primary", objs[0].Name)
	require.IsType(t, OnCall{}, objs[0].Value)
}

func TestSecretNames(t *testing.T) {
	got := SecretNames(Check{URL: "https://x/${secret:b}?k=${secret:a}", Headers: map[string]string{"K": "${secret:b}"}})
	require.Equal(t, []string{"a", "b"}, got)
	require.Empty(t, SecretNames(Check{URL: "https://x"}))
}

func TestMergeMaintenanceGitWins(t *testing.T) {
	git := &Config{Maintenance: []Maintenance{{Name: "w1", Reason: "git", File: "m.yaml"}}}
	ui := &Config{Maintenance: []Maintenance{{Name: "w1", Reason: "ui", File: UIFile}, {Name: "w2", File: UIFile}}}
	merged, sup := Merge(git, ui)
	require.Equal(t, []Superseded{{Kind: "maintenance", Name: "w1", GitFile: "m.yaml"}}, sup)
	require.Len(t, merged.Maintenance, 2)
	require.Equal(t, "git", merged.Maintenance[0].Reason)
	require.Equal(t, "w2", merged.Maintenance[1].Name)
	merged.Maintenance = append(merged.Maintenance, Maintenance{Name: "z"})
	require.Len(t, git.Maintenance, 1)

	k, ok := KindBySlug("maintenance")
	require.True(t, ok)
	require.Equal(t, Kind{"maintenance", "maintenance", "maintenance", "maintenance"}, k)
	require.Equal(t, k, UIKinds[8]) // appended after tag-rules
}

func TestMergeStatusPagesGitWins(t *testing.T) {
	git := &Config{StatusPages: []StatusPage{{Name: "acme", Title: "git", File: "status.yaml"}}}
	ui := &Config{StatusPages: []StatusPage{{Name: "acme", Title: "ui", File: UIFile}, {Name: "beta", File: UIFile}}}
	merged, sup := Merge(git, ui)
	require.Equal(t, []Superseded{{Kind: "status_page", Name: "acme", GitFile: "status.yaml"}}, sup)
	require.Len(t, merged.StatusPages, 2)
	require.Equal(t, "git", merged.StatusPages[0].Title)
	require.Equal(t, "beta", merged.StatusPages[1].Name)

	k, ok := KindBySlug("status-pages")
	require.True(t, ok)
	require.Equal(t, Kind{"status-pages", "status_page", "status_page", "status_pages"}, k)
	require.Equal(t, k, UIKinds[9]) // appended after maintenance
}

func TestMergeEscalationsAndOnCallGitWins(t *testing.T) {
	git := &Config{
		Escalations: []Escalation{{Name: "e", RepeatLastEvery: Duration{1}, File: "esc.yaml"}},
		OnCall:      []OnCall{{Name: "r", Start: "git", File: "esc.yaml"}},
	}
	ui := &Config{
		Escalations: []Escalation{{Name: "e", File: UIFile}, {Name: "e2", File: UIFile}},
		OnCall:      []OnCall{{Name: "r", Start: "ui", File: UIFile}},
	}
	merged, sup := Merge(git, ui)
	require.Equal(t, []Superseded{{Kind: "escalation", Name: "e", GitFile: "esc.yaml"}, {Kind: "oncall", Name: "r", GitFile: "esc.yaml"}}, sup)
	require.Len(t, merged.Escalations, 2)
	require.Equal(t, "esc.yaml", merged.Escalations[0].File)
	require.Equal(t, "e2", merged.Escalations[1].Name)
	require.Len(t, merged.OnCall, 1)
	require.Equal(t, "git", merged.OnCall[0].Start)
	merged.Escalations = append(merged.Escalations, Escalation{Name: "z"})
	require.Len(t, git.Escalations, 1)

	k, ok := KindBySlug("escalations")
	require.True(t, ok)
	require.Equal(t, Kind{"escalations", "escalation", "escalation", "escalations"}, k)
	require.Equal(t, k, UIKinds[3]) // after alert-rules
	k, ok = KindBySlug("oncall")
	require.True(t, ok)
	require.Equal(t, Kind{"oncall", "oncall", "oncall", "oncall"}, k)
	require.Equal(t, k, UIKinds[4])
}

func TestDecodeObjectEscalationAndOnCall(t *testing.T) {
	cfg, err := DecodeObject("escalation", []byte("name: e\nsteps: [{after: 0s, notify: [a]}]"))
	require.NoError(t, err)
	require.Len(t, cfg.Escalations, 1)
	require.Equal(t, UIFile, cfg.Escalations[0].File)
	require.Equal(t, StringList{"a"}, cfg.Escalations[0].Steps[0].Notify)

	cfg, err = DecodeObject("oncall", []byte("name: r\nstart: 2026-11-16\nrotation: [a, b]\nhandoff: {at: \"10:00\"}"))
	require.NoError(t, err)
	require.Len(t, cfg.OnCall, 1)
	require.Equal(t, UIFile, cfg.OnCall[0].File)
	require.Equal(t, "2026-11-16", cfg.OnCall[0].Start)
	require.Equal(t, "10:00", cfg.OnCall[0].Handoff.At)

	_, err = DecodeObject("oncall", []byte("name: r\nshift: 1w\n"))
	require.ErrorContains(t, err, "shift")
}

func TestMergeKeepsAgentUpgradesFromGit(t *testing.T) {
	qa := AgentUpgradeRing{Name: "qa", On: Selector{Host: StringList{"qa-*"}}, Version: UpgradeLatest,
		Window: &Repeat{Days: StringList{"tue"}, At: "14:00", Duration: Duration{time.Hour}},
		After:  &UpgradeAfter{Ring: "x"}, Canary: new(1), MaxParallel: new(5), File: "agents.yaml"}
	git := &Config{AgentUpgrades: []AgentUpgradeRing{qa}}
	ui := &Config{AgentUpgrades: []AgentUpgradeRing{{Name: "ui-ring"}}}
	merged, sup := Merge(git, ui)
	require.Empty(t, sup)
	require.Equal(t, []AgentUpgradeRing{qa}, merged.AgentUpgrades)

	merged.AgentUpgrades[0].Name = "changed"
	*merged.AgentUpgrades[0].Canary = 9
	merged.AgentUpgrades[0].Window.At = "00:00"
	merged.AgentUpgrades[0].After.Ring = "y"
	merged.AgentUpgrades[0].On.Host[0] = "z"
	merged.AgentUpgrades = append(merged.AgentUpgrades, AgentUpgradeRing{Name: "more"})
	require.Len(t, git.AgentUpgrades, 1)
	require.Equal(t, "qa", git.AgentUpgrades[0].Name)
	require.Equal(t, 1, *git.AgentUpgrades[0].Canary)
	require.Equal(t, "14:00", git.AgentUpgrades[0].Window.At)
	require.Equal(t, "x", git.AgentUpgrades[0].After.Ring)
	require.Equal(t, StringList{"qa-*"}, git.AgentUpgrades[0].On.Host)

	merged, _ = Merge(&Config{}, ui)
	require.Empty(t, merged.AgentUpgrades)
}

package config

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// upgradeRings is the binding example of agent_upgrades.
const upgradeRings = `agent_upgrades:
  - name: qa
    on: { tags: { env: [qa] } }
    version: latest
    window: { days: [tue], at: "14:00", duration: 2h }
  - name: staging
    on: { tags: { env: [stage, staging] } }
    version: latest
    after: { ring: qa, soak: 24h }
  - name: prod
    on: { tags: { env: [prod] } }
    version: 0.8.0
    after: { ring: staging, soak: 24h }
    window: { days: [wed], at: "15:00", duration: 2h }
    canary: 1
    canary_soak: 15m
    max_parallel: 5
    paused: false
`

func TestLoadAgentUpgrades(t *testing.T) {
	cfg, err := LoadDir(writeDir(t, map[string]string{"agents.yaml": upgradeRings}))
	require.NoError(t, err)
	require.Len(t, cfg.AgentUpgrades, 3)
	qa, staging, prod := cfg.AgentUpgrades[0], cfg.AgentUpgrades[1], cfg.AgentUpgrades[2]
	require.Equal(t, "qa", qa.Name)
	require.Equal(t, map[string]StringList{"env": {"qa"}}, qa.On.Tags)
	require.Equal(t, UpgradeLatest, qa.Version)
	require.Nil(t, qa.After)
	require.Equal(t, StringList{"tue"}, qa.Window.Days)
	require.Equal(t, "staging", staging.Name)
	require.Nil(t, staging.Window)
	require.Equal(t, "qa", staging.After.Ring)
	require.Equal(t, 24*time.Hour, staging.After.Soak.Duration)

	require.Equal(t, "0.8.0", prod.Version)
	require.Equal(t, StringList{"wed"}, prod.Window.Days)
	require.Equal(t, "15:00", prod.Window.At)
	require.Equal(t, 2*time.Hour, prod.Window.Duration.Duration)
	require.Equal(t, "staging", prod.After.Ring)
	require.Equal(t, 24*time.Hour, prod.After.Soak.Duration)
	require.Equal(t, 1, prod.CanaryCount())
	require.Equal(t, 15*time.Minute, prod.CanarySoakDuration())
	require.Equal(t, 5, prod.Parallel())
	require.False(t, prod.Paused)
	for _, r := range cfg.AgentUpgrades {
		require.Equal(t, "agents.yaml", r.File)
	}
	// Defaults when unset.
	require.Equal(t, 1, qa.CanaryCount())
	require.Equal(t, 15*time.Minute, qa.CanarySoakDuration())
	require.Equal(t, 5, qa.Parallel())

	_, err = Validate(cfg, ValidateOptions{SkipRefs: true})
	require.NoError(t, err)

	cfg, err = LoadDir(writeDir(t, map[string]string{"agents.yaml": "agent_upgrades:\n  - name: qa\n    on: {host: [\"*\"]}\n    version: latest\n    canary: 0\n    canary_soak: 0s\n    max_parallel: 2\n"}))
	require.NoError(t, err)
	require.Equal(t, 0, cfg.AgentUpgrades[0].CanaryCount())
	require.Equal(t, time.Duration(0), cfg.AgentUpgrades[0].CanarySoakDuration())
	require.Equal(t, 2, cfg.AgentUpgrades[0].Parallel())

	for _, c := range []struct{ yaml, key string }{
		{"    canary_soke: 1m\n", "canary_soke"},
		{"    window: {dayz: [tue], at: \"14:00\", duration: 2h}\n", "dayz"},
		{"    after: {rings: qa}\n", "rings"},
		{"    on: {tags: {env: [qa]}, hosts: [x]}\n", "hosts"},
	} {
		y := "agent_upgrades:\n  - name: qa\n    version: latest\n" + c.yaml
		if c.key != "hosts" {
			y += "    on: {host: [\"*\"]}\n"
		}
		_, err := LoadDir(writeDir(t, map[string]string{"agents.yaml": y}))
		require.Error(t, err, c.key)
		require.ErrorContains(t, err, "agents.yaml", c.key)
		require.ErrorContains(t, err, c.key)
	}
}

func TestLoadAgentUpgradesOneFile(t *testing.T) {
	ring := func(name string) string {
		return "agent_upgrades:\n  - name: " + name + "\n    on: {host: [\"*\"]}\n    version: latest\n"
	}
	_, err := LoadDir(writeDir(t, map[string]string{"a.yaml": ring("qa"), "b.yaml": ring("prod")}))
	require.EqualError(t, err, "agent_upgrades defined in both a.yaml and b.yaml")

	cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": ring("qa"), "b.yaml": okChannel}))
	require.NoError(t, err)
	require.Len(t, cfg.AgentUpgrades, 1)
	require.Equal(t, "a.yaml", cfg.AgentUpgrades[0].File)
}

func TestValidateAgentUpgrades(t *testing.T) {
	const (
		nameMsg    = "name: name must match ^[a-z0-9_-]{1,63}$"
		versionMsg = "version: must be latest or x.y.z (like 0.8.0)"
	)
	ring := func(name, extra string) string {
		return "  - name: " + name + "\n    on: {tags: {env: [" + "x" + "]}}\n" + extra
	}
	latest := "    version: latest\n"
	cases := []struct {
		name     string
		rings    string
		problems []string
		warning  string
	}{
		{name: "valid example", rings: upgradeRings[len("agent_upgrades:\n"):]},
		{name: "upper-case name", rings: ring("QA", latest), problems: []string{`agents.yaml: agent_upgrade "QA": ` + nameMsg}},
		{name: "empty name", rings: "  - name: \"\"\n    on: {host: [\"*\"]}\n" + latest, problems: []string{`agents.yaml: agent_upgrade "": ` + nameMsg}},
		{name: "space in name", rings: ring(`"q a"`, latest), problems: []string{`agents.yaml: agent_upgrade "q a": ` + nameMsg}},
		{name: "long name", rings: ring("a234567890123456789012345678901234567890123456789012345678901234", latest),
			problems: []string{`agents.yaml: agent_upgrade "a234567890123456789012345678901234567890123456789012345678901234": ` + nameMsg}},
		{name: "underscore and dash", rings: ring("qa_1-b", latest)},
		{name: "duplicate", rings: ring("qa", latest) + ring("qa", latest),
			problems: []string{`agents.yaml: agent_upgrade "qa": name: duplicate name (also in agents.yaml)`}},
		{name: "empty on", rings: "  - name: qa\n" + latest, problems: []string{`agents.yaml: agent_upgrade "qa": on: a selector is required`}},
		{name: "empty on mapping", rings: "  - name: qa\n    on: {}\n" + latest, problems: []string{`agents.yaml: agent_upgrade "qa": on: a selector is required`}},
		{name: "no version", rings: ring("qa", ""), problems: []string{`agents.yaml: agent_upgrade "qa": ` + versionMsg}},
		{name: "empty version", rings: ring("qa", "    version: \"\"\n"), problems: []string{`agents.yaml: agent_upgrade "qa": ` + versionMsg}},
		{name: "short version", rings: ring("qa", "    version: \"0.8\"\n"), problems: []string{`agents.yaml: agent_upgrade "qa": ` + versionMsg}},
		{name: "v version", rings: ring("qa", "    version: v0.8.0\n"), problems: []string{`agents.yaml: agent_upgrade "qa": ` + versionMsg}},
		{name: "stable", rings: ring("qa", "    version: stable\n"), problems: []string{`agents.yaml: agent_upgrade "qa": ` + versionMsg}},
		{name: "exact version", rings: ring("qa", "    version: 0.8.0\n")},
		{name: "after a later ring", rings: ring("qa", latest+"    after: {ring: prod}\n") + ring("prod", latest),
			problems: []string{`agents.yaml: agent_upgrade "qa": after.ring: no ring "prod" earlier in the list`}},
		{name: "after itself", rings: ring("prod", latest+"    after: {ring: prod}\n"),
			problems: []string{`agents.yaml: agent_upgrade "prod": after.ring: no ring "prod" earlier in the list`}},
		{name: "after unknown", rings: ring("qa", latest) + ring("staging", latest+"    after: {ring: prod}\n"),
			problems: []string{`agents.yaml: agent_upgrade "staging": after.ring: no ring "prod" earlier in the list`}},
		{name: "after empty ring", rings: ring("qa", latest) + ring("staging", latest+"    after: {soak: 1h}\n"),
			problems: []string{`agents.yaml: agent_upgrade "staging": after.ring: no ring "" earlier in the list`}},
		{name: "soak too long", rings: ring("qa", latest) + ring("staging", latest+"    after: {ring: qa, soak: 721h}\n"),
			problems: []string{`agents.yaml: agent_upgrade "staging": after.soak: must be between 0 and 720h`}},
		{name: "soak negative", rings: ring("qa", latest) + ring("staging", latest+"    after: {ring: qa, soak: -1s}\n"),
			problems: []string{`agents.yaml: agent_upgrade "staging": after.soak: must be between 0 and 720h`}},
		{name: "soak zero", rings: ring("qa", latest) + ring("staging", latest+"    after: {ring: qa, soak: 0s}\n")},
		{name: "soak max", rings: ring("qa", latest) + ring("staging", latest+"    after: {ring: qa, soak: 720h}\n")},
		{name: "canary negative", rings: ring("qa", latest+"    canary: -1\n"), problems: []string{`agents.yaml: agent_upgrade "qa": canary: must be 0 or more`}},
		{name: "canary_soak too long", rings: ring("qa", latest+"    canary_soak: 25h\n"),
			problems: []string{`agents.yaml: agent_upgrade "qa": canary_soak: must be between 0 and 24h`}},
		{name: "canary_soak negative", rings: ring("qa", latest+"    canary_soak: -1m\n"),
			problems: []string{`agents.yaml: agent_upgrade "qa": canary_soak: must be between 0 and 24h`}},
		{name: "max_parallel zero", rings: ring("qa", latest+"    max_parallel: 0\n"),
			problems: []string{`agents.yaml: agent_upgrade "qa": max_parallel: must be 1 or more`}},
		{name: "bad window", rings: ring("qa", latest+"    window: {days: [tuesday], at: \"25:00\", duration: 0s, timezone: Mars/Base}\n"),
			problems: []string{
				`agents.yaml: agent_upgrade "qa": window.days: unknown day "tuesday"`,
				`agents.yaml: agent_upgrade "qa": window.at: must be HH:MM (24h)`,
				`agents.yaml: agent_upgrade "qa": window.duration: must be > 0 and <= 168h`,
				`agents.yaml: agent_upgrade "qa": window.timezone: unknown time zone "Mars/Base"`,
			}},
		{name: "window with zone", rings: ring("qa", latest+"    window: {at: \"09:00\", duration: 1h, timezone: America/New_York}\n")},
		{name: "earlier ring lower", rings: ring("qa", "    version: 0.8.0\n") + ring("staging", "    version: 0.8.1\n    after: {ring: qa}\n"),
			warning: `agents.yaml: agent_upgrade "staging": after.ring: ring "qa" targets 0.8.0, below 0.8.1; this gate never opens`},
		{name: "earlier ring latest", rings: ring("qa", latest) + ring("staging", "    version: 0.8.1\n    after: {ring: qa}\n")},
		{name: "earlier ring equal", rings: ring("qa", "    version: 0.8.1\n") + ring("staging", "    version: 0.8.1\n    after: {ring: qa}\n")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg, err := LoadDir(writeDir(t, map[string]string{"agents.yaml": "agent_upgrades:\n" + c.rings}))
			require.NoError(t, err)
			warnings, err := Validate(cfg, ValidateOptions{SkipRefs: true})
			if c.problems == nil {
				require.NoError(t, err)
			} else {
				var ve *ValidationError
				require.ErrorAs(t, err, &ve)
				require.Equal(t, c.problems, ve.Problems)
			}
			var upgradeWarnings []string
			for _, w := range warnings {
				if len(w) > len("agents.yaml: agent_upgrade") && w[:len("agents.yaml: agent_upgrade")] == "agents.yaml: agent_upgrade" {
					upgradeWarnings = append(upgradeWarnings, w)
				}
			}
			if c.warning == "" {
				require.Empty(t, upgradeWarnings)
			} else {
				require.Equal(t, []string{c.warning}, upgradeWarnings)
			}
		})
	}
}

func TestValidateMaintenanceRepeatUnchanged(t *testing.T) {
	y := "maintenance:\n  - name: m\n    targets: [{server: \"web-*\"}]\n    repeat: {days: [tuesday], at: \"25:00\", duration: 0s, timezone: Mars/Base}\n"
	cfg, err := LoadDir(writeDir(t, map[string]string{"m.yaml": y}))
	require.NoError(t, err)
	_, err = Validate(cfg, ValidateOptions{SkipRefs: true})
	var ve *ValidationError
	require.ErrorAs(t, err, &ve)
	require.Equal(t, []string{
		`m.yaml: maintenance "m": repeat.days: unknown day "tuesday"`,
		`m.yaml: maintenance "m": repeat.at: must be HH:MM (24h)`,
		`m.yaml: maintenance "m": repeat.duration: must be > 0 and <= 168h`,
		`m.yaml: maintenance "m": repeat.timezone: unknown time zone "Mars/Base"`,
	}, ve.Problems)
}

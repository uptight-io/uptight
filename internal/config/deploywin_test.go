package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestValidateMaintenanceTargets(t *testing.T) {
	svcs := map[string]bool{"shop": true}
	for _, tc := range []struct {
		name     string
		targets  []MaintenanceTarget
		services map[string]bool
		want     []TargetProblem
	}{
		{"none", nil, svcs, []TargetProblem{{"targets", "at least one target is required"}}},
		{"two fields", []MaintenanceTarget{{Check: "a", Service: "s"}}, svcs,
			[]TargetProblem{{"targets[0]", "set exactly one of check, server, service or tags"}}},
		{"bad check glob", []MaintenanceTarget{{Check: "["}}, svcs, []TargetProblem{{"targets[0].check", "invalid glob"}}},
		{"bad server glob", []MaintenanceTarget{{Server: "["}}, svcs, []TargetProblem{{"targets[0].server", "invalid glob"}}},
		{"unknown service", []MaintenanceTarget{{Service: "nope"}}, svcs,
			[]TargetProblem{{"targets[0].service", `unknown service "nope"`}}},
		{"unknown service, no names", []MaintenanceTarget{{Service: "nope"}}, nil, nil},
		{"empty tag value", []MaintenanceTarget{{Tags: map[string]StringList{"role": {""}}}}, svcs,
			[]TargetProblem{{"targets[0].tags", "every key needs at least one non-empty value"}}},
		{"valid", []MaintenanceTarget{{Service: "shop"}, {Tags: map[string]StringList{"role": {"web"}}}}, svcs, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, ValidateMaintenanceTargets(tc.targets, tc.services))
		})
	}
}

func TestMaintenanceAnnounceConfig(t *testing.T) {
	const deploys = "channels:\n  - name: deploys\n    type: slack\n    webhook_url: https://hooks.example.com/d\n"
	_, err := LoadDir(writeDir(t, map[string]string{
		"a.yaml": deploys + "maintenance_announce: [deploys]\n",
		"b.yaml": "maintenance_announce: ops\n",
	}))
	require.EqualError(t, err, "maintenance_announce defined in both a.yaml and b.yaml")

	cfg, err := LoadDir(writeDir(t, map[string]string{
		"a.yaml": deploys + "maintenance_announce: deploys\n",
		"b.yaml": "maintenance_announce: []\n",
	}))
	require.NoError(t, err)
	require.Equal(t, []string{"deploys"}, cfg.MaintenanceAnnounce)
	require.NoError(t, func() error { _, err := Validate(cfg, ValidateOptions{}); return err }())

	cfg, err = LoadDir(writeDir(t, map[string]string{
		"a.yaml": deploys + "maintenance_announce: [deploys, nope, deploys]\n",
	}))
	require.NoError(t, err)
	problems := validateProblems(t, cfg, ValidateOptions{})
	require.Contains(t, problems, `maintenance_announce: unknown channel "nope"`)
	require.Contains(t, problems, `maintenance_announce: duplicate channel "deploys"`)

	problems = validateProblems(t, cfg, ValidateOptions{SkipRefs: true})
	require.NotContains(t, problems, `maintenance_announce: unknown channel "nope"`)
	require.Contains(t, problems, `maintenance_announce: duplicate channel "deploys"`)

	merged, _ := Merge(&Config{MaintenanceAnnounce: []string{"a"}}, &Config{MaintenanceAnnounce: []string{"b"}})
	require.Equal(t, []string{"a"}, merged.MaintenanceAnnounce)
}

func TestMaintenanceValidationUnchanged(t *testing.T) {
	cfg, err := LoadDir(writeDir(t, map[string]string{
		"x.yaml": okChannel + okRule + "maintenance:\n  - name: w\n    start: 2026-11-20T02:00:00Z\n    end: 2026-11-20T04:00:00Z\n" +
			"  - name: v\n    targets: [{check: \"[\"}, {service: nope}, {}]\n    repeat: {at: \"02:00\", duration: 1h}\n",
	}))
	require.NoError(t, err)
	problems := validateProblems(t, cfg, ValidateOptions{})
	require.Equal(t, []string{
		`x.yaml: maintenance "w": targets: at least one target is required`,
		`x.yaml: maintenance "v": targets[0].check: invalid glob`,
		`x.yaml: maintenance "v": targets[1].service: unknown service "nope"`,
		`x.yaml: maintenance "v": targets[2]: set exactly one of check, server, service or tags`,
	}, problems)
}

package config

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func loadVulnAlerts(t *testing.T, doc string) *VulnerabilityAlerts {
	t.Helper()
	cfg, err := LoadDir(writeDir(t, map[string]string{"vulns.yaml": doc}))
	require.NoError(t, err)
	return cfg.VulnerabilityAlerts
}

func TestVulnerabilityAlertsOn(t *testing.T) {
	var none *VulnerabilityAlerts
	require.False(t, none.On())
	require.False(t, none.Covers("prod"))
	require.Equal(t, "warning", none.CheckSeverity())
	require.Nil(t, loadVulnAlerts(t, okChannel), "absent means off")

	v := loadVulnAlerts(t, "vulnerability_alerts: {}\n")
	require.NotNil(t, v)
	require.True(t, v.On())
	require.Equal(t, "warning", v.CheckSeverity())
	require.True(t, v.Covers("prod"))
	require.True(t, v.Covers("none"))
	require.Equal(t, "vulns.yaml", v.File)

	v = loadVulnAlerts(t, "vulnerability_alerts: {enabled: false}\n")
	require.False(t, v.On())
	require.False(t, v.Covers("prod"))

	v = loadVulnAlerts(t, "vulnerability_alerts: {severity: critical}\n")
	require.True(t, v.On())
	require.Equal(t, "critical", v.CheckSeverity())

	v = loadVulnAlerts(t, "vulnerability_alerts:\n  enabled: true\n  envs: [prod, \"Prod EU\"]\n")
	require.True(t, v.Covers("prod"))
	require.True(t, v.Covers("Prod EU"))
	require.False(t, v.Covers("qa"))
}

func TestVulnerabilityAlertsValidate(t *testing.T) {
	long := strings.Repeat("e", 257)
	cases := []struct {
		name, doc string
		problems  []string
	}{
		{"empty", "vulnerability_alerts: {}\n", nil},
		{"full", "vulnerability_alerts: {enabled: true, severity: critical, envs: [prod, qa]}\n", nil},
		{"warning", "vulnerability_alerts: {severity: warning}\n", nil},
		{"bad severity", "vulnerability_alerts: {severity: info}\n",
			[]string{"vulnerability_alerts: severity must be warning or critical"}},
		{"empty env", "vulnerability_alerts: {envs: [prod, \"\"]}\n", []string{"vulnerability_alerts: envs: empty env"}},
		{"long env", "vulnerability_alerts: {envs: [" + long + "]}\n",
			[]string{`vulnerability_alerts: envs: "` + long + `" longer than 256 bytes`}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": okChannel + okRule, "vulns.yaml": c.doc}))
			require.NoError(t, err)
			_, err = Validate(cfg, ValidateOptions{SkipRefs: true})
			if c.problems == nil {
				require.NoError(t, err)
				return
			}
			var ve *ValidationError
			require.ErrorAs(t, err, &ve)
			require.Equal(t, c.problems, ve.Problems)
		})
	}

	_, err := LoadDir(writeDir(t, map[string]string{"vulns.yaml": "vulnerability_alerts: {severity: warning, extra: 1}\n"}))
	require.Error(t, err, "unknown keys are refused")
}

func TestVulnerabilityAlertsOneFile(t *testing.T) {
	_, err := LoadDir(writeDir(t, map[string]string{"a.yaml": "vulnerability_alerts: {}\n",
		"b.yaml": "vulnerability_alerts: {severity: critical}\n"}))
	require.EqualError(t, err, "vulnerability_alerts defined in both a.yaml and b.yaml")
}

func TestVulnerabilityAlertsGitOnly(t *testing.T) {
	git := &Config{VulnerabilityAlerts: &VulnerabilityAlerts{Severity: "critical", Envs: StringList{"prod"}, File: "v.yaml"}}
	ui := &Config{VulnerabilityAlerts: &VulnerabilityAlerts{Enabled: new(false), File: UIFile}}
	merged, _ := Merge(git, ui)
	require.Equal(t, git.VulnerabilityAlerts, merged.VulnerabilityAlerts)
	require.NotSame(t, git.VulnerabilityAlerts, merged.VulnerabilityAlerts, "the merge shares nothing with git")

	merged, _ = Merge(&Config{}, ui)
	require.Nil(t, merged.VulnerabilityAlerts, "a UI set never turns alerts on or off")
}

func TestValidateVulnerabilityMatchType(t *testing.T) {
	doc := okChannel + `alert_rules:
  - name: r1
    match: {}
    channels: [s1]
  - name: vulns
    match: {type: [vulnerability]}
    channels: [s1]
services:
  - name: web
    display: Web
    members:
      match:
        - type: [vulnerability]
`
	cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": doc}))
	require.NoError(t, err)
	warnings, err := Validate(cfg, ValidateOptions{SkipRefs: true})
	require.NoError(t, err)
	for _, w := range warnings {
		require.NotContains(t, w, "vulnerability", w)
	}

	cfg, err = LoadDir(writeDir(t, map[string]string{"a.yaml": okChannel + okRule +
		"defaults:\n  by_type:\n    vulnerability: {interval: 1m}\n"}))
	require.NoError(t, err)
	warnings, err = Validate(cfg, ValidateOptions{SkipRefs: true})
	require.NoError(t, err)
	require.Contains(t, strings.Join(warnings, "\n"), "by_type.vulnerability")
	require.Contains(t, strings.Join(warnings, "\n"), "applies to no check")

	cfg, err = LoadDir(writeDir(t, map[string]string{"a.yaml": okChannel + okRule +
		"checks:\n  - name: c\n    type: vulnerability\n    env: prod\n    severity: info\n"}))
	require.NoError(t, err)
	_, err = Validate(cfg, ValidateOptions{SkipRefs: true})
	var ve *ValidationError
	require.ErrorAs(t, err, &ve)
	require.Contains(t, strings.Join(ve.Problems, "\n"), `unknown type "vulnerability"`)
}

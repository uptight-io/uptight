package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func loadRemediation(t *testing.T, doc string) *VulnerabilityRemediation {
	t.Helper()
	cfg, err := LoadDir(writeDir(t, map[string]string{"remediation.yaml": doc}))
	require.NoError(t, err)
	return cfg.VulnerabilityRemediation
}

func TestVulnerabilityRemediationOn(t *testing.T) {
	var none *VulnerabilityRemediation
	require.False(t, none.On())
	require.False(t, none.AutoOn())
	require.Equal(t, RemediateMinKEV, none.AutoMin())
	require.Nil(t, loadRemediation(t, okChannel), "absent means off")

	v := loadRemediation(t, "vulnerability_remediation: {}\n")
	require.False(t, v.On(), "present but not enabled is off")
	require.Equal(t, "remediation.yaml", v.File)

	v = loadRemediation(t, "vulnerability_remediation: {enabled: true}\n")
	require.True(t, v.On())
	require.False(t, v.AutoOn())
	require.False(t, v.AutoCovers("prod"))

	v = loadRemediation(t, "vulnerability_remediation:\n  enabled: true\n  auto: {enabled: true, min: high, envs: [staging]}\n")
	require.True(t, v.AutoOn())
	require.Equal(t, RemediateMinHigh, v.AutoMin())
	require.True(t, v.AutoCovers("staging"))
	require.False(t, v.AutoCovers("prod"))

	v = loadRemediation(t, "vulnerability_remediation:\n  enabled: true\n  auto: {enabled: true}\n")
	require.True(t, v.AutoCovers("none"), "no envs: every env")
	require.Equal(t, RemediateMinKEV, v.AutoMin())
}

func TestVulnerabilityRemediationValidate(t *testing.T) {
	cases := []struct {
		name, doc string
		problems  []string
	}{
		{"empty", "vulnerability_remediation: {}\n", nil},
		{"full", "vulnerability_remediation: {enabled: true, auto: {enabled: true, min: critical, envs: [prod]}}\n", nil},
		{"bad min", "vulnerability_remediation: {enabled: true, auto: {min: medium}}\n",
			[]string{"vulnerability_remediation: auto.min must be kev, critical or high"}},
		{"auto without enabled", "vulnerability_remediation: {auto: {enabled: true}}\n",
			[]string{"vulnerability_remediation: auto.enabled needs enabled: true"}},
		{"empty env", "vulnerability_remediation: {enabled: true, auto: {envs: [\"\"]}}\n",
			[]string{"vulnerability_remediation: auto.envs: empty env"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": okChannel + okRule, "r.yaml": c.doc}))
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
	_, err := LoadDir(writeDir(t, map[string]string{"r.yaml": "vulnerability_remediation: {enabled: true, reboot: true}\n"}))
	require.Error(t, err, "unknown keys are refused")
	_, err = LoadDir(writeDir(t, map[string]string{"a.yaml": "vulnerability_remediation: {}\n",
		"b.yaml": "vulnerability_remediation: {enabled: true}\n"}))
	require.EqualError(t, err, "vulnerability_remediation defined in both a.yaml and b.yaml")
}

func TestVulnerabilityRemediationGitOnly(t *testing.T) {
	git := &Config{VulnerabilityRemediation: &VulnerabilityRemediation{Enabled: true,
		Auto: &RemediationAuto{Enabled: true, Envs: StringList{"qa"}}, File: "r.yaml"}}
	ui := &Config{VulnerabilityRemediation: &VulnerabilityRemediation{Enabled: true, File: UIFile}}
	merged, _ := Merge(git, ui)
	require.Equal(t, git.VulnerabilityRemediation, merged.VulnerabilityRemediation)
	require.NotSame(t, git.VulnerabilityRemediation.Auto, merged.VulnerabilityRemediation.Auto)
	merged, _ = Merge(&Config{}, ui)
	require.Nil(t, merged.VulnerabilityRemediation, "the UI never turns remediation on")
}

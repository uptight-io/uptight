package config

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestEffectiveIntermittentBuiltIn(t *testing.T) {
	require.Equal(t, Intermittent{Enabled: true, Failures: 3, Of: 10},
		Effective(Defaults{}, Check{Type: "http-flow"}).Intermittent)
	for _, typ := range []string{"http", "tcp", "ping", "agent-http", "disk", "agent"} {
		require.Equal(t, Intermittent{Enabled: false, Failures: 3, Of: 10},
			Effective(Defaults{}, Check{Type: typ}).Intermittent, typ)
	}
}

func TestEffectiveIntermittentPrecedence(t *testing.T) {
	d := Defaults{
		SettingsPatch: SettingsPatch{Intermittent: &IntermittentPatch{Enabled: new(true), Failures: new(4)}},
		ByType: map[string]SettingsPatch{
			"http": {Intermittent: &IntermittentPatch{Of: new(20)}},
		},
		Overrides: []Override{
			{Match: Match{Env: StringList{"prod"}}, SettingsPatch: SettingsPatch{Intermittent: &IntermittentPatch{Failures: new(5)}}},
			{Match: Match{Check: StringList{"a*"}}, SettingsPatch: SettingsPatch{Intermittent: &IntermittentPatch{Enabled: new(false)}}},
		},
	}
	flowOff := d
	flowOff.ByType = map[string]SettingsPatch{
		"http":      d.ByType["http"],
		"http-flow": {Intermittent: &IntermittentPatch{Enabled: new(false)}},
	}
	for _, tc := range []struct {
		name string
		d    Defaults
		c    Check
		want Intermittent
	}{
		{"http staging", d, Check{Name: "b", Type: "http", Env: "staging"}, Intermittent{true, 4, 20}},
		{"http prod", d, Check{Name: "b", Type: "http", Env: "prod"}, Intermittent{true, 5, 20}},
		{"http a1 prod", d, Check{Name: "a1", Type: "http", Env: "prod"}, Intermittent{false, 5, 20}},
		{"http a1 prod own", d, Check{Name: "a1", Type: "http", Env: "prod",
			SettingsPatch: SettingsPatch{Intermittent: &IntermittentPatch{Enabled: new(true), Failures: new(6)}}}, Intermittent{true, 6, 20}},
		{"flow staging", d, Check{Name: "b", Type: "http-flow", Env: "staging"}, Intermittent{true, 4, 10}},
		{"flow staging by_type off", flowOff, Check{Name: "b", Type: "http-flow", Env: "staging"}, Intermittent{false, 4, 10}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, Effective(tc.d, tc.c).Intermittent)
		})
	}
}

func TestEffectiveIntermittentOmittedEnabledInherits(t *testing.T) {
	d := Defaults{ByType: map[string]SettingsPatch{"http": {Intermittent: &IntermittentPatch{Failures: new(4)}}}}
	require.Equal(t, Intermittent{false, 4, 10}, Effective(d, Check{Type: "http"}).Intermittent)
	require.Equal(t, Intermittent{true, 3, 10}, Effective(d, Check{Type: "http-flow"}).Intermittent)
}

func TestEffectiveIntermittentSanitizes(t *testing.T) {
	own := func(p IntermittentPatch) Check {
		return Check{Type: "http-flow", SettingsPatch: SettingsPatch{Intermittent: &p}}
	}
	require.Equal(t, 10, Effective(Defaults{}, own(IntermittentPatch{Of: new(3)})).Intermittent.Of)
	require.Equal(t, 3, Effective(Defaults{}, own(IntermittentPatch{Failures: new(1)})).Intermittent.Failures)
	d := Defaults{ByType: map[string]SettingsPatch{"http-flow": {Intermittent: &IntermittentPatch{Of: new(5)}}}}
	require.Equal(t, Intermittent{true, 4, 5}, Effective(d, own(IntermittentPatch{Failures: new(9)})).Intermittent)
	require.Equal(t, 10, Effective(Defaults{}, own(IntermittentPatch{Of: new(60)})).Intermittent.Of)
}

const (
	intermittentFlow = "checks:\n  - name: f\n    type: http-flow\n    env: prod\n    severity: info\n" +
		"    steps:\n      - get: https://x.example/a\n"
	intermittentAgent = "agent_checks:\n  - name: web\n    kind: http\n    target: http://localhost:8080/health\n" +
		"    severity: info\n    on: { host: [web*] }\n"
)

func TestValidateIntermittent(t *testing.T) {
	for _, tc := range []struct {
		name, yaml, problem, onlyOneAbout string
	}{
		{name: "defaults of", yaml: "defaults:\n  intermittent: {of: 3}\n",
			problem: "defaults: intermittent.of: intermittent.of must be between 4 and 50"},
		{name: "by_type of", yaml: "defaults:\n  by_type:\n    http-flow:\n      intermittent: {of: 51}\n",
			problem: "by_type.http-flow.intermittent.of"},
		{name: "override failures", yaml: "defaults:\n  overrides:\n    - match: {env: [prod]}\n      intermittent: {failures: 1}\n",
			problem: "overrides[0].intermittent.failures: intermittent.failures must be between 2 and 49"},
		{name: "check per level", yaml: intermittentFlow + "    intermittent: {failures: 10, of: 10}\n",
			problem: `check "f": intermittent.failures must be below intermittent.of`, onlyOneAbout: `check "f"`},
		{name: "check effective", yaml: "defaults:\n  by_type:\n    http-flow:\n      intermittent: {of: 5}\n" +
			intermittentFlow + "    intermittent: {failures: 5}\n",
			problem:      `check "f": intermittent: failures 5 must be below of 5 (after defaults, by_type and overrides)`,
			onlyOneAbout: `check "f"`},
		{name: "agent check effective", yaml: "defaults:\n  by_type:\n    agent-http:\n      intermittent: {of: 8}\n" +
			intermittentAgent + "    intermittent: {failures: 9}\n",
			problem: `agent_check "web": intermittent: failures 9 must be below of 8`},
		{name: "valid", yaml: intermittentFlow + "    intermittent: {enabled: true, failures: 2, of: 4}\n" +
			intermittentAgent + "    intermittent: {enabled: false}\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := validateYAML(t, tc.yaml, ValidateOptions{})
			if tc.problem == "" {
				require.NoError(t, err)
				return
			}
			var ve *ValidationError
			require.ErrorAs(t, err, &ve)
			require.True(t, hasWarning(ve.Problems, tc.problem), "want %q in %q", tc.problem, ve.Problems)
			if tc.onlyOneAbout != "" {
				n := 0
				for _, p := range ve.Problems {
					if strings.Contains(p, tc.onlyOneAbout) {
						n++
					}
				}
				require.Equal(t, 1, n, "problems about %s: %q", tc.onlyOneAbout, ve.Problems)
			}
		})
	}
}

func TestIntermittentStrictKeys(t *testing.T) {
	for _, tc := range []struct{ name, yaml string }{
		{"defaults", "defaults:\n  intermittent: {enable: true}\n"},
		{"by_type", "defaults:\n  by_type:\n    http:\n      intermittent: {enable: true}\n"},
		{"override", "defaults:\n  overrides:\n    - match: {env: [prod]}\n      intermittent: {enable: true}\n"},
		{"check", intermittentFlow + "    intermittent: {enable: true}\n"},
		{"agent check", intermittentAgent + "    intermittent: {enable: true}\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, _, err := LoadBytes([]byte(tc.yaml), "a.yaml")
			require.ErrorContains(t, err, `unknown key "enable"`)
		})
	}
	_, _, _, err := LoadBytes([]byte(intermittentFlow+"    intermittent: true\n"), "a.yaml")
	require.ErrorContains(t, err, "expected a mapping")
	_, _, _, err = LoadBytes([]byte("discovery:\n  rules:\n    - name: r\n      action: watch\n      kind: pm2\n"+
		"      intermittent: {enabled: true}\n"), "a.yaml")
	require.ErrorContains(t, err, `unknown key "intermittent"`)
}

func TestSettingsPatchIntermittentJSON(t *testing.T) {
	b, err := json.Marshal(Check{Name: "a", Type: "http"})
	require.NoError(t, err)
	require.NotContains(t, string(b), "Intermittent")
	b, err = json.Marshal(Check{Name: "a", Type: "http",
		SettingsPatch: SettingsPatch{Intermittent: &IntermittentPatch{Enabled: new(false)}}})
	require.NoError(t, err)
	require.Contains(t, string(b), `"Intermittent":{"Enabled":false}`)
}

func TestObjectYAMLKeepsIntermittent(t *testing.T) {
	c := Check{Name: "f", Type: "http", Env: "prod", Severity: "info", URL: "https://x.example",
		SettingsPatch: SettingsPatch{Intermittent: &IntermittentPatch{Enabled: new(false), Of: new(20)}}}
	b, err := ObjectYAML(c)
	require.NoError(t, err)
	s := string(b)
	require.Contains(t, s, "intermittent:")
	require.Contains(t, s, "enabled: false")
	require.Contains(t, s, "of: 20")

	var doc string
	for _, line := range strings.SplitAfter(s, "\n") {
		if line != "" {
			doc += "    " + line
		}
	}
	doc = "checks:\n  -" + strings.TrimPrefix(doc, "   ")
	cfg, _, _, err := LoadBytes([]byte(doc), "a.yaml")
	require.NoError(t, err, doc)
	require.Len(t, cfg.Checks, 1)
	got := cfg.Checks[0]
	got.File = ""
	require.Equal(t, c, got)
}

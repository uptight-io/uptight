package config

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const runFromGoal = `checks:
  - name: billing-internal
    type: http
    env: qa
    severity: critical
    url: http://billing.qa.internal:8080/health
    headers: { X-Token: "${secret:billing_token}" }
    run_from:
      agents: { host: ["app-qa-01*"], tags: { env: [qa] } }
      central: false
      quorum: 1
`

func TestRunFromYAML(t *testing.T) {
	cfg, _, _, err := LoadBytes([]byte(runFromGoal), "a.yaml")
	require.NoError(t, err)
	require.Len(t, cfg.Checks, 1)
	c := cfg.Checks[0]
	require.Equal(t, &RunFrom{
		Agents:  Selector{Host: StringList{"app-qa-01*"}, Tags: map[string]StringList{"env": {"qa"}}},
		Central: false,
		Quorum:  new(1),
	}, c.RunFrom)
	require.True(t, c.AgentsOnly())

	_, _, _, err = LoadBytes([]byte(okCheck+"    run_from: { agent: {} }\n"), "a.yaml")
	require.ErrorContains(t, err, `unknown key "agent"`)

	cfg, _, _, err = LoadBytes([]byte(okCheck), "a.yaml")
	require.NoError(t, err)
	require.Nil(t, cfg.Checks[0].RunFrom)
	require.False(t, cfg.Checks[0].AgentsOnly())

	cfg, _, _, err = LoadBytes([]byte(okCheck+"    run_from: { central: true, agents: { host: [x] } }\n"), "a.yaml")
	require.NoError(t, err)
	require.False(t, cfg.Checks[0].AgentsOnly())
}

const literalWarn = "run_from: literal credential in %s is sent to the probing agents; use ${secret:name}"

func validateYAML(t *testing.T, body string, opts ValidateOptions) ([]string, error) {
	t.Helper()
	cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": okChannel + okRule + body}))
	require.NoError(t, err)
	return Validate(cfg, opts)
}

func hasWarning(ws []string, sub string) bool {
	for _, w := range ws {
		if strings.Contains(w, sub) {
			return true
		}
	}
	return false
}

func TestValidateRunFrom(t *testing.T) {
	const head = "checks:\n  - name: c\n    type: http\n    env: prod\n    severity: info\n    url: https://x.example\n"
	const flowHead = "checks:\n  - name: f\n    type: http-flow\n    env: prod\n    severity: info\n    steps:\n"
	const rf = "    run_from: { agents: { host: [web*] } }\n"
	res := mapResolver{"pw": "pw1", "c": "cookie", "tok": "t"}
	for _, tc := range []struct {
		name, yaml, problem, warning, noWarning string
	}{
		{name: "empty", yaml: head + "    run_from: {}\n", problem: `check "c": run_from.agents: set host or tags, or central: true`},
		{name: "central only", yaml: head + "    run_from: { central: true }\n"},
		{name: "quorum 0", yaml: head + "    run_from: { agents: { host: [web*] }, quorum: 0 }\n", problem: `check "c": run_from.quorum: quorum must be >= 1`},
		{name: "bad glob", yaml: head + "    run_from: { agents: { host: [\"[x\"] } }\n", problem: `check "c": run_from.agents.host[0]: invalid glob`},
		{name: "literal password", yaml: head + "    basic_auth: { username: u, password: p }\n" + rf,
			warning: `check "c": ` + strings.Replace(literalWarn, "%s", "basic_auth.password", 1)},
		{name: "secret password", yaml: head + "    basic_auth: { username: u, password: \"${secret:pw}\" }\n" + rf,
			noWarning: "literal credential"},
		{name: "literal authorization header", yaml: head + "    headers: { authorization: \"Bearer abc\" }\n" + rf,
			warning: strings.Replace(literalWarn, "%s", "headers.authorization", 1)},
		{name: "secret cookie", yaml: head + "    headers: { Cookie: \"${secret:c}\" }\n" + rf,
			noWarning: "literal credential"},
		{name: "url userinfo", yaml: "checks:\n  - name: c\n    type: http\n    env: prod\n    severity: info\n    url: http://u:p@h/\n" + rf,
			warning: strings.Replace(literalWarn, "%s", "url", 1)},
		{name: "flow form password", yaml: flowHead + "      - post: https://x.example/login\n        form: { username: u, password: hunter2 }\n" + rf,
			warning: strings.Replace(literalWarn, "%s", "steps[0].form.password", 1)},
		{name: "flow form variable", yaml: flowHead +
			"      - get: https://x.example/\n        extract: { pw: \"header:X-Pw\" }\n" +
			"      - post: https://x.example/login\n        form: { password: \"${pw}\" }\n" + rf,
			noWarning: "literal credential"},
		{name: "literal without run_from", yaml: head + "    basic_auth: { username: u, password: p }\n    headers: { Cookie: abc }\n",
			noWarning: "literal credential"},
		{name: "literal central only", yaml: head + "    basic_auth: { username: u, password: p }\n    run_from: { central: true }\n",
			noWarning: "literal credential"},
		{name: "flow literal without run_from", yaml: flowHead + "      - post: https://x.example/login\n        form: { password: hunter2 }\n",
			noWarning: "literal credential"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			warns, err := validateYAML(t, tc.yaml, ValidateOptions{Secrets: res})
			if tc.problem != "" {
				require.ErrorContains(t, err, tc.problem)
			} else {
				require.NoError(t, err)
			}
			if tc.warning != "" {
				require.True(t, hasWarning(warns, tc.warning), warns)
				n := 0
				for _, w := range warns {
					if strings.Contains(w, "literal credential") {
						n++
					}
				}
				require.Equal(t, 1, n, warns)
			}
			if tc.noWarning != "" {
				require.False(t, hasWarning(warns, tc.noWarning), warns)
			}
		})
	}
}

func TestValidateRunFromSecrets(t *testing.T) {
	const head = "checks:\n  - name: c\n    type: http\n    env: prod\n    severity: info\n    url: https://x.example\n    headers: { X-Token: \"${secret:tok}\" }\n"
	warns, err := validateYAML(t, head+"    run_from: { agents: { host: [web*] } }\n", ValidateOptions{Secrets: mapResolver{}, StrictSecrets: true})
	require.NoError(t, err)
	require.False(t, hasWarning(warns, "not available here"), warns)

	_, err = validateYAML(t, head+"    run_from: { central: true }\n", ValidateOptions{Secrets: mapResolver{}, StrictSecrets: true})
	require.ErrorContains(t, err, `secret "tok" not available here`)
}

func TestInterpolateCentralSkipsAgentsOnly(t *testing.T) {
	res := mapResolver{"other": "1"}
	mk := func(central bool) *Config {
		return &Config{Checks: []Check{{
			Name: "x", Type: "http", URL: "http://x/",
			Headers: map[string]string{"X-Token": "${secret:tok}"},
			RunFrom: &RunFrom{Agents: Selector{Host: StringList{"web*"}}, Central: central},
		}}}
	}
	cfg := mk(false)
	out, values, err := InterpolateCentral(cfg, res)
	require.NoError(t, err)
	require.Equal(t, "${secret:tok}", out.Checks[0].Headers["X-Token"])
	require.Empty(t, values)

	_, _, err = Interpolate(cfg, res)
	require.ErrorContains(t, err, "tok")

	_, _, err = InterpolateCentral(mk(true), res)
	require.Error(t, err)
}

func TestValidateRunFromTagWarning(t *testing.T) {
	const tagRule = "tag_rules:\n  - name: t\n    match: { runs: [java] }\n    tags: { role: app }\n"
	const chk = "checks:\n  - name: x\n    type: http\n    env: prod\n    severity: info\n    url: https://x.example\n" +
		"    run_from: { agents: { tags: { role: [api] } } }\n"
	warns, err := validateYAML(t, tagRule+chk, ValidateOptions{})
	require.NoError(t, err)
	require.True(t, hasWarning(warns, `check "x" selects on it`), warns)
}

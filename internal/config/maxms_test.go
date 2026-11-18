package config

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestEffectiveMaxMS(t *testing.T) {
	prod := Check{Name: "api-1", Type: "http", Env: "prod"}
	typed := func(typ string) Check { return Check{Name: "x", Type: typ, Env: "prod"} }

	require.Equal(t, 0, Effective(Defaults{}, prod).MaxMS)

	d := Defaults{SettingsPatch: SettingsPatch{MaxMS: new(5000)}}
	require.Equal(t, 5000, Effective(d, prod).MaxMS)
	for _, typ := range []string{"tcp", "ping", "http-flow", "agent-http", "agent-tcp", "pm2", "systemd"} {
		require.Equal(t, 5000, Effective(d, typed(typ)).MaxMS, typ)
	}
	for _, typ := range []string{"cert", "dns", "agent", "disk", "cpu", "memory", "io", "internal"} {
		require.Equal(t, 0, Effective(d, typed(typ)).MaxMS, typ)
	}

	d.ByType = map[string]SettingsPatch{"http": {MaxMS: new(16000)}}
	require.Equal(t, 16000, Effective(d, prod).MaxMS)
	require.Equal(t, 5000, Effective(d, typed("tcp")).MaxMS)

	d.Overrides = []Override{{Match: Match{Env: StringList{"prod"}}, SettingsPatch: SettingsPatch{MaxMS: new(20000)}}}
	require.Equal(t, 20000, Effective(d, prod).MaxMS)
	require.Equal(t, 16000, Effective(d, Check{Name: "s", Type: "http", Env: "staging"}).MaxMS)

	d.Overrides = append(d.Overrides, Override{Match: Match{Check: StringList{"api-*"}}, SettingsPatch: SettingsPatch{MaxMS: new(25000)}})
	require.Equal(t, 25000, Effective(d, prod).MaxMS, "later override wins")

	own := prod
	own.Expect.MaxMS = 300
	require.Equal(t, 300, Effective(d, own).MaxMS, "own expect.max_ms wins")
	tcp := typed("tcp")
	tcp.Expect.MaxMS = 400
	require.Equal(t, 400, Effective(d, tcp).MaxMS)
	ping := typed("ping")
	ping.Expect.MaxMS = 450
	require.Equal(t, 450, Effective(d, ping).MaxMS)

	plain := Defaults{SettingsPatch: SettingsPatch{MaxMS: new(5000)}}
	flow := typed("http-flow")
	flow.Expect.MaxMS = 300
	require.Equal(t, 5000, Effective(plain, flow).MaxMS, "flows ignore the check-level expect")

	bad := Defaults{SettingsPatch: SettingsPatch{MaxMS: new(0)}, ByType: map[string]SettingsPatch{"http": {MaxMS: new(-1)}}}
	require.Equal(t, 0, Effective(bad, prod).MaxMS)
	require.Equal(t, 0, Effective(Defaults{SettingsPatch: SettingsPatch{MaxMS: new(3600001)}}, prod).MaxMS)
	neg := prod
	neg.Expect.MaxMS = -5
	require.Equal(t, 5000, Effective(plain, neg).MaxMS)

	ownPatch := prod
	ownPatch.SettingsPatch.MaxMS = new(7000)
	require.Equal(t, 5000, Effective(plain, ownPatch).MaxMS, "a check's own max_ms is ignored")
}

func flowCheck() Check {
	return Check{Name: "f", Type: "http-flow", Steps: []Step{
		{Method: "GET", URL: "https://a/"},
		{Method: "GET", URL: "https://b/", Expect: Expect{MaxMS: 300}},
	}}
}

func TestCheckWithMaxMS(t *testing.T) {
	for _, typ := range []string{"http", "tcp", "ping"} {
		require.Equal(t, 16000, Check{Type: typ}.WithMaxMS(16000).Expect.MaxMS, typ)
		require.Equal(t, 300, Check{Type: typ, Expect: Expect{MaxMS: 300}}.WithMaxMS(16000).Expect.MaxMS, typ)
		require.Equal(t, 0, Check{Type: typ}.WithMaxMS(0).Expect.MaxMS, typ)
		require.Equal(t, 0, Check{Type: typ}.WithMaxMS(-1).Expect.MaxMS, typ)
	}
	for _, typ := range []string{"cert", "dns"} {
		require.Equal(t, 0, Check{Type: typ}.WithMaxMS(16000).Expect.MaxMS, typ)
	}

	out := flowCheck().WithMaxMS(16000)
	require.Equal(t, []int{16000, 300}, []int{out.Steps[0].Expect.MaxMS, out.Steps[1].Expect.MaxMS})
	steps := out.HTTPSteps()
	require.Equal(t, []int{16000, 300}, []int{steps[0].Expect.MaxMS, steps[1].Expect.MaxMS})

	withAuth := flowCheck()
	withAuth.BasicAuth = &BasicAuth{Username: "u"}
	require.NotNil(t, withAuth.WithMaxMS(16000).HTTPSteps()[0].BasicAuth)
}

func TestCheckWithMaxMSDoesNotMutate(t *testing.T) {
	c := flowCheck()
	out := c.WithMaxMS(16000)
	require.Equal(t, 0, c.Steps[0].Expect.MaxMS)
	require.NotSame(t, &c.Steps[0], &out.Steps[0])
}

func TestSettingsPatchMaxMSJSON(t *testing.T) {
	b, err := json.Marshal(Check{Name: "a", Type: "http"})
	require.NoError(t, err)
	require.NotContains(t, string(b), `"MaxMS":null`)

	b, err = json.Marshal(Check{Name: "a", Type: "http", SettingsPatch: SettingsPatch{MaxMS: new(5)}})
	require.NoError(t, err)
	require.Contains(t, string(b), `"MaxMS":5`)
}

// neverFires is the end of every never-fires warning.
const neverFires = ", so slow responses time out (down) instead of being degraded; raise timeout or lower max_ms"

func maxMSHTTP(name, extra string) string {
	return "  - name: " + name + "\n    type: http\n    url: https://x.example.com/\n    env: prod\n    severity: info\n" + extra
}

func maxMSFlow(name, extra, steps string) string {
	return "  - name: " + name + "\n    type: http-flow\n    env: prod\n    severity: info\n" + extra + "    steps:\n" + steps
}

func maxMSAgent(name, kind, target, extra string) string {
	return "  - name: " + name + "\n    kind: " + kind + "\n    target: " + target + "\n    severity: info\n    on: {host: h}\n" + extra
}

// maxMSValidate loads yaml (after a valid channel and catch-all rule),
// validates it and returns the warnings that mention max_ms.
func maxMSValidate(t *testing.T, yaml string, wantErr bool) (all, maxms []string) {
	t.Helper()
	cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": okChannel + okRule + yaml}))
	require.NoError(t, err)
	return maxMSFilter(t, cfg, wantErr)
}

func maxMSFilter(t *testing.T, cfg *Config, wantErr bool) (all, maxms []string) {
	t.Helper()
	warnings, err := Validate(cfg, ValidateOptions{})
	if wantErr {
		require.Error(t, err)
	} else {
		require.NoError(t, err)
	}
	for _, w := range warnings {
		if strings.Contains(w, "max_ms") {
			maxms = append(maxms, w)
		}
	}
	return warnings, maxms
}

func TestValidateMaxMSNeverFires(t *testing.T) {
	agentHTTP := "defaults:\n  by_type:\n    agent-http: { max_ms: 16000 }\n"
	for _, tc := range []struct {
		name, yaml string
		wantErr    bool
		want       []string
		notWant    []string
	}{
		{name: "inherited, one check",
			yaml: "defaults:\n  by_type:\n    http: { max_ms: 16000 }\nchecks:\n" + maxMSHTTP("blog.example.com", "    timeout: 16s\n"),
			want: []string{`a.yaml: check "blog.example.com": max_ms 16000 (inherited from defaults) is not below timeout 16s` + neverFires}},
		{name: "explicit, equal",
			yaml: "checks:\n" + maxMSHTTP("c", "    timeout: 16s\n    expect: { max_ms: 16000 }\n"),
			want: []string{`a.yaml: check "c": expect.max_ms 16000 is not below timeout 16s` + neverFires}},
		{name: "below",
			yaml: "checks:\n" + maxMSHTTP("c", "    timeout: 16s\n    expect: { max_ms: 15999 }\n")},
		{name: "built-in timeout",
			yaml: "checks:\n" + maxMSHTTP("c", "    expect: { max_ms: 20000 }\n"),
			want: []string{`a.yaml: check "c": expect.max_ms 20000 is not below timeout 10s` + neverFires}},
		{name: "flow explicit",
			yaml: "checks:\n" + maxMSFlow("f", "    timeout: 16s\n",
				"      - get: https://x.example.com/\n        expect: { max_ms: 20000 }\n"+
					"      - get: https://x.example.com/\n        expect: { max_ms: 500 }\n"+
					"      - get: https://x.example.com/\n        expect: { max_ms: 30000 }\n"),
			want: []string{`a.yaml: check "f": steps[0].expect.max_ms 20000 (and 1 more step) is not below timeout 16s` + neverFires}},
		{name: "flow inherited",
			yaml: "defaults:\n  by_type:\n    http-flow: { max_ms: 16000 }\nchecks:\n" + maxMSFlow("f", "",
				"      - get: https://x.example.com/\n        expect: { max_ms: 500 }\n      - get: https://x.example.com/\n"),
			want: []string{`a.yaml: check "f": max_ms 16000 (inherited from defaults) is not below timeout 10s` + neverFires}},
		{name: "grouped across types",
			yaml: "defaults:\n  max_ms: 16000\nchecks:\n" +
				"  - name: t\n    type: tcp\n    host: h\n    port: 1\n    env: prod\n    severity: info\n" +
				"  - name: p\n    type: ping\n    host: h\n    env: prod\n    severity: info\n" +
				"  - name: x\n    type: cert\n    host: h\n    env: prod\n    severity: info\n" +
				"  - name: d\n    type: dns\n    host: h\n    env: prod\n    severity: info\n",
			want:    []string{`defaults: max_ms 16000 is not below timeout 10s for 2 checks (t, p)` + neverFires},
			notWant: []string{`"x"`, `"d"`}},
		{name: "override raises one",
			yaml: "defaults:\n  max_ms: 16000\n  by_type:\n    http: { timeout: 30s }\n  overrides:\n    - match: { env: staging }\n      timeout: 10s\nchecks:\n" +
				maxMSHTTP("a", "") + strings.Replace(maxMSHTTP("b", ""), "env: prod", "env: staging", 1),
			want: []string{`a.yaml: check "b": max_ms 16000 (inherited from defaults) is not below timeout 10s` + neverFires}},
		{name: "agent checks",
			yaml: "defaults:\n  by_type:\n    agent-http: { max_ms: 16000 }\n    systemd: { max_ms: 99999 }\nagent_checks:\n" +
				maxMSAgent("web", "http", "http://127.0.0.1/", "") +
				maxMSAgent("ng", "systemd", "nginx", "    health_url: http://127.0.0.1:1/h\n    expect: { max_ms: 12000 }\n") +
				maxMSAgent("ng2", "systemd", "ng2", "") +
				maxMSAgent("d", "disk", "/data", ""),
			want: []string{
				`a.yaml: agent_check "web": max_ms 16000 (inherited from defaults) is not below timeout 10s` + neverFires,
				`a.yaml: agent_check "ng": expect.max_ms 12000 is not below timeout 10s` + neverFires,
			},
			notWant: []string{`"ng2"`, `"d"`}},
		{name: "agent check, host-dependent override",
			yaml: agentHTTP + "  overrides:\n    - match: { env: prod, type: agent-http }\n      timeout: 30s\nagent_checks:\n" +
				maxMSAgent("web", "http", "http://127.0.0.1/", "")},
		{name: "agent check, check-selector override that may match at run time",
			yaml: agentHTTP + "  overrides:\n    - match: { check: [\"*:web\"] }\n      timeout: 30s\nagent_checks:\n" +
				maxMSAgent("web", "http", "http://127.0.0.1/", "")},
		{name: "agent check, hub-only override",
			yaml: agentHTTP + "  overrides:\n    - match: { check: [\"web*\"], type: http }\n      timeout: 30s\nagent_checks:\n" +
				maxMSAgent("web", "http", "http://127.0.0.1/", ""),
			want: []string{`a.yaml: agent_check "web": max_ms 16000 (inherited from defaults) is not below timeout 10s` + neverFires}},
		{name: "discovery rule inherited",
			yaml: "defaults:\n  by_type:\n    pm2: { max_ms: 16000 }\ndiscovery:\n  rules:\n    - name: r\n      action: watch\n      kind: pm2\n      health_url: http://127.0.0.1:1/h\n",
			want: []string{`a.yaml: discovery_rule "r": max_ms 16000 (inherited from defaults) is not below timeout 10s` + neverFires}},
		{name: "discovery rule explicit",
			yaml: "discovery:\n  rules:\n    - name: r\n      action: watch\n      kind: pm2\n      health_url: http://127.0.0.1:1/h\n      expect: { max_ms: 12000 }\n",
			want: []string{`a.yaml: discovery_rule "r": expect.max_ms 12000 is not below timeout 10s` + neverFires}},
		{name: "discovery rule without health_url",
			yaml: "defaults:\n  by_type:\n    pm2: { max_ms: 16000 }\ndiscovery:\n  rules:\n    - name: r\n      action: watch\n      kind: pm2\n"},
		{name: "mixed flow",
			yaml: "defaults:\n  by_type:\n    http-flow: { max_ms: 20000 }\nchecks:\n" + maxMSFlow("m", "    timeout: 16s\n",
				"      - get: https://x.example.com/\n        expect: { max_ms: 30000 }\n      - get: https://x.example.com/\n"),
			want:    []string{`a.yaml: check "m": steps[0].expect.max_ms 30000 is not below timeout 16s (steps without their own max_ms inherit 20000, also not below)` + neverFires},
			notWant: []string{"defaults:"}},
		{name: "negative own max_ms with a default",
			yaml: "defaults:\n  max_ms: 5000\nchecks:\n" + maxMSHTTP("neg", "    expect: { max_ms: -1 }\n") +
				maxMSFlow("fneg", "", "      - get: https://x.example.com/\n      - get: https://x.example.com/\n        expect: { max_ms: -5 }\n") +
				"agent_checks:\n" + maxMSAgent("aneg", "http", "http://127.0.0.1/", "    expect: { max_ms: -1 }\n") +
				"discovery:\n  rules:\n    - name: r\n      action: watch\n      kind: pm2\n      health_url: http://127.0.0.1:1/h\n      expect: { max_ms: -2 }\n",
			want: []string{
				`a.yaml: check "neg": expect.max_ms -1 is not positive, so the default max_ms 5000 applies; set a positive expect.max_ms to override it`,
				`a.yaml: check "fneg": steps[1].expect.max_ms -5 is not positive, so the default max_ms 5000 applies; set a positive steps[1].expect.max_ms to override it`,
				`a.yaml: agent_check "aneg": expect.max_ms -1 is not positive, so the default max_ms 5000 applies; set a positive expect.max_ms to override it`,
				`a.yaml: discovery_rule "r": expect.max_ms -2 is not positive, so the default max_ms 5000 applies; set a positive expect.max_ms to override it`,
			}},
		{name: "negative own max_ms without a default",
			yaml: "checks:\n" + maxMSHTTP("neg", "    expect: { max_ms: -1 }\n")},
		{name: "invalid timeout",
			yaml:    "defaults:\n  timeout: 0s\n  max_ms: 5000\nchecks:\n" + maxMSHTTP("c", ""),
			wantErr: true},
		{name: "out-of-range default",
			yaml:    "defaults:\n  max_ms: 3600001\nchecks:\n" + maxMSHTTP("c", ""),
			wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			all, got := maxMSValidate(t, tc.yaml, tc.wantErr)
			require.ElementsMatch(t, tc.want, got)
			for _, nw := range tc.notWant {
				for _, w := range all {
					if strings.Contains(w, "max_ms") {
						require.NotContains(t, w, nw)
					}
				}
			}
		})
	}
}

func TestValidateMaxMSWarningsGrouped(t *testing.T) {
	var b strings.Builder
	b.WriteString("defaults:\n  by_type:\n    http: { max_ms: 16000 }\nchecks:\n")
	for i := range 150 {
		b.WriteString(maxMSHTTP(fmt.Sprintf("c%03d", i), ""))
	}
	b.WriteString(maxMSHTTP("own", "    expect: { max_ms: 20000 }\n"))
	for i := range 10 {
		b.WriteString(maxMSHTTP(fmt.Sprintf("e%03d", i), "    expect: { max_ms: 30000 }\n"))
	}
	want := []string{
		`a.yaml: check "own": expect.max_ms 20000 is not below timeout 10s` + neverFires,
		`checks: expect.max_ms 30000 is not below timeout 10s for 10 checks (e000, e001, e002, e003, e004 and 5 more), so slow responses time out (down) instead of being degraded; raise timeout or lower max_ms`,
		`defaults: max_ms 16000 is not below timeout 10s for 150 checks (c000, c001, c002, c003, c004 and 145 more), so slow responses time out (down) instead of being degraded; raise timeout or lower max_ms`,
	}
	cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": okChannel + okRule + b.String()}))
	require.NoError(t, err)
	_, first := maxMSFilter(t, cfg, false)
	require.Equal(t, want, first)
	_, second := maxMSFilter(t, cfg, false)
	require.Equal(t, first, second, "deterministic")
}

func TestValidateMaxMSWarningsGroupedUI(t *testing.T) {
	y := "defaults:\n  by_type:\n    http: { max_ms: 16000 }\n    pm2: { max_ms: 16000 }\nchecks:\n" +
		maxMSHTTP("g1", "") + maxMSHTTP("g2", "") + maxMSHTTP("g3", "") +
		"discovery:\n  rules:\n    - name: gr\n      action: watch\n      kind: pm2\n      health_url: http://127.0.0.1:1/h\n"
	cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": okChannel + okRule + y}))
	require.NoError(t, err)
	for _, n := range []string{"u1", "u2"} {
		c := cfg.Checks[0]
		c.Name, c.File = n, UIFile
		cfg.Checks = append(cfg.Checks, c)
	}
	r := cfg.Discovery.Rules[0]
	r.Name, r.File = "ur", UIFile
	cfg.Discovery.Rules = append(cfg.Discovery.Rules, r)

	_, got := maxMSFilter(t, cfg, false)
	require.Equal(t, []string{
		`ui: check "u1": max_ms 16000 (inherited from defaults) is not below timeout 10s` + neverFires,
		`ui: check "u2": max_ms 16000 (inherited from defaults) is not below timeout 10s` + neverFires,
		`ui: discovery_rule "ur": max_ms 16000 (inherited from defaults) is not below timeout 10s` + neverFires,
		`defaults: max_ms 16000 is not below timeout 10s for 3 checks (g1, g2, g3)` + neverFires,
		`a.yaml: discovery_rule "gr": max_ms 16000 (inherited from defaults) is not below timeout 10s` + neverFires,
	}, got)
}

func TestValidateMaxMSOnTypesWithoutLatency(t *testing.T) {
	y := "defaults:\n  max_ms: 5000\n  by_type:\n    cert: { max_ms: 9 }\n    dns: { max_ms: 9 }\nchecks:\n" +
		"  - name: x\n    type: cert\n    host: h\n    env: prod\n    severity: info\n" +
		"  - name: d\n    type: dns\n    host: h\n    env: prod\n    severity: info\n" +
		maxMSHTTP("h", "    timeout: 5s\n")
	all, got := maxMSValidate(t, y, false)
	require.Len(t, got, 1)
	require.Contains(t, got[0], `check "h"`)
	for _, w := range all {
		require.NotContains(t, w, `"x"`)
		require.NotContains(t, w, `"d"`)
	}
}

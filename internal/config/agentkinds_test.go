package config

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"uptight.io/uptight/internal/secrets"
)

const (
	agentSvcFile = `services:
  - name: portal
    display: Portal
    members:
      checks: [portal-orders, other]
      match:
        - type: [pm2]
          check: ["*:pm2:worker-*"]
          tags: {env: [prod]}
    min_up: 1
    critical_members: [portal-orders]
    group_alerts: true
tag_rules:
  - name: prod-hosts
    match: {host: "app-prod-*"}
    tags: {env: prod}
`
	agentKindsFile = `discovery:
  severity: {systemd: warning, agent: warning}
  rules:
    - name: web-units
      action: watch
      kind: systemd
      identity: [nginx.service, "app-*.service"]
      on: {tags: {role: web}}
      severity: info
      health_url: http://127.0.0.1/h?t=${secret:x}
      expect: {status: 200, body_contains: ok, max_ms: 500}
    - name: skip-fluent
      action: ignore
      kind: systemd
      identity: fluent-bit.service
agent_checks:
  - name: redis-port
    kind: tcp
    target: 127.0.0.1:6379
    severity: critical
    on: {host: "cache-*", tags: {role: cache}}
    interval: 20s
    extra_channels: [s1]
`
)

func TestLoadAgentKinds(t *testing.T) {
	dir := writeDir(t, map[string]string{"a.yaml": agentSvcFile, "b.yaml": agentKindsFile})
	cfg, err := LoadDir(dir)
	require.NoError(t, err)

	require.Len(t, cfg.Services, 1)
	svc := cfg.Services[0]
	require.Equal(t, "a.yaml", svc.File)
	require.Equal(t, "Portal", svc.Display)
	require.Equal(t, StringList{"portal-orders", "other"}, svc.Members.Checks)
	require.Equal(t, StringList{"pm2"}, svc.Members.Match[0].Type)
	require.Equal(t, StringList{"*:pm2:worker-*"}, svc.Members.Match[0].Check)
	require.Equal(t, StringList{"prod"}, svc.Members.Match[0].Tags["env"])
	require.Equal(t, 1, svc.MinUp)
	require.Equal(t, StringList{"portal-orders"}, svc.CriticalMembers)
	require.True(t, svc.GroupAlerts)

	require.Len(t, cfg.TagRules, 1)
	require.Equal(t, "a.yaml", cfg.TagRules[0].File)
	require.Equal(t, StringList{"app-prod-*"}, cfg.TagRules[0].Match.Host)
	require.Equal(t, map[string]string{"env": "prod"}, cfg.TagRules[0].Tags)

	require.Equal(t, map[string]string{"systemd": "warning", "agent": "warning"}, cfg.Discovery.Severity)
	require.Len(t, cfg.Discovery.Rules, 2)
	r := cfg.Discovery.Rules[0]
	require.Equal(t, "b.yaml", r.File)
	require.Equal(t, "watch", r.Action)
	require.Equal(t, "systemd", r.Kind)
	require.Equal(t, StringList{"nginx.service", "app-*.service"}, r.Identity)
	require.Equal(t, StringList{"web"}, r.On.Tags["role"])
	require.Equal(t, "info", r.Severity)
	require.Equal(t, "http://127.0.0.1/h?t=${secret:x}", r.HealthURL)
	require.NotNil(t, r.Expect)
	require.True(t, r.Expect.Status.Contains(200))
	require.Equal(t, 500, r.Expect.MaxMS)
	require.Equal(t, "ignore", cfg.Discovery.Rules[1].Action)

	require.Len(t, cfg.AgentChecks, 1)
	ac := cfg.AgentChecks[0]
	require.Equal(t, "b.yaml", ac.File)
	require.Equal(t, "tcp", ac.Kind)
	require.Equal(t, "127.0.0.1:6379", ac.Target)
	require.Equal(t, StringList{"cache-*"}, ac.On.Host)
	require.Equal(t, 20*time.Second, ac.Interval.Duration)
	require.Equal(t, []string{"s1"}, ac.ExtraChannels)

	dir = writeDir(t, map[string]string{"a.yaml": "discovery: {severity: {pm2: info}}\n", "b.yaml": "discovery: {severity: {pm2: warning}}\n"})
	_, err = LoadDir(dir)
	require.EqualError(t, err, "discovery.severity defined in both a.yaml and b.yaml")
}

func TestAgentKindsStrict(t *testing.T) {
	for _, tc := range []struct{ name, yaml, key string }{
		{"discovery rule", "discovery:\n  rules:\n    - name: x\n      action: watch\n      kind: pm2\n      bogus: 1\n", "bogus"},
		{"agent check", "agent_checks:\n  - name: x\n    kind: tcp\n    nope: 1\n", "nope"},
		{"service", "services:\n  - name: x\n    display: X\n    wat: 1\n", "wat"},
		{"agent check on", "agent_checks:\n  - name: x\n    kind: tcp\n    on: {hots: a}\n", "hots"},
		{"service members", "services:\n  - name: x\n    members: {chekcs: [a]}\n", "chekcs"},
		{"service members match", "services:\n  - name: x\n    members:\n      match:\n        - type: [pm2]\n          chek: a\n", "chek"},
		{"tag rule", "tag_rules:\n  - name: x\n    mtch: {}\n", "mtch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadDir(writeDir(t, map[string]string{"a.yaml": tc.yaml}))
			require.ErrorContains(t, err, tc.key)
		})
	}
}

// TestAgentCheckRejectsMaxMS pins that max_ms on an agent check stays an
// unknown key (agent checks spell it expect.max_ms).
func TestAgentCheckRejectsMaxMS(t *testing.T) {
	y := "agent_checks:\n  - name: x\n    kind: http\n    target: http://127.0.0.1/\n    severity: info\n    on: {host: h}\n    max_ms: 5000\n"
	_, err := LoadDir(writeDir(t, map[string]string{"a.yaml": y}))
	require.ErrorContains(t, err, `unknown key "max_ms"`)
}

func TestStatusSetStringsRoundTrip(t *testing.T) {
	s := StatusSet{{200, 200}, {200, 299}}
	require.Equal(t, []string{"200", "2xx"}, s.Strings())
	got, err := ParseStatusSet(s.Strings())
	require.NoError(t, err)
	require.Equal(t, s, got)
	require.Nil(t, StatusSet(nil).Strings())
	_, err = ParseStatusSet([]string{"abc"})
	require.Error(t, err)
}

func TestValidateAgentKinds(t *testing.T) {
	const ch = okChannel + okRule
	svc := "services:\n  - name: s\n    display: S\n    members: {checks: [a]}\n"
	ac := func(extra string) string {
		return ch + "agent_checks:\n  - name: ac\n    kind: tcp\n    target: h:1\n    severity: info\n    on: {host: h}\n" + extra
	}
	acKind := func(kind, target, extra string) string {
		return ch + "agent_checks:\n  - name: ac\n    kind: " + kind + "\n    target: " + target + "\n    severity: info\n    on: {host: h}\n" + extra
	}
	rule := func(body string) string {
		return ch + "discovery:\n  rules:\n    - name: r\n      kind: pm2\n" + body
	}
	chk := func(extra string) string {
		return ch + "checks:\n  - name: c\n    type: ping\n    host: h\n    env: p\n    severity: info\n" + extra
	}
	tr := func(match string) string {
		return ch + "tag_rules:\n  - name: t\n    match: " + match + "\n    tags: {role: app}\n"
	}
	for _, tc := range []struct{ name, yaml, want string }{
		{"tag rule runs only", tr("{runs: [pm2, node, java]}"), ``},
		{"tag rule runs glob ok", tr(`{host: app-*, runs: ["java:billing*", "systemd:nginx.service"]}`), ``},
		{"tag rule runs disk", tr("{runs: [disk]}"), `tag_rule "t": match.runs[0]: "disk" is not allowed: every host has disks`},
		{"tag rule runs unknown kind", tr(`{runs: [pm2, "docker:x"]}`), `match.runs[1]: unknown kind "docker" (want pm2, java, node or systemd, optionally followed by :glob, or container or container-runtime)`},
		{"tag rule runs empty pattern", tr(`{runs: ["java:"]}`), `match.runs[0]: "java:" has an empty pattern`},
		{"tag rule runs bad glob", tr(`{runs: ["java:billing["]}`), `match.runs[0]: bad pattern "billing[": syntax error in pattern`},
		{"tag rule runs empty entry", tr(`{runs: [""]}`), `match.runs[0]: entry is empty`},
		{"service dup", ch + svc + "  - name: s\n    display: S\n    members: {checks: [a]}\n", `service "s": name: duplicate name (also in a.yaml)`},
		{"service bad name", ch + "services:\n  - name: Bad!\n    display: S\n    members: {checks: [a]}\n", `service "Bad!": name: name must match`},
		{"tag rule bad name", ch + "tag_rules:\n  - name: Bad!\n    match: {host: h}\n    tags: {a: b}\n", `tag_rule "Bad!": name: name must match`},
		{"reserved agent", ch + "agent_checks:\n  - name: agent\n    kind: tcp\n    target: h:1\n    severity: info\n    on: {host: h}\n", `name: name "agent" is reserved`},
		{"agent check dup", ac("") + "  - name: ac\n    kind: tcp\n    target: h:1\n    severity: info\n    on: {host: h}\n", `agent_check "ac": name: duplicate name (also in a.yaml)`},
		{"service no display", ch + "services:\n  - name: s\n    members: {checks: [a]}\n", `display is required`},
		{"service no members", ch + "services:\n  - name: s\n    display: S\n", `members: at least one of checks or match is required`},
		{"min_up", ch + svc + "    min_up: -1\n", `min_up must be >= 0`},
		{"critical member", ch + svc + "    critical_members: [x]\n", `critical_members: "x" is not listed in members.checks`},
		{"tag rule empty match", ch + "tag_rules:\n  - name: t\n    match: {}\n    tags: {a: b}\n", `match: at least one of host, tags or runs is required`},
		{"tag rule no tags", ch + "tag_rules:\n  - name: t\n    match: {host: h}\n", `tags: at least one tag is required`},
		{"tag rule host", ch + "tag_rules:\n  - name: t\n    match: {host: h}\n    tags: {host: x}\n", `tags: "host" cannot be set by a rule`},
		{"tag rule agent", ch + "tag_rules:\n  - name: t\n    match: {host: h}\n    tags: {agent: x}\n", `tags: "agent" cannot be set by a rule`},
		{"discovery action", rule("      action: nuke\n"), `action must be watch or ignore`},
		{"discovery kind", ch + "discovery:\n  rules:\n    - name: r\n      action: watch\n      kind: docker\n", `kind must be one of pm2, java, node, systemd, disk, cpu, memory, io`},
		{"ignore health_url", rule("      action: ignore\n      health_url: http://h/\n"), `health_url and expect are only allowed on watch rules`},
		{"ignore expect", rule("      action: ignore\n      expect: {status: 200}\n"), `health_url and expect are only allowed on watch rules`},
		{"watch pm2 health_url ok", rule("      action: watch\n      health_url: http://127.0.0.1/h\n      expect: {status: 200}\n"), ``},
		{"discovery rule severity", rule("      action: watch\n      severity: fatal\n"), `severity must be one of critical, warning, info`},
		{"discovery expect regex", rule("      action: watch\n      expect: {body_regex: x}\n"), `expect.body_regex is not supported for agent checks`},
		{"discovery malformed secret", rule("      action: watch\n      health_url: http://h/${foo}\n"), `health_url: malformed secret reference, want ${secret:name}`},
		{"discovery secret ok", rule("      action: watch\n      health_url: http://h/${secret:foo}\n"), ``},
		{"discovery severity agent ok", ch + "discovery:\n  severity: {agent: warning}\n", ``},
		{"discovery severity unknown kind", ch + "discovery:\n  severity: {docker: info}\n", `severity: unknown kind "docker"`},
		{"discovery severity value", ch + "discovery:\n  severity: {pm2: fatal}\n", `severity must be one of critical, warning, info`},
		{"agent check kind", acKind("docker", "x", ""), `kind must be one of pm2, java, node, systemd, tcp, http, disk, cpu, memory, io, container`},
		{"agent check no on", ch + "agent_checks:\n  - name: ac\n    kind: tcp\n    target: h:1\n    severity: info\n", `on: a selector is required`},
		{"agent check no target", acKind("tcp", `""`, ""), `target is required`},
		{"tcp target", acKind("tcp", "nohost", ""), `target must be host:port`},
		{"tcp target port", acKind("tcp", "h:99999", ""), `target must be host:port`},
		{"http target", acKind("http", "ftp://x", ""), `target must be an absolute http or https URL`},
		{"agent check severity missing", ch + "agent_checks:\n  - name: ac\n    kind: tcp\n    target: h:1\n    on: {host: h}\n", `severity is required`},
		{"agent check severity bad", ch + "agent_checks:\n  - name: ac\n    kind: tcp\n    target: h:1\n    severity: x\n    on: {host: h}\n", `severity must be one of critical, warning, info`},
		{"health_url tcp", ac("    health_url: http://h/\n"), `health_url is only allowed for pm2, java, node and systemd`},
		{"health_url http", acKind("http", "http://h/", "    health_url: http://h/\n"), `health_url is only allowed for pm2, java, node and systemd`},
		{"health_url systemd ok", acKind("systemd", "nginx.service", "    health_url: http://127.0.0.1/h\n"), ``},
		{"agent expect regex", ac("    expect: {body_regex: x}\n"), `expect.body_regex is not supported for agent checks`},
		{"agent expect json", ac("    expect: {json: {\"$.a\": 1}}\n"), `expect.json is not supported for agent checks`},
		{"agent expect zip", ac("    expect: {zip: true}\n"), `expect.zip is not supported for agent checks`},
		{"discovery expect zip", rule("      action: watch\n      expect: {zip: true}\n"), `expect.zip is not supported for agent checks`},
		{"agent expect ok", ac("    expect: {status: 200, body_contains: x, max_ms: 5}\n"), ``},
		{"agent malformed target secret", acKind("http", `"http://h/${foo}"`, ""), `target: malformed secret reference, want ${secret:name}`},
		{"agent secret target ok", acKind("http", `"http://h/${secret:foo}"`, ""), ``},
		{"agent interval", ac("    interval: 0s\n"), `interval must be > 0`},
		{"agent unknown channel", ac("    extra_channels: [nope]\n"), `extra_channels[0]: channels: unknown channel "nope"`},
		{"check unknown service", chk("    services: [ghost]\n"), `check "c": services: unknown service "ghost"`},
		{"check known service", chk("    services: [s]\n") + svc, ``},
		{"rule unknown service", okChannel + "alert_rules:\n  - name: r1\n    match: {service: [ghost]}\n    channels: [s1]\n", `rule "r1": match.service: unknown service "ghost"`},
		{"override service", "defaults:\n  overrides: [{match: {service: [x]}, interval: 5s}]\n" + ch, `defaults: overrides[0].match.service: not supported here`},
		{"override level", "defaults:\n  overrides: [{match: {level: [down]}, interval: 5s}]\n" + ch, `defaults: overrides[0].match.level: not supported here`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": tc.yaml}))
			require.NoError(t, err)
			_, err = Validate(cfg, ValidateOptions{})
			if tc.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.want)
		})
	}

	t.Run("tag rule runs empty list", func(t *testing.T) {
		_, err := LoadDir(writeDir(t, map[string]string{"a.yaml": tr("{runs: []}")}))
		require.ErrorContains(t, err, "runs: at least one entry is required")
	})

	t.Run("SkipRefs skips service refs", func(t *testing.T) {
		y := okChannel + "alert_rules:\n  - name: r2\n    match: {service: [ghost]}\n    channels: [s1]\n" +
			"checks:\n  - name: c\n    type: ping\n    host: h\n    env: p\n    severity: info\n    services: [ghost]\n"
		cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": y}))
		require.NoError(t, err)
		_, err = Validate(cfg, ValidateOptions{})
		require.ErrorContains(t, err, `services: unknown service "ghost"`)
		require.ErrorContains(t, err, `match.service: unknown service "ghost"`)
		_, err = Validate(cfg, ValidateOptions{SkipRefs: true})
		require.NoError(t, err)
	})
}

func TestAgentSecretsNotInterpolated(t *testing.T) {
	y := okChannel + okRule + "agent_checks:\n  - name: ac\n    kind: systemd\n    target: x.service\n    severity: info\n    on: {host: h}\n    health_url: http://127.0.0.1/h?t=${secret:x}\n" +
		"discovery:\n  rules:\n    - name: r\n      action: watch\n      kind: pm2\n      health_url: http://127.0.0.1/h?t=${secret:y}\n"
	cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": y}))
	require.NoError(t, err)
	res, err := secrets.NewResolver("")
	require.NoError(t, err)
	warns, err := Validate(cfg, ValidateOptions{Secrets: res, StrictSecrets: true})
	require.NoError(t, err)
	require.Empty(t, warns)
	out, _, err := Interpolate(cfg, res)
	require.NoError(t, err)
	require.Equal(t, "http://127.0.0.1/h?t=${secret:x}", out.AgentChecks[0].HealthURL)
	require.Equal(t, "http://127.0.0.1/h?t=${secret:y}", out.Discovery.Rules[0].HealthURL)
}

func TestSelectorMatches(t *testing.T) {
	tags := map[string]string{"role": "web", "env": "prod"}
	for _, tc := range []struct {
		name string
		sel  Selector
		host string
		want bool
	}{
		{"empty", Selector{}, "any", true},
		{"host glob", Selector{Host: StringList{"app-*"}}, "app-1", true},
		{"host glob miss", Selector{Host: StringList{"app-*"}}, "db-1", false},
		{"host list", Selector{Host: StringList{"db-*", "app-1"}}, "app-1", true},
		{"tags", Selector{Tags: map[string]StringList{"role": {"web", "api"}}}, "h", true},
		{"tags value miss", Selector{Tags: map[string]StringList{"role": {"db"}}}, "h", false},
		{"missing tag", Selector{Tags: map[string]StringList{"zone": {""}}}, "h", false},
		{"both", Selector{Host: StringList{"h"}, Tags: map[string]StringList{"env": {"prod"}}}, "h", true},
		{"host ok tag miss", Selector{Host: StringList{"h"}, Tags: map[string]StringList{"env": {"dev"}}}, "h", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, tc.sel.Matches(tc.host, tags))
		})
	}
	require.True(t, Selector{}.IsEmpty())
	require.False(t, Selector{Host: StringList{"a"}}.IsEmpty())
}

func TestEffectiveAgentBuiltins(t *testing.T) {
	require.Equal(t, Settings{Interval: 30 * time.Second, Timeout: 10 * time.Second, FailThreshold: 3, RecoveryThreshold: 2, MaxRedirects: 10, CertWarnDays: DefaultCertWarnDays,
		Intermittent: Intermittent{Failures: 3, Of: 10}, ConfigQuiet: DefaultConfigQuiet},
		Effective(Defaults{}, Check{Type: "pm2"}))
	hb := Effective(Defaults{}, Check{Type: "agent"})
	require.Equal(t, 1, hb.FailThreshold)
	require.Equal(t, 1, hb.RecoveryThreshold)
	require.Equal(t, 30*time.Second, hb.Interval)
	five := 5
	d := Defaults{ByType: map[string]SettingsPatch{"pm2": {FailThreshold: &five}}}
	require.Equal(t, 5, Effective(d, Check{Type: "pm2"}).FailThreshold)
	require.Equal(t, 2, Effective(Defaults{}, Check{Type: "http"}).FailThreshold)
}

// F9: a systemd agent_check target without a unit suffix is normalised to
// <name>.service, so the agent asks systemd for the real unit.
func TestValidateNormalisesSystemdTarget(t *testing.T) {
	y := okChannel + okRule + "agent_checks:\n" +
		"  - name: web\n    kind: systemd\n    target: nginx\n    severity: info\n    on: {host: h}\n" +
		"  - name: sock\n    kind: systemd\n    target: docker.socket\n    severity: info\n    on: {host: h}\n" +
		"  - name: inst\n    kind: systemd\n    target: getty@tty1\n    severity: info\n    on: {host: h}\n" +
		"  - name: java\n    kind: java\n    target: billing\n    severity: info\n    on: {host: h}\n"
	cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": y}))
	require.NoError(t, err)
	res, err := secrets.NewResolver("")
	require.NoError(t, err)
	_, err = Validate(cfg, ValidateOptions{Secrets: res, StrictSecrets: true})
	require.NoError(t, err)
	got := map[string]string{}
	for _, ac := range cfg.AgentChecks {
		got[ac.Name] = ac.Target
	}
	require.Equal(t, map[string]string{"web": "nginx.service", "sock": "docker.socket", "inst": "getty@tty1.service", "java": "billing"}, got)
}

func TestAgentKindsRejectBasicAuth(t *testing.T) {
	_, _, _, err := LoadBytes([]byte("agent_checks:\n  - name: x\n    kind: http\n    target: http://127.0.0.1/h\n"+
		"    basic_auth: { username: u, password: \"${secret:p}\" }\n"), "a.yaml")
	require.ErrorContains(t, err, "basic_auth is not supported on agent checks")

	_, _, _, err = LoadBytes([]byte("discovery:\n  rules:\n    - name: r\n      action: watch\n      kind: pm2\n"+
		"      health_url: http://127.0.0.1/h\n      basic_auth: { username: u, password: \"\" }\n"), "a.yaml")
	require.ErrorContains(t, err, "basic_auth is not supported on discovery rules")
}

func TestValidateWarnsOverlappingGroupAlertsServices(t *testing.T) {
	y := okChannel + okRule + `
checks:
  - name: api
    type: http
    env: prod
    severity: critical
    url: http://127.0.0.1/
services:
  - name: alpha
    display: Alpha
    group_alerts: true
    members: { checks: [api] }
  - name: beta
    display: Beta
    group_alerts: true
    members: { checks: [api] }
`
	cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": y}))
	require.NoError(t, err)
	res, err := secrets.NewResolver("")
	require.NoError(t, err)
	warns, err := Validate(cfg, ValidateOptions{Secrets: res, StrictSecrets: true})
	require.NoError(t, err)
	require.NotEmpty(t, warns)
	require.Contains(t, warns[len(warns)-1], `matches multiple group_alerts services (alpha, beta); grouped alerts use "alpha"`)
}

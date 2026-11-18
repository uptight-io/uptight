package config

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

func decodeTagRule(t *testing.T, body string) (TagRule, error) {
	t.Helper()
	cfg, err := DecodeObject("tag_rule", []byte(body))
	if err != nil {
		return TagRule{}, err
	}
	require.Len(t, cfg.TagRules, 1)
	return cfg.TagRules[0], nil
}

func TestTagMatchDecode(t *testing.T) {
	r, err := decodeTagRule(t, "name: t\nmatch: { runs: [pm2, \"systemd:nginx.service\"] }\ntags: { role: app }\n")
	require.NoError(t, err)
	require.Equal(t, StringList{"pm2", "systemd:nginx.service"}, r.Match.Runs)
	require.Nil(t, r.Match.Host)
	require.Nil(t, r.Match.Tags)
	require.Equal(t, map[string]string{"role": "app"}, r.Tags)

	r, err = decodeTagRule(t, "name: t\nmatch: { runs: java }\ntags: { role: app }\n")
	require.NoError(t, err)
	require.Equal(t, StringList{"java"}, r.Match.Runs)

	r, err = decodeTagRule(t, "name: t\nmatch: { host: \"app-*\", tags: { env: [prod] }, runs: [node] }\ntags: { role: app }\n")
	require.NoError(t, err)
	require.Equal(t, StringList{"app-*"}, r.Match.Host)
	require.Equal(t, map[string]StringList{"env": {"prod"}}, r.Match.Tags)
	require.Equal(t, StringList{"node"}, r.Match.Runs)

	for _, body := range []string{
		"name: t\nmatch: { host: h, runs: [] }\ntags: { role: app }\n",
		"name: t\nmatch: { runs: ~ }\ntags: { role: app }\n",
		"name: t\nmatch:\n  runs:\ntags: { role: app }\n",
	} {
		_, err = decodeTagRule(t, body)
		require.ErrorContains(t, err, "runs: at least one entry is required", body)
	}

	_, err = decodeTagRule(t, "name: t\nmatch: { hosts: h }\ntags: { role: app }\n")
	require.ErrorContains(t, err, `unknown key "hosts"`)

	t.Run("round trip", func(t *testing.T) {
		in := TagRule{Name: "t", Match: TagMatch{Host: StringList{"a-*"}, Runs: StringList{"java:billing*"}},
			Tags: map[string]string{"role": "billing"}}
		data, err := yaml.Marshal(in)
		require.NoError(t, err)
		require.Contains(t, string(data), "runs:")
		out, err := decodeTagRule(t, string(data))
		require.NoError(t, err)
		require.Equal(t, in.Match, out.Match)
		require.Equal(t, in.Tags, out.Tags)
	})
}

func TestParseRunsEntry(t *testing.T) {
	for _, c := range []struct {
		in   string
		want RunsEntry
	}{
		{"pm2", RunsEntry{"pm2", ""}},
		{"java:billing*", RunsEntry{"java", "billing*"}},
		{"node:/srv/a:b.js", RunsEntry{"node", "/srv/a:b.js"}},
		{"java:", RunsEntry{"java", ""}},
		{"", RunsEntry{"", ""}},
	} {
		require.Equal(t, c.want, ParseRunsEntry(c.in), c.in)
	}
}

func TestTagMatchRunsMatch(t *testing.T) {
	m := func(runs ...string) TagMatch { return TagMatch{Runs: runs} }

	require.True(t, m("pm2").RunsMatch("pm2", "anything"))
	require.False(t, m("pm2").RunsMatch("node", "anything"))

	require.True(t, m("java:billing*").RunsMatch("java", "billing-svc.jar"))
	require.False(t, m("java:billing*").RunsMatch("java", "orders.jar"))
	require.False(t, m("java:billing*").RunsMatch("node", "billing.js"))

	require.True(t, m("systemd:nginx.service").RunsMatch("systemd", "nginx.service"))
	require.False(t, m("systemd:nginx.service").RunsMatch("systemd", "nginx-old.service"))
	require.False(t, m("systemd:nginx.service").RunsMatch("pm2", "nginx.service"))

	require.True(t, m("node:/srv/*/server.js").RunsMatch("node", "/srv/app/server.js"))
	require.False(t, m("node:/srv/*/server.js").RunsMatch("node", "/srv/a/b/server.js"))
	require.False(t, m("node:*").RunsMatch("node", "/srv/app/server.js"), "path.Match: * does not cross /")

	require.False(t, m("java:[").RunsMatch("java", "["))
	require.False(t, m("java:[").RunsMatch("java", "x"))
	require.False(t, m("java:").RunsMatch("java", "x"), "an empty pattern never matches")
	require.False(t, m("disk").RunsMatch("disk", "/"))
	require.False(t, m("docker").RunsMatch("docker", "x"))
	require.False(t, m("").RunsMatch("", ""))
	require.False(t, TagMatch{}.RunsMatch("pm2", "x"))

	require.True(t, m("disk", "java:orders*", "pm2:web").RunsMatch("pm2", "web"), "any entry")
}

func TestTagMatchIsEmpty(t *testing.T) {
	require.True(t, TagMatch{}.IsEmpty())
	require.False(t, TagMatch{Runs: StringList{"pm2"}}.IsEmpty())
	require.False(t, TagMatch{Host: StringList{"h"}}.IsEmpty())
	require.False(t, TagMatch{Tags: map[string]StringList{"a": {"b"}}}.IsEmpty())
	require.Equal(t, Selector{Host: StringList{"h"}, Tags: map[string]StringList{"a": {"b"}}},
		TagMatch{Host: StringList{"h"}, Tags: map[string]StringList{"a": {"b"}}, Runs: StringList{"pm2"}}.Selector())
}

func TestValidateTagRuleRunsWarnings(t *testing.T) {
	tagRule := func(runs string) string {
		return "tag_rules:\n  - name: t\n    match: {runs: " + runs + "}\n    tags: {role: app}\n"
	}
	const (
		discovery   = okRule + "discovery:\n  rules:\n    - name: app-units\n      action: watch\n      kind: pm2\n      on: {tags: {role: [app]}}\n"
		agentCheck  = okRule + "agent_checks:\n  - name: app-port\n    kind: tcp\n    target: 127.0.0.1:80\n    severity: info\n    on: {tags: {role: [app]}}\n"
		alertRule   = "alert_rules:\n  - name: r1\n    match: {}\n    channels: [s1]\n  - name: app-alerts\n    match: {tags: {role: [app]}}\n    channels: [s1]\n"
		upgradeRing = okRule + "agent_upgrades:\n  - name: app-ring\n    on: {tags: {role: [app]}}\n    version: latest\n"
	)
	warnings := func(t *testing.T, y string) []string {
		t.Helper()
		cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": okChannel + y}))
		require.NoError(t, err)
		w, err := Validate(cfg, ValidateOptions{SkipRefs: true})
		require.NoError(t, err)
		return w
	}
	has := func(ws []string, sub ...string) bool {
		for _, w := range ws {
			ok := true
			for _, s := range sub {
				ok = ok && strings.Contains(w, s)
			}
			if ok {
				return true
			}
		}
		return false
	}

	t.Run("broad systemd", func(t *testing.T) {
		w := warnings(t, okRule+tagRule("[systemd]"))
		require.True(t, has(w, `tag_rule "t": match.runs[0]: "systemd" matches every host that runs systemd; name a unit, for example systemd:nginx.service`), w)
		w = warnings(t, okRule+tagRule(`[pm2, "systemd:*"]`))
		require.True(t, has(w, `tag_rule "t": match.runs[1]: "systemd:*" matches every host that runs systemd; name a unit, for example systemd:nginx.service`), w)
		w = warnings(t, okRule+tagRule(`["systemd:nginx.service"]`))
		require.False(t, has(w, "matches every host"), w)
	})

	for _, sel := range []struct{ name, yaml, ref string }{
		{"discovery rule", discovery, `discovery_rule "app-units" selects on it`},
		{"agent check", agentCheck, `agent_check "app-port" selects on it`},
		{"alert rule", alertRule, `alert_rule "app-alerts" selects on it`},
		{"agent upgrade ring", upgradeRing, `agent_upgrade "app-ring" selects on it`},
	} {
		t.Run("process tag "+sel.name, func(t *testing.T) {
			for _, runs := range []string{"[java]", `["node:/srv/*/server.js"]`, `[pm2, "java:billing*"]`} {
				w := warnings(t, tagRule(runs)+sel.yaml)
				require.True(t, has(w, `tag_rule "t": tag "role" is set from java/node processes, which leave the inventory when they stop or restart; `+sel.ref), runs, w)
			}
			for _, runs := range []string{"[pm2]", `["systemd:app.service"]`} {
				w := warnings(t, tagRule(runs)+sel.yaml)
				require.False(t, has(w, "is set from java/node processes"), runs, w)
			}
		})
	}

	t.Run("build-tool daemons", func(t *testing.T) {
		w := warnings(t, okRule+tagRule(`["java:*GradleDaemon*"]`))
		require.True(t, has(w, `tag_rule "t": match.runs[0]: "java:*GradleDaemon*" matches build-tool daemons (org.gradle.launcher.daemon.bootstrap.GradleDaemon); the agent lists them as ignored-builtin and runs never counts them`), w)
		w = warnings(t, okRule+tagRule(`[pm2, "java:org.*"]`))
		require.True(t, has(w, `match.runs[1]: "java:org.*" matches build-tool daemons (org.gradle.launcher.daemon.bootstrap.GradleDaemon, org.jetbrains.kotlin.daemon.KotlinCompileDaemon, org.codehaus.plexus.classworlds.launcher.Launcher)`), w)
		for _, runs := range []string{"[java]", `["java:*"]`, `["java:billing*"]`, `["node:*GradleDaemon*"]`} {
			require.False(t, has(warnings(t, okRule+tagRule(runs)), "build-tool daemons"), runs)
		}
	})

	t.Run("chained through tag rules", func(t *testing.T) {
		const (
			ruleA     = "tag_rules:\n  - name: a\n    match: {runs: [java]}\n    tags: {tier: app}\n"
			ruleB     = "  - name: b\n    match: {tags: {tier: [app]}}\n    tags: {team: billing}\n"
			ruleC     = "  - name: c\n    match: {tags: {team: [billing]}, runs: [pm2]}\n    tags: {pager: ops}\n"
			routeTeam = "alert_rules:\n  - name: r1\n    match: {}\n    channels: [s1]\n  - name: billing\n    match: {tags: {team: [billing]}}\n    channels: [s1]\n"
			routePage = "alert_rules:\n  - name: r1\n    match: {}\n    channels: [s1]\n  - name: paged\n    match: {tags: {pager: [ops]}}\n    channels: [s1]\n"
		)
		w := warnings(t, ruleA+ruleB+routeTeam)
		require.True(t, has(w, `tag_rule "a": tag "tier" is set from java/node processes, which leave the inventory when they stop or restart; tag_rule "b" selects on it`), w)
		require.True(t, has(w, `tag_rule "b": tag "team" is set by a rule that selects on tag "tier", which comes and goes with java/node processes; alert_rule "billing" selects on it`), w)

		w = warnings(t, ruleA+ruleB+ruleC+routePage)
		require.True(t, has(w, `tag_rule "c": tag "pager" is set by a rule that selects on tag "team", which comes and goes with java/node processes; alert_rule "paged" selects on it`), w)
		require.True(t, has(w, `tag_rule "b": tag "team" is set by a rule that selects on tag "tier", which comes and goes with java/node processes; tag_rule "c" selects on it`), w)

		// Rule b runs before rule a sets tier, so b never sees it.
		w = warnings(t, "tag_rules:\n"+ruleB+strings.TrimPrefix(ruleA, "tag_rules:\n")+routeTeam)
		require.False(t, has(w, `tag "team"`), w)
		require.False(t, has(w, `tag_rule "b" selects on it`), w)

		// A stable chain does not warn.
		w = warnings(t, strings.Replace(ruleA, "[java]", "[pm2]", 1)+ruleB+routeTeam)
		require.False(t, has(w, "java/node"), w)
	})

	t.Run("other keys do not warn", func(t *testing.T) {
		y := "tag_rules:\n  - name: t\n    match: {runs: [java]}\n    tags: {team: billing}\n" + discovery
		require.False(t, has(warnings(t, y), "is set from java/node processes"))
	})
}

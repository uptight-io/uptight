package config

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestValidateContainerKinds pins what config accepts of the container
// kinds, all read from the kinds registry, and that a kind the registry
// does not know (such as log, before it ships) is refused everywhere.
func TestValidateContainerKinds(t *testing.T) {
	const ch = okChannel + okRule
	rule := func(kind, body string) string {
		return ch + "discovery:\n  rules:\n    - name: r\n      action: watch\n      kind: " + kind + "\n" + body
	}
	ac := func(kind, target, extra string) string {
		return ch + "agent_checks:\n  - name: ac\n    kind: " + kind + "\n    target: " + target +
			"\n    severity: critical\n    on: {host: \"app-*\"}\n" + extra
	}
	tr := func(runs string) string {
		return ch + "tag_rules:\n  - name: t\n    match: {runs: " + runs + "}\n    tags: {role: docker}\n"
	}
	for _, tc := range []struct{ name, yaml, want string }{
		{"rule container", rule("container", "      identity: [\"shop/*\"]\n"), ``},
		{"rule runtime", rule("container-runtime", ""), ``},
		{"rule container ignore", ch + "discovery:\n  rules:\n    - {name: r, action: ignore, kind: container, identity: [x]}\n", ``},
		{"rule container health_url", rule("container", "      health_url: http://127.0.0.1/h\n"), `health_url is not supported for container checks`},
		{"rule container expect", rule("container", "      expect: {status: 200}\n"), `expect is not supported for container checks`},
		{"rule runtime health_url", rule("container-runtime", "      health_url: http://127.0.0.1/h\n"), `health_url is not supported for container-runtime checks`},
		{"rule log", rule("log", ""), `kind must be one of pm2, java, node, systemd, disk, cpu, memory, io, container, container-runtime`},
		{"severity", ch + "discovery:\n  severity: {container: critical, container-runtime: warning}\n", ``},
		{"severity log", ch + "discovery:\n  severity: {log: warning}\n", `severity: unknown kind "log"`},
		{"agent check container", ac("container", "billing/api", ""), ``},
		{"agent check container name", ac("container", "web", ""), ``},
		{"agent check container pipe", ac("container", `"a|b"`, ""), `target must be a container identity`},
		{"agent check container variable", ac("container", `"${secret:x}"`, ""), `target must be a container identity`},
		{"agent check container no target", ac("container", `""`, ""), `target is required`},
		{"agent check container health_url", ac("container", "web", "    health_url: http://127.0.0.1/h\n"), `health_url is only allowed for pm2, java, node and systemd`},
		{"agent check container expect", ac("container", "web", "    expect: {status: 200}\n"), `expect is not supported for container checks`},
		{"agent check runtime", ac("container-runtime", "docker", ""), `kind must be one of pm2, java, node, systemd, tcp, http, disk, cpu, memory, io, container`},
		{"agent check log", ac("log", "x", ""), `kind must be one of`},
		{"runs container", tr("[container]"), ``},
		{"runs runtime", tr("[container-runtime, \"systemd:docker.service\"]"), ``},
		{"runs container glob", tr(`["container:shop/*"]`), `match.runs[0]: "container:shop/*": container takes no pattern; name the bare kind "container"`},
		{"runs runtime glob", tr(`["container-runtime:docker"]`), `container-runtime takes no pattern`},
		{"runs container empty pattern", tr(`["container:"]`), `container takes no pattern`},
		{"runs log", tr("[log]"), `unknown kind "log" (want pm2, java, node or systemd, optionally followed by :glob, or container or container-runtime)`},
		{"alert rule type container", okChannel + "alert_rules:\n  - name: r1\n    match: {type: [container, container-runtime]}\n    channels: [s1]\n", ``},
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
}

func TestRunsMatchContainer(t *testing.T) {
	m := TagMatch{Runs: []string{"container"}}
	require.True(t, m.RunsMatch("container", "shop/web"))
	require.False(t, m.RunsMatch("container-runtime", "docker"))
	m = TagMatch{Runs: []string{"container-runtime"}}
	require.True(t, m.RunsMatch("container-runtime", "docker"))
	for _, s := range []string{"container:shop/*", "container:*", "container:", "container-runtime:docker"} {
		m := TagMatch{Runs: []string{s}}
		require.False(t, m.RunsMatch("container", "shop/web"), s)
		require.False(t, m.RunsMatch("container-runtime", "docker"), s)
	}
	m = TagMatch{Runs: []string{"systemd:docker.service"}}
	require.True(t, m.RunsMatch("systemd", "docker.service"), "glob kinds are unchanged")
}

func TestEffectiveKindBuiltins(t *testing.T) {
	for typ, want := range map[string][3]any{
		"container":         {time.Minute, 2, 2},
		"container-runtime": {30 * time.Second, 3, 2},
		"pm2":               {30 * time.Second, 3, 2},
		"agent-tcp":         {30 * time.Second, 3, 2},
		"disk":              {time.Minute, 2, 2},
		"cpu":               {time.Minute, 2, 2},
		"io":                {time.Minute, 2, 2},
		"agent":             {30 * time.Second, 1, 1},
		"http":              {time.Minute, 2, 2},
	} {
		s := Effective(Defaults{}, Check{Name: "c", Type: typ})
		require.Equal(t, want, [3]any{s.Interval, s.FailThreshold, s.RecoveryThreshold}, typ)
	}
	// defaults.by_type still wins over a kind's built-ins.
	iv := Duration{Duration: 5 * time.Minute}
	s := Effective(Defaults{ByType: map[string]SettingsPatch{"container": {Interval: &iv}}}, Check{Name: "c", Type: "container"})
	require.Equal(t, 5*time.Minute, s.Interval)
	require.Equal(t, 2, s.FailThreshold)
}

func TestKindListsFromRegistry(t *testing.T) {
	for _, k := range []string{"container", "container-runtime"} {
		require.Contains(t, AgentCheckTypes, k)
		require.Contains(t, discoveryKinds, k)
		require.Contains(t, RunsKinds, k)
		require.True(t, knownMatchType(k), k)
	}
	require.Contains(t, agentCheckKinds, "container")
	require.NotContains(t, agentCheckKinds, "container-runtime")
	require.Equal(t, map[string]string{"cpu": "critical", "memory": "critical", "io": "critical"}, DefaultHostSeverity)
	require.False(t, IsResourceType("container"), "a container reads down, not critical")
}

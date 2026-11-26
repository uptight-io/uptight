package config

import (
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"uptight.io/uptight/internal/agentproto"
)

const hostConfigFile = `discovery:
  cpu:    { warn_pct: 90, crit_pct: 98, window: 5m, pressure_warn_pct: 40 }
  memory: { warn_pct: 90, crit_pct: 95, window: 5m, pressure_warn_pct: 40 }
  io:     { warn_pct: 90, crit_pct: 98, window: 10m }
  severity: { cpu: warning, memory: critical, io: warning }
  rules:
    - name: build-boxes-no-cpu
      action: ignore
      kind: cpu
      on: { host: ["build-*"] }
    - name: db-memory
      action: watch
      kind: memory
      on: { tags: { postgres: ["yes"] } }
      memory: { warn_pct: 85, crit_pct: 92 }
agent_checks:
  - name: db-mem-tight
    kind: memory
    severity: critical
    on: { tags: { role: [db] } }
    memory: { window: 1m }
`

func TestLoadHostConfig(t *testing.T) {
	cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": okChannel + okRule + hostConfigFile}))
	require.NoError(t, err)
	require.Equal(t, 10*time.Minute, cfg.Discovery.IO.Window.Duration)
	require.Nil(t, cfg.Discovery.IO.PressureWarnPct)
	require.Equal(t, 40, *cfg.Discovery.CPU.PressureWarnPct)
	require.Equal(t, 95, *cfg.Discovery.Memory.CritPct)
	require.Equal(t, "critical", cfg.Discovery.Severity["memory"])
	require.Len(t, cfg.Discovery.Rules, 2)
	require.Nil(t, cfg.Discovery.Rules[0].CPU)
	require.Equal(t, 92, *cfg.Discovery.Rules[1].Memory.CritPct)
	require.Equal(t, 85, *cfg.Discovery.Rules[1].Memory.WarnPct)
	require.Nil(t, cfg.Discovery.Rules[1].Memory.Window)
	require.Len(t, cfg.AgentChecks, 1)
	require.Equal(t, time.Minute, cfg.AgentChecks[0].Memory.Window.Duration)
	require.Empty(t, cfg.AgentChecks[0].Target)

	warnings, err := Validate(cfg, ValidateOptions{})
	require.NoError(t, err)
	require.Empty(t, warnings)
}

func TestHostBlockStrict(t *testing.T) {
	for _, tc := range []struct{ name, yaml string }{
		{"discovery rule", "discovery:\n  rules:\n    - name: x\n      action: watch\n      kind: cpu\n      cpu: {warn: 80}\n"},
		{"agent check", "agent_checks:\n  - name: x\n    kind: memory\n    memory: {warn: 80}\n"},
		{"discovery", "discovery:\n  io: {warn: 80}\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadDir(writeDir(t, map[string]string{"a.yaml": tc.yaml}))
			require.ErrorContains(t, err, `unknown key "warn"`)
		})
	}
}

func TestEffectiveHost(t *testing.T) {
	require.Equal(t, DefaultHosts["memory"], EffectiveHost("memory"))
	require.Equal(t, DefaultHosts["io"], EffectiveHost("io", nil, nil))
	require.Equal(t, HostThresholds{80, 95, time.Minute, 40},
		EffectiveHost("cpu", &HostPatch{WarnPct: new(80)}, &HostPatch{Window: &Duration{time.Minute}}))
	require.Equal(t, 70, EffectiveHost("cpu", &HostPatch{WarnPct: new(80)}, &HostPatch{WarnPct: new(70)}).WarnPct)
	require.Equal(t, 10*time.Minute, EffectiveHost("io",
		&HostPatch{Window: &Duration{time.Minute}}, &HostPatch{Window: &Duration{10 * time.Minute}}).Window)
	require.Equal(t, HostThresholds{90, 95, 5 * time.Minute, 0},
		EffectiveHost("memory", &HostPatch{PressureWarnPct: new(20)}, &HostPatch{PressureWarnPct: new(0)}))
}

func TestDefaultHostsMatchProto(t *testing.T) {
	require.Len(t, DefaultHosts, len(agentproto.HostKinds))
	for _, k := range agentproto.HostKinds {
		p := agentproto.DefaultHostSpec(k)
		require.Equal(t, HostThresholds{
			WarnPct:         p.WarnPct,
			CritPct:         p.CritPct,
			Window:          time.Duration(p.WindowS) * time.Second,
			PressureWarnPct: p.PressureWarnPct,
		}, DefaultHosts[k], k)
		require.Contains(t, DefaultHostSeverity, k)
	}
	require.Equal(t, map[string]string{"cpu": "critical", "memory": "critical", "io": "critical"}, DefaultHostSeverity)
}

func TestEffectiveHostBuiltins(t *testing.T) {
	for _, k := range agentproto.HostKinds {
		require.Contains(t, AgentCheckTypes, k)
		require.Equal(t, Settings{Interval: 60 * time.Second, Timeout: 10 * time.Second, FailThreshold: 2, RecoveryThreshold: 2, MaxRedirects: 10, CertWarnDays: DefaultCertWarnDays,
			Intermittent: Intermittent{Failures: 3, Of: 10}, ConfigQuiet: DefaultConfigQuiet},
			Effective(Defaults{}, Check{Type: k}), k)
	}
	d := Defaults{ByType: map[string]SettingsPatch{"cpu": {Interval: &Duration{2 * time.Minute}}}}
	require.Equal(t, 2*time.Minute, Effective(d, Check{Type: "cpu"}).Interval)
	require.Equal(t, 60*time.Second, Effective(d, Check{Type: "memory"}).Interval)
}

func TestValidateHost(t *testing.T) {
	const ch = okChannel + okRule
	rule := func(kind, action, extra string) string {
		return ch + "discovery:\n  rules:\n    - name: r\n      action: " + action + "\n      kind: " + kind + "\n" + extra
	}
	ac := func(kind, extra string) string {
		return ch + "agent_checks:\n  - name: ac\n    kind: " + kind + "\n    severity: info\n    on: {host: h}\n" + extra
	}
	const r = `a.yaml: discovery_rule "r": `
	const a = `a.yaml: agent_check "ac": `
	type row struct{ name, yaml, want string }
	rows := []row{
		{"rule kind", rule("docker", "watch", ""), r + "kind must be one of pm2, java, node, systemd, disk, cpu, memory, io, container, container-runtime"},
		{"agent check kind", ac("docker", "    target: x\n"), a + "kind must be one of pm2, java, node, systemd, tcp, http, disk, cpu, memory, io, container"},
		{"cross-level", ch + "discovery:\n  memory: {crit_pct: 90}\n  rules:\n    - name: r\n      action: watch\n      kind: memory\n      memory: {warn_pct: 92}\n",
			r + "memory: warn_pct (92) must be below crit_pct (90)"},
		{"cross-level agent check", ch + "discovery:\n  cpu: {warn_pct: 50}\n" + "agent_checks:\n  - name: ac\n    kind: cpu\n    severity: info\n    on: {host: h}\n    cpu: {crit_pct: 40}\n",
			a + "cpu: warn_pct (50) must be below crit_pct (40)"},
		{"host block on disk agent check", ac("disk", "    target: /var\n    io: {warn_pct: 80}\n"), a + "io is only allowed for kind io"},
		{"disk block on cpu agent check", ac("cpu", "    disk: {warn_pct: 80}\n"), a + "disk is only allowed for kind disk"},
		{"window zero", ac("io", "    io: {window: 0s}\n"), a + "io: window must be between 1m and 30m"},
	}
	other := map[string]string{"cpu": "memory", "memory": "io", "io": "cpu"}
	for _, k := range agentproto.HostKinds {
		blk := func(body string) string { return k + ": {" + body + "}" }
		rows = append(rows,
			row{k + " rule block on pm2", rule("pm2", "watch", "      "+blk("warn_pct: 80")+"\n"), r + k + " is only allowed for kind " + k},
			row{k + " rule block on " + other[k], rule(other[k], "watch", "      "+blk("warn_pct: 80")+"\n"), r + k + " is only allowed for kind " + k},
			row{k + " agent check block on tcp", ac("tcp", "    target: h:1\n    "+blk("warn_pct: 80")+"\n"), a + k + " is only allowed for kind " + k},
			row{k + " agent check block on " + other[k], ac(other[k], "    "+blk("warn_pct: 80")+"\n"), a + k + " is only allowed for kind " + k},
			row{k + " ignore rule block", rule(k, "ignore", "      "+blk("warn_pct: 80")+"\n"), r + k + " is only allowed on watch rules"},
			row{k + " rule health_url", rule(k, "watch", "      health_url: http://127.0.0.1/h\n"), r + "health_url is not supported for " + k + " checks"},
			row{k + " rule expect", rule(k, "watch", "      expect: {status: 200}\n"), r + "expect is not supported for " + k + " checks"},
			row{k + " agent check expect", ac(k, "    expect: {status: 200}\n"), a + "expect is not supported for " + k + " checks"},
			row{k + " rule identity", rule(k, "watch", "      identity: [sda]\n"), r + "identity is not used for " + k + " checks; leave it out"},
			row{k + " rule identity two", rule(k, "ignore", "      identity: ["+k+", x]\n"), r + "identity is not used for " + k + " checks; leave it out"},
			row{k + " agent check health_url", ac(k, "    health_url: http://127.0.0.1/h\n"), a + "health_url is only allowed for pm2, java, node and systemd"},
			row{k + " agent check target", ac(k, "    target: "+k+"\n"), a + "target is not used for " + k + " checks"},
			row{k + " rule warn range", rule(k, "watch", "      "+blk("warn_pct: 0")+"\n"), r + k + ": warn_pct must be between 1 and 100"},
			row{k + " rule crit range", rule(k, "watch", "      "+blk("crit_pct: 101")+"\n"), r + k + ": crit_pct must be between 1 and 100"},
			row{k + " agent check warn range", ac(k, "    "+blk("warn_pct: 101")+"\n"), a + k + ": warn_pct must be between 1 and 100"},
			row{k + " rule pressure range", rule(k, "watch", "      "+blk("pressure_warn_pct: 101")+"\n"), r + k + ": pressure_warn_pct must be between 0 and 100"},
			row{k + " agent check pressure negative", ac(k, "    "+blk("pressure_warn_pct: -1")+"\n"), a + k + ": pressure_warn_pct must be between 0 and 100"},
			row{k + " rule window short", rule(k, "watch", "      "+blk("window: 30s")+"\n"), r + k + ": window must be between 1m and 30m"},
			row{k + " agent check window long", ac(k, "    "+blk("window: 31m")+"\n"), a + k + ": window must be between 1m and 30m"},
			row{k + " rule warn above inherited crit", rule(k, "watch", "      "+blk("warn_pct: 99")+"\n"), r + k + ": warn_pct (99) must be below crit_pct (" + strconv.Itoa(DefaultHosts[k].CritPct) + ")"},
			row{k + " agent check warn equals crit", ac(k, "    "+blk("warn_pct: 80, crit_pct: 80")+"\n"), a + k + ": warn_pct (80) must be below crit_pct (80)"},
			row{k + " discovery pair", ch + "discovery:\n  " + blk("warn_pct: 99") + "\n", "discovery: " + k + ": warn_pct (99) must be below crit_pct (" + strconv.Itoa(DefaultHosts[k].CritPct) + ")"},
			row{k + " discovery range", ch + "discovery:\n  " + blk("crit_pct: 101") + "\n", "discovery: " + k + ": crit_pct must be between 1 and 100"},
			row{k + " discovery pressure", ch + "discovery:\n  " + blk("pressure_warn_pct: 101") + "\n", "discovery: " + k + ": pressure_warn_pct must be between 0 and 100"},
			row{k + " discovery window", ch + "discovery:\n  " + blk("window: 45m") + "\n", "discovery: " + k + ": window must be between 1m and 30m"},
			row{k + " tag rule runs", ch + "tag_rules:\n  - name: t\n    match: {runs: [" + k + "]}\n    tags: {role: app}\n", `a.yaml: tag_rule "t": match.runs[0]: "` + k + `" is not allowed: every agent reports it`},
		)
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": tc.yaml}))
			require.NoError(t, err)
			_, err = Validate(cfg, ValidateOptions{})
			var ve *ValidationError
			require.True(t, errors.As(err, &ve), "want a ValidationError, got %v", err)
			require.Contains(t, ve.Problems, tc.want)
		})
	}

	valid := []row{
		{"valid agent check", ac("cpu", "    cpu: {warn_pct: 70, crit_pct: 80}\n"), ""},
		{"valid agent check no block", ac("memory", ""), ""},
		{"identity equal to kind", rule("io", "watch", "      identity: [io]\n"), ""},
		{"identity scalar equal to kind", rule("cpu", "ignore", "      identity: cpu\n"), ""},
		{"pressure 0", ch + "discovery:\n  cpu: {pressure_warn_pct: 0}\n", ""},
		{"pressure 100", ch + "discovery:\n  memory: {pressure_warn_pct: 100}\n", ""},
		{"window 1m", ch + "discovery:\n  io: {window: 1m}\n", ""},
		{"window 30m", rule("memory", "watch", "      memory: {window: 30m}\n"), ""},
		{"severity kinds", ch + "discovery:\n  severity: {cpu: info, memory: warning, io: critical}\n", ""},
		{"ignore rule no block", rule("cpu", "ignore", "      on: {host: [\"build-*\"]}\n"), ""},
		{"discovery level with rule", ch + "discovery:\n  memory: {warn_pct: 80, crit_pct: 90}\n  rules:\n    - {name: r, action: watch, kind: memory, severity: warning}\n", ""},
	}
	for _, tc := range valid {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": tc.yaml}))
			require.NoError(t, err)
			_, err = Validate(cfg, ValidateOptions{})
			require.NoError(t, err)
		})
	}

	t.Run("discovery problem not repeated on items without a block", func(t *testing.T) {
		y := ch + "discovery:\n  cpu: {warn_pct: 99}\n  rules:\n    - {name: r, action: watch, kind: cpu}\n" +
			"agent_checks:\n  - {name: ac, kind: cpu, severity: info, on: {host: h}}\n"
		cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": y}))
		require.NoError(t, err)
		_, err = Validate(cfg, ValidateOptions{})
		var ve *ValidationError
		require.True(t, errors.As(err, &ve))
		require.Equal(t, []string{"discovery: cpu: warn_pct (99) must be below crit_pct (95)"}, ve.Problems)
	})

	t.Run("wrong-kind block skips the remaining checks", func(t *testing.T) {
		cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": rule("memory", "watch", "      cpu: {warn_pct: 0}\n")}))
		require.NoError(t, err)
		_, err = Validate(cfg, ValidateOptions{})
		var ve *ValidationError
		require.True(t, errors.As(err, &ve))
		require.Equal(t, []string{r + "cpu is only allowed for kind cpu"}, ve.Problems)
	})

	t.Run("host agent check needs no target", func(t *testing.T) {
		cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": ac("io", "")}))
		require.NoError(t, err)
		_, err = Validate(cfg, ValidateOptions{})
		require.NoError(t, err)
	})
}

func TestValidateHostAgentCheckNameWarns(t *testing.T) {
	const ch = okChannel + okRule
	y := ch + "agent_checks:\n  - {name: cpu, kind: systemd, target: nginx.service, severity: critical, on: {host: \"*\"}}\n"
	cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": y}))
	require.NoError(t, err)
	warnings, err := Validate(cfg, ValidateOptions{})
	require.NoError(t, err)
	require.Contains(t, warnings,
		`a.yaml: agent_check "cpu": name "cpu" is also the name of each host's discovered cpu check, which then becomes <host>:cpu-2`)

	for _, k := range agentproto.HostKinds {
		y = ch + "agent_checks:\n  - {name: " + k + ", kind: " + k + ", severity: warning, on: {host: \"*\"}}\n"
		cfg, err = LoadDir(writeDir(t, map[string]string{"a.yaml": y}))
		require.NoError(t, err)
		warnings, err = Validate(cfg, ValidateOptions{})
		require.NoError(t, err)
		require.Empty(t, warnings, k)
	}

	// A host-kind entry with another host kind's name still warns.
	y = ch + "agent_checks:\n  - {name: io, kind: memory, severity: warning, on: {host: \"*\"}}\n"
	cfg, err = LoadDir(writeDir(t, map[string]string{"a.yaml": y}))
	require.NoError(t, err)
	warnings, err = Validate(cfg, ValidateOptions{})
	require.NoError(t, err)
	require.Contains(t, warnings,
		`a.yaml: agent_check "io": name "io" is also the name of each host's discovered io check, which then becomes <host>:io-2`)
}

func TestLoadDirDiscoveryHostOnce(t *testing.T) {
	for _, k := range agentproto.HostKinds {
		dir := writeDir(t, map[string]string{
			"a.yaml": "discovery:\n  " + k + ": {warn_pct: 80}\n",
			"b.yaml": "discovery:\n  " + k + ": {crit_pct: 90}\n",
		})
		_, err := LoadDir(dir)
		require.EqualError(t, err, "discovery."+k+" defined in both a.yaml and b.yaml")
	}

	// Different kinds, and rules, may come from different files.
	dir := writeDir(t, map[string]string{
		"a.yaml": "discovery:\n  cpu: {warn_pct: 80}\n",
		"b.yaml": "discovery:\n  memory: {crit_pct: 90}\n  io: {window: 10m}\n  rules:\n    - {name: r, action: ignore, kind: cpu}\n",
	})
	cfg, err := LoadDir(dir)
	require.NoError(t, err)
	require.Equal(t, 80, *cfg.Discovery.CPU.WarnPct)
	require.Equal(t, 90, *cfg.Discovery.Memory.CritPct)
	require.Equal(t, 10*time.Minute, cfg.Discovery.IO.Window.Duration)
	require.Len(t, cfg.Discovery.Rules, 1)
}

func TestMergeKeepsGitDiscoveryHost(t *testing.T) {
	git := &Config{Discovery: Discovery{
		CPU:    &HostPatch{WarnPct: new(80)},
		Memory: &HostPatch{CritPct: new(97)},
		IO:     &HostPatch{Window: &Duration{10 * time.Minute}},
		Rules:  []DiscoveryRule{{Name: "g", Action: "ignore", Kind: "cpu", File: "g.yaml"}},
	}}
	ui := &Config{Discovery: Discovery{
		CPU:   &HostPatch{WarnPct: new(10)},
		Rules: []DiscoveryRule{{Name: "u", Action: "watch", Kind: "memory", Memory: &HostPatch{WarnPct: new(85)}, File: UIFile}},
	}}
	out, sup := Merge(git, ui)
	require.Empty(t, sup)
	require.Same(t, git.Discovery.CPU, out.Discovery.CPU)
	require.Same(t, git.Discovery.Memory, out.Discovery.Memory)
	require.Same(t, git.Discovery.IO, out.Discovery.IO)
	require.Len(t, out.Discovery.Rules, 2)
	require.Equal(t, "g", out.Discovery.Rules[0].Name)
	require.Equal(t, "u", out.Discovery.Rules[1].Name)
	require.Equal(t, 85, *out.Discovery.Rules[1].Memory.WarnPct)

	// A UI-only host block is dropped.
	out, _ = Merge(&Config{}, ui)
	require.Nil(t, out.Discovery.CPU)
}

func TestDiscoveryRuleHostRoundTrip(t *testing.T) {
	cfg, err := DecodeObject("discovery_rule", []byte("name: m\naction: watch\nkind: memory\nmemory:\n  warn_pct: 85\n  window: 10m\n"))
	require.NoError(t, err)
	r := cfg.Discovery.Rules[0]
	require.Equal(t, 10*time.Minute, r.Memory.Window.Duration)
	require.Equal(t, 85, *r.Memory.WarnPct)
	require.Nil(t, r.Memory.CritPct)
	require.Nil(t, r.CPU)
	require.Nil(t, r.IO)

	out, err := ObjectYAML(r)
	require.NoError(t, err)
	require.NotContains(t, string(out), "crit_pct")
	require.NotContains(t, string(out), "cpu")
	again, err := DecodeObject("discovery_rule", out)
	require.NoError(t, err)
	require.Equal(t, r, again.Discovery.Rules[0])
	require.Equal(t, 10*time.Minute, again.Discovery.Rules[0].Memory.Window.Duration)
	require.Nil(t, again.Discovery.Rules[0].Memory.CritPct)
}

func TestHostAccessors(t *testing.T) {
	c, m, i := &HostPatch{WarnPct: new(1)}, &HostPatch{WarnPct: new(2)}, &HostPatch{WarnPct: new(3)}
	d := Discovery{CPU: c, Memory: m, IO: i}
	r := DiscoveryRule{CPU: c, Memory: m, IO: i}
	a := AgentCheck{CPU: c, Memory: m, IO: i}
	for kind, want := range map[string]*HostPatch{"cpu": c, "memory": m, "io": i, "disk": nil, "pm2": nil, "": nil} {
		if want == nil {
			require.Nil(t, d.Host(kind), kind)
			require.Nil(t, r.Host(kind), kind)
			require.Nil(t, a.Host(kind), kind)
			continue
		}
		require.Same(t, want, d.Host(kind), kind)
		require.Same(t, want, r.Host(kind), kind)
		require.Same(t, want, a.Host(kind), kind)
	}
}

func TestTagRuleRunsHostKind(t *testing.T) {
	y := okChannel + okRule + "tag_rules:\n  - name: t\n    match: {runs: [cpu]}\n    tags: {role: app}\n"
	cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": y}))
	require.NoError(t, err)
	_, err = Validate(cfg, ValidateOptions{})
	require.ErrorContains(t, err, `"cpu" is not allowed: every agent reports it`)
}

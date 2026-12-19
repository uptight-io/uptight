package agents

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/config"
)

func inv(kind, id string) agentproto.InventoryItem {
	return agentproto.InventoryItem{Kind: kind, Identity: id, Display: id, State: "running"}
}

func sel(host string, tags map[string][]string) config.Selector {
	s := config.Selector{}
	if tags != nil {
		s.Tags = map[string]config.StringList{}
		for k, v := range tags {
			s.Tags[k] = v
		}
	}
	if host != "" {
		s.Host = config.StringList{host}
	}
	return s
}

func tm(host string, tags map[string][]string) config.TagMatch {
	s := sel(host, tags)
	return config.TagMatch{Host: s.Host, Tags: s.Tags}
}

func names(o Output) []string {
	var n []string
	for _, c := range o.Checks {
		n = append(n, c.Name)
	}
	return n
}

func find(t *testing.T, o Output, name string) CheckDef {
	for _, c := range o.Checks {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("check %q not found in %v", name, names(o))
	return CheckDef{}
}

// Output.Java lists every java item with its runtime, watched or not, and
// Ignored keeps the runtime too.
func TestComputeJavaRuntime(t *testing.T) {
	temurin := inv("java", "billing.jar")
	temurin.Vendor, temurin.Version, temurin.VendorSource = "Eclipse Temurin", "17.0.9", "release"
	zulu := inv("java", "orders.jar")
	zulu.Vendor, zulu.VendorSource = "Azul Zulu", "path"
	dup := zulu
	dup.Vendor = "Other"
	o := Compute(&config.Config{}, AgentInput{ID: "a", DisplayHost: "h", Inventory: []agentproto.InventoryItem{
		temurin, zulu, dup, inv("node", "/srv/a.js"),
	}}, []Decision{{Kind: "java", Identity: "orders.jar", Action: "ignore"}})
	require.Equal(t, []WaitingItem{
		{Kind: "java", Identity: "billing.jar", Display: "billing.jar", State: "running", Vendor: "Eclipse Temurin", Version: "17.0.9", VendorSource: "release"},
		{Kind: "java", Identity: "orders.jar", Display: "orders.jar", State: "running", Vendor: "Azul Zulu", VendorSource: "path"},
	}, o.Java)
	require.Equal(t, "watch", o.Why["java|billing.jar"].Action)
	require.Equal(t, []WaitingItem{o.Java[1]}, o.Ignored)
}

func TestComputeTagPrecedence(t *testing.T) {
	cfg := &config.Config{TagRules: []config.TagRule{{
		Match: tm("app-*", nil), Tags: map[string]string{"env": "prod", "role": "web"},
	}}}
	o := Compute(cfg, AgentInput{
		ID: "abc", DisplayHost: "app-1",
		TokenTags:  map[string]string{"env": "dev"},
		AWSTags:    map[string]string{"env": "aws", "region": "us-east-1"},
		StaticTags: map[string]string{"role": "api", "host": "x"},
	}, nil)
	require.Equal(t, map[string]string{
		"env": "prod", "role": "api", "region": "us-east-1", "host": "app-1", "agent": "abc",
	}, o.Tags)
}

func TestComputeDefaults(t *testing.T) {
	o := Compute(&config.Config{}, AgentInput{ID: "a", DisplayHost: "h", Inventory: []agentproto.InventoryItem{
		inv("pm2", "worker"), inv("java", "billing.jar"), inv("systemd", "nginx.service"),
	}}, nil)
	require.Equal(t, []string{"h:agent", "h:java:billing.jar", "h:pm2:worker"}, names(o))
	require.Len(t, o.Assignment.Checks, 2)
	require.Equal(t, []WaitingItem{{Kind: "systemd", Identity: "nginx.service", Display: "nginx.service", State: "running"}}, o.Waiting)
	hb := find(t, o, "h:agent")
	require.Equal(t, "heartbeat", hb.Source)
	require.Equal(t, "agent", hb.Check.Type)
	require.Equal(t, 1, hb.Settings.FailThreshold)
	require.Equal(t, 1, hb.Settings.RecoveryThreshold)
	w := find(t, o, "h:pm2:worker")
	require.Equal(t, 30*time.Second, w.Settings.Interval)
	require.Equal(t, 3, w.Settings.FailThreshold)
	require.Equal(t, 30000, w.Spec.IntervalMS)
	require.Equal(t, 10000, w.Spec.TimeoutMS)
	require.Equal(t, "discovered", w.Source)
	require.Equal(t, "pm2", w.Kind)
	require.Equal(t, "worker", w.Identity)
	require.Equal(t, "critical", w.Check.Severity)
}

func TestComputeRulesAndDecisions(t *testing.T) {
	cfg := &config.Config{Discovery: config.Discovery{Rules: []config.DiscoveryRule{
		{Action: "watch", Kind: "systemd", Identity: config.StringList{"app-*.service", "nginx.service"},
			On: sel("", map[string][]string{"role": {"web"}})},
		{Action: "ignore", Kind: "pm2", Identity: config.StringList{"tmp-*"}},
	}}}
	in := AgentInput{ID: "a", DisplayHost: "h", StaticTags: map[string]string{"role": "web"},
		Inventory: []agentproto.InventoryItem{
			inv("systemd", "app-x.service"), inv("systemd", "nginx.service"), inv("systemd", "other.service"),
			inv("pm2", "tmp-1"), inv("pm2", "real"),
		}}
	o := Compute(cfg, in, nil)
	require.Equal(t, []string{"h:agent", "h:pm2:real", "h:systemd:app-x.service", "h:systemd:nginx.service"}, names(o))
	require.Len(t, o.Ignored, 1)
	require.Equal(t, "tmp-1", o.Ignored[0].Identity)
	require.Len(t, o.Waiting, 1)

	o = Compute(cfg, in, []Decision{{Kind: "systemd", Identity: "nginx.service", Action: "ignore"}})
	require.NotContains(t, names(o), "h:systemd:nginx.service")
	require.Len(t, o.Ignored, 2)

	o = Compute(cfg, in, []Decision{
		{Kind: "systemd", Identity: "nginx.service", Action: "ignore"},
		{AgentID: "a", Kind: "systemd", Identity: "nginx.service", Action: "watch"},
		{AgentID: "other", Kind: "systemd", Identity: "nginx.service", Action: "ignore"},
	})
	require.Contains(t, names(o), "h:systemd:nginx.service")

	o = Compute(&config.Config{}, in, []Decision{{Kind: "systemd", Identity: "other.service", Action: "watch"}})
	require.Contains(t, names(o), "h:systemd:other.service")
}

func TestComputeKeepsWatchedMissingItem(t *testing.T) {
	prev := map[string]string{"pm2|worker": "h:pm2:worker"}
	o := Compute(&config.Config{}, AgentInput{ID: "a", DisplayHost: "h", Previous: prev}, nil)
	c := find(t, o, "h:pm2:worker")
	require.Equal(t, "discovered", c.Source)
	require.Equal(t, "pm2", c.Kind)
	require.Equal(t, "worker", c.Identity)
	require.Equal(t, "worker", c.Spec.Target)

	// an ignore decision drops it
	o = Compute(&config.Config{}, AgentInput{ID: "a", DisplayHost: "h", Previous: prev},
		[]Decision{{Kind: "pm2", Identity: "worker", Action: "ignore"}})
	require.Equal(t, []string{"h:agent"}, names(o))

	// previous names are reused
	o = Compute(&config.Config{}, AgentInput{ID: "a", DisplayHost: "h",
		Previous:  map[string]string{"pm2|worker": "h:pm2:worker-abc123"},
		Inventory: []agentproto.InventoryItem{inv("pm2", "worker")}}, nil)
	require.Contains(t, names(o), "h:pm2:worker-abc123")
}

func TestComputeAgentChecks(t *testing.T) {
	cfg := &config.Config{AgentChecks: []config.AgentCheck{
		{Name: "redis-port", Kind: "tcp", Target: "127.0.0.1:6379", On: sel("", map[string][]string{"role": {"cache"}})},
		{Name: "nginx-active", Kind: "systemd", Target: "nginx.service", Severity: "warning",
			ExtraChannels: []string{"ops"}, On: sel("", nil)},
		{Name: "elsewhere", Kind: "tcp", Target: "1:1", On: sel("", map[string][]string{"role": {"db"}})},
	}}
	o := Compute(cfg, AgentInput{ID: "a", DisplayHost: "h", StaticTags: map[string]string{"role": "cache"},
		Inventory: []agentproto.InventoryItem{inv("systemd", "nginx.service")}}, nil)
	require.Equal(t, []string{"h:agent", "h:nginx-active", "h:redis-port"}, names(o))
	r := find(t, o, "h:redis-port")
	require.Equal(t, "agent-tcp", r.Check.Type)
	require.Equal(t, "tcp", r.Spec.Kind)
	require.Equal(t, "127.0.0.1:6379", r.Spec.Target)
	require.Equal(t, "agent_check", r.Source)
	n := find(t, o, "h:nginx-active")
	require.Equal(t, "systemd", n.Check.Type)
	require.Equal(t, "warning", n.Check.Severity)
	require.Equal(t, []string{"ops"}, n.Check.ExtraChannels)
	require.Empty(t, o.Waiting)
}

func TestComputeAgentCheckBeatsDiscovered(t *testing.T) {
	cfg := &config.Config{AgentChecks: []config.AgentCheck{
		{Name: "w", Kind: "pm2", Target: "worker", On: sel("", nil)},
	}}
	o := Compute(cfg, AgentInput{ID: "a", DisplayHost: "h",
		Previous:  map[string]string{"pm2|worker": "h:pm2:worker"},
		Inventory: []agentproto.InventoryItem{inv("pm2", "worker")}}, nil)
	require.Equal(t, []string{"h:agent", "h:w"}, names(o))
}

func TestComputeAgentCheckSettingsPatch(t *testing.T) {
	d := config.Duration{Duration: 5 * time.Second}
	f := 7
	cfg := &config.Config{AgentChecks: []config.AgentCheck{
		{Name: "p", Kind: "tcp", Target: "1:1", On: sel("", nil),
			SettingsPatch: config.SettingsPatch{Interval: &d, FailThreshold: &f}},
	}}
	o := Compute(cfg, AgentInput{ID: "a", DisplayHost: "h"}, nil)
	c := find(t, o, "h:p")
	require.Equal(t, 5000, c.Spec.IntervalMS)
	require.Equal(t, 7, c.Settings.FailThreshold)
}

func TestComputeSeverityAndEnv(t *testing.T) {
	cfg := &config.Config{
		Discovery: config.Discovery{
			Severity: map[string]string{"systemd": "warning"},
			Rules:    []config.DiscoveryRule{{Action: "watch", Kind: "systemd", Identity: config.StringList{"x.service"}}},
		},
	}
	in := AgentInput{ID: "a", DisplayHost: "h", Inventory: []agentproto.InventoryItem{inv("systemd", "x.service")}}
	o := Compute(cfg, in, nil)
	require.Equal(t, "warning", find(t, o, "h:systemd:x.service").Check.Severity)
	require.Equal(t, "unknown", find(t, o, "h:agent").Check.Env)
	require.Equal(t, "critical", find(t, o, "h:agent").Check.Severity)

	cfg.Discovery.Severity["agent"] = "warning"
	in.StaticTags = map[string]string{"env": "prod"}
	o = Compute(cfg, in, nil)
	require.Equal(t, "warning", find(t, o, "h:agent").Check.Severity)
	require.Equal(t, "prod", find(t, o, "h:agent").Check.Env)

	// rule severity beats the per-kind default
	cfg.Discovery.Rules[0].Severity = "critical"
	o = Compute(cfg, in, nil)
	require.Equal(t, "critical", find(t, o, "h:systemd:x.service").Check.Severity)
}

func TestComputeHealthURL(t *testing.T) {
	cfg := &config.Config{
		Discovery: config.Discovery{Rules: []config.DiscoveryRule{
			{Action: "watch", Kind: "java", HealthURL: "http://localhost:8080/health", Expect: &config.Expect{MaxMS: 500}},
			{Action: "watch", Kind: "pm2", HealthURL: "http://127.0.0.1:3000/health?t=${secret:t}",
				Expect: &config.Expect{Status: config.StatusSet{{Lo: 200, Hi: 204}}, BodyContains: "ok", BodyRegex: "ignored"}},
		}},
		AgentChecks: []config.AgentCheck{{Name: "ng", Kind: "systemd", Target: "nginx.service",
			HealthURL: "http://localhost/h?k=${secret:k}", On: sel("", nil)}},
	}
	o := Compute(cfg, AgentInput{ID: "a", DisplayHost: "h", Inventory: []agentproto.InventoryItem{
		inv("java", "billing.jar"), inv("pm2", "web"), inv("node", "/srv/x.js"),
	}}, nil)
	j := find(t, o, "h:java:billing.jar")
	require.Equal(t, "http://localhost:8080/health", j.Spec.HealthURL)
	require.Equal(t, 500, j.Spec.Expect.MaxMS)
	p := find(t, o, "h:pm2:web")
	require.Equal(t, "http://127.0.0.1:3000/health?t=${secret:t}", p.Spec.HealthURL)
	require.Equal(t, "ok", p.Spec.Expect.BodyContains)
	require.Len(t, p.Spec.Expect.Status, 1)
	require.Nil(t, find(t, o, "h:node:srv-x.js").Spec.Expect)
	require.Equal(t, "http://localhost/h?k=${secret:k}", find(t, o, "h:ng").Spec.HealthURL)
}

func TestComputeNameCollisions(t *testing.T) {
	o := Compute(&config.Config{}, AgentInput{ID: "a", DisplayHost: "h", Inventory: []agentproto.InventoryItem{
		inv("pm2", "My App"), inv("pm2", "my-app"),
	}}, nil)
	require.Len(t, o.Checks, 3)
	require.NotEqual(t, o.Checks[1].Name, o.Checks[2].Name)
}

func TestComputeVersionChangesOnlyWithAssignment(t *testing.T) {
	cfg := &config.Config{}
	in := AgentInput{ID: "a", DisplayHost: "h", Inventory: []agentproto.InventoryItem{inv("pm2", "worker")},
		StaticTags: map[string]string{"x": "1"}}
	v1 := Compute(cfg, in, nil).Assignment.Version
	in.StaticTags = map[string]string{"x": "2"}
	require.Equal(t, v1, Compute(cfg, in, nil).Assignment.Version)
	in.Inventory = append(in.Inventory, inv("pm2", "other"))
	require.NotEqual(t, v1, Compute(cfg, in, nil).Assignment.Version)
}

// F16: an item the agent reports as ignored-builtin is listed as ignored and
// never watched, whatever the rules, decisions or previous names say.
func TestComputeIgnoredBuiltin(t *testing.T) {
	const id = "org.gradle.launcher.daemon.bootstrap.GradleDaemon"
	item := agentproto.InventoryItem{Kind: "java", Identity: id, Display: id, State: agentproto.StateIgnoredBuiltin}
	o := Compute(&config.Config{}, AgentInput{ID: "a", DisplayHost: "h",
		Previous:  map[string]string{"java|" + id: "h:java:gradle"},
		Inventory: []agentproto.InventoryItem{item}},
		[]Decision{{AgentID: "a", Kind: "java", Identity: id, Action: "watch"}})
	require.Equal(t, []string{"h:agent"}, names(o))
	require.Len(t, o.Ignored, 1)
	require.Equal(t, id, o.Ignored[0].Identity)
}

func TestComputePreviousNameNeedsCurrentHost(t *testing.T) {
	o := Compute(&config.Config{}, AgentInput{ID: "a", DisplayHost: "app-02",
		Inventory: []agentproto.InventoryItem{inv("pm2", "worker"), inv("pm2", "web")},
		Previous: map[string]string{
			"pm2|worker": "app-01:pm2:worker",
			"pm2|web":    "app-02:pm2:web",
			"pm2|gone":   "app-01:pm2:gone", // keep-watched, missing from the inventory
		}}, nil)
	require.Equal(t, []string{"app-02:agent", "app-02:pm2:gone", "app-02:pm2:web", "app-02:pm2:worker"}, names(o))
}

func TestComputeDiscoveredNameAvoidsAgentCheckName(t *testing.T) {
	cfg := &config.Config{AgentChecks: []config.AgentCheck{{Name: "pm2:worker", Kind: "tcp", Target: "127.0.0.1:1"}}}
	o := Compute(cfg, AgentInput{ID: "a", DisplayHost: "h",
		Inventory: []agentproto.InventoryItem{inv("pm2", "worker")}}, nil)
	require.Equal(t, []string{"h:agent", "h:pm2:worker", "h:pm2:worker-2"}, names(o))
	require.Equal(t, "agent_check", find(t, o, "h:pm2:worker").Source)
	require.Equal(t, "discovered", find(t, o, "h:pm2:worker-2").Source)
}

// F38 (ledger T6): every CheckDef and the Output own their tags map, so a
// later change to one check's tags cannot leak into another's.
func TestComputeTagsNotShared(t *testing.T) {
	o := Compute(&config.Config{}, AgentInput{ID: "a", DisplayHost: "h",
		TokenTags: map[string]string{"env": "prod"},
		Inventory: []agentproto.InventoryItem{inv("pm2", "worker"), inv("java", "billing.jar")},
	}, nil)
	worker := find(t, o, "h:pm2:worker")
	worker.Check.Tags["env"] = "mutated"
	o.Tags["role"] = "mutated"
	require.Equal(t, "prod", find(t, o, "h:java:billing.jar").Check.Tags["env"])
	require.Equal(t, "prod", find(t, o, "h:agent").Check.Tags["env"])
	require.Equal(t, "prod", o.Tags["env"])
	require.NotContains(t, find(t, o, "h:agent").Check.Tags, "role")
}

func diskInv(mounts ...string) []agentproto.InventoryItem {
	var out []agentproto.InventoryItem
	for _, m := range mounts {
		out = append(out, inv("disk", m))
	}
	return out
}

func TestComputeDiskWatchedByDefault(t *testing.T) {
	o := Compute(&config.Config{}, AgentInput{ID: "a1", DisplayHost: "app-01", Inventory: diskInv("/", "/var")}, nil)
	require.Contains(t, names(o), "app-01:disk:root")
	require.Contains(t, names(o), "app-01:disk:var")
	d := find(t, o, "app-01:disk:var")
	require.Equal(t, "disk", d.Check.Type)
	require.Equal(t, "discovered", d.Source)
	require.Equal(t, "disk", d.Kind)
	require.Equal(t, "/var", d.Identity)
	require.Equal(t, "critical", d.Check.Severity)
	require.Equal(t, config.Settings{Interval: 60 * time.Second, Timeout: 10 * time.Second, FailThreshold: 2,
		RecoveryThreshold: 2, MaxRedirects: 10, CertWarnDays: config.DefaultCertWarnDays,
		Intermittent: config.Intermittent{Failures: 3, Of: 10}, ConfigQuiet: config.DefaultConfigQuiet}, d.Settings)
	require.Equal(t, agentproto.CheckSpec{Name: "app-01:disk:var", Kind: "disk", Target: "/var", IntervalMS: 60000,
		TimeoutMS: 10000, Disk: &agentproto.DiskSpec{WarnPct: 85, CritPct: 95, InodeWarnPct: 85, InodeCritPct: 95}}, d.Spec)
	require.Equal(t, "a1", d.Check.Tags["agent"])
	require.Equal(t, "app-01", d.Check.Tags["host"])
	require.Empty(t, o.Waiting)
}

func TestComputeDiskIgnoreRule(t *testing.T) {
	cfg := &config.Config{Discovery: config.Discovery{Rules: []config.DiscoveryRule{
		{Name: "ignore-efi", Action: "ignore", Kind: "disk", Identity: config.StringList{"/boot/efi"}},
	}}}
	o := Compute(cfg, AgentInput{ID: "a1", DisplayHost: "app-01", Inventory: diskInv("/", "/boot/efi")}, nil)
	require.Contains(t, names(o), "app-01:disk:root")
	require.NotContains(t, names(o), "app-01:disk:boot-efi")
	require.Contains(t, o.Ignored, WaitingItem{Kind: "disk", Identity: "/boot/efi", Display: "/boot/efi", State: "running"})
}

func TestComputeDiskThresholdPrecedence(t *testing.T) {
	cfg := &config.Config{Discovery: config.Discovery{
		Severity: map[string]string{"disk": "warning"},
		Disk:     &config.DiskPatch{WarnPct: new(80)},
		Rules: []config.DiscoveryRule{{Name: "data", Action: "watch", Kind: "disk",
			Identity: config.StringList{"/data*"}, Severity: "info", Disk: &config.DiskPatch{CritPct: new(90)}}},
	}}
	o := Compute(cfg, AgentInput{ID: "a1", DisplayHost: "app-01", Inventory: diskInv("/", "/data")}, nil)
	root := find(t, o, "app-01:disk:root")
	require.Equal(t, &agentproto.DiskSpec{WarnPct: 80, CritPct: 95, InodeWarnPct: 85, InodeCritPct: 95}, root.Spec.Disk)
	require.Equal(t, "warning", root.Check.Severity)
	data := find(t, o, "app-01:disk:data")
	require.Equal(t, &agentproto.DiskSpec{WarnPct: 80, CritPct: 90, InodeWarnPct: 85, InodeCritPct: 95}, data.Spec.Disk)
	require.Equal(t, "info", data.Check.Severity)
}

func TestComputeDiskRuleNeverCopiesHealthURL(t *testing.T) {
	cfg := &config.Config{Discovery: config.Discovery{Rules: []config.DiscoveryRule{{Name: "all", Action: "watch",
		HealthURL: "http://localhost/health", Expect: &config.Expect{MaxMS: 100}}}}}
	o := Compute(cfg, AgentInput{ID: "a1", DisplayHost: "app-01", Inventory: diskInv("/var")}, nil)
	d := find(t, o, "app-01:disk:var")
	require.Empty(t, d.Spec.HealthURL)
	require.Nil(t, d.Spec.Expect)
	require.NotNil(t, d.Spec.Disk)
}

func TestComputeDiskAgentCheck(t *testing.T) {
	cfg := &config.Config{AgentChecks: []config.AgentCheck{{Name: "data-disk", Kind: "disk", Target: "/data",
		Severity: "warning", On: sel("app-*", nil), Disk: &config.DiskPatch{WarnPct: new(70)}}}}
	for _, items := range [][]agentproto.InventoryItem{diskInv("/data"), nil} {
		o := Compute(cfg, AgentInput{ID: "a1", DisplayHost: "app-01", Inventory: items}, nil)
		c := find(t, o, "app-01:data-disk")
		require.Equal(t, "disk", c.Check.Type)
		require.Equal(t, "agent_check", c.Source)
		require.Equal(t, "disk", c.Spec.Kind)
		require.Equal(t, "/data", c.Spec.Target)
		require.Equal(t, &agentproto.DiskSpec{WarnPct: 70, CritPct: 95, InodeWarnPct: 85, InodeCritPct: 95}, c.Spec.Disk)
		require.Equal(t, 60000, c.Spec.IntervalMS)
		require.NotContains(t, names(o), "app-01:disk:data")
	}
}

func TestComputeDiskRootAndRootDirCollide(t *testing.T) {
	o := Compute(&config.Config{}, AgentInput{ID: "a1", DisplayHost: "app-01", Inventory: diskInv("/", "/root")}, nil)
	require.Equal(t, []string{"app-01:agent", "app-01:disk:root", "app-01:disk:root-dir"}, names(o))
}

func TestComputeKeepsMissingDisk(t *testing.T) {
	prev := map[string]string{"disk|/data": "app-01:disk:data"}
	o := Compute(&config.Config{}, AgentInput{ID: "a1", DisplayHost: "app-01", Previous: prev}, nil)
	d := find(t, o, "app-01:disk:data")
	require.Equal(t, "/data", d.Spec.Target)
	require.NotNil(t, d.Spec.Disk)
}

func TestComputeRetryInterval(t *testing.T) {
	cfg := &config.Config{
		Defaults: config.Defaults{
			SettingsPatch: config.SettingsPatch{RetryInterval: &config.Duration{Duration: 10 * time.Second}},
			ByType: map[string]config.SettingsPatch{
				"disk": {RetryInterval: &config.Duration{Duration: 15 * time.Second}},
			},
		},
		AgentChecks: []config.AgentCheck{
			{Name: "redis", Kind: "tcp", Target: "127.0.0.1:6379", Severity: "critical", On: sel("app-*", nil)},
			{Name: "no-retry", Kind: "tcp", Target: "127.0.0.1:6380", Severity: "critical", On: sel("app-*", nil),
				SettingsPatch: config.SettingsPatch{RetryInterval: &config.Duration{Duration: 0}}},
			{Name: "too-slow", Kind: "tcp", Target: "127.0.0.1:6381", Severity: "critical", On: sel("app-*", nil),
				SettingsPatch: config.SettingsPatch{RetryInterval: &config.Duration{Duration: 30 * time.Second}}},
		},
	}
	o := Compute(cfg, AgentInput{ID: "a1", DisplayHost: "app-01", Inventory: diskInv("/")}, nil)
	require.Equal(t, 10000, find(t, o, "app-01:redis").Spec.RetryIntervalMS)
	require.Zero(t, find(t, o, "app-01:no-retry").Spec.RetryIntervalMS)
	require.Zero(t, find(t, o, "app-01:too-slow").Spec.RetryIntervalMS)
	require.Equal(t, 15000, find(t, o, "app-01:disk:root").Spec.RetryIntervalMS)
}

func TestComputeDiskIgnoredWhileMissing(t *testing.T) {
	prev := map[string]string{"disk|/data": "app-01:disk:data"}
	o := Compute(&config.Config{}, AgentInput{ID: "a1", DisplayHost: "app-01", Previous: prev},
		[]Decision{{AgentID: "a1", Kind: "disk", Identity: "/data", Action: "ignore"}})
	require.NotContains(t, names(o), "app-01:disk:data")
}

func TestDiskDefaultsMatchProtocol(t *testing.T) {
	d := config.DefaultDisk
	require.Equal(t, agentproto.DefaultDiskSpec, agentproto.DiskSpec{WarnPct: d.WarnPct, CritPct: d.CritPct,
		InodeWarnPct: d.InodeWarnPct, InodeCritPct: d.InodeCritPct})
}

// whyFixture is the TestComputeWhy setup: every reason Compute can give.
func whyFixture() (*config.Config, AgentInput, []Decision, time.Time, time.Time) {
	t0 := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	t1 := time.Date(2026, 11, 2, 11, 0, 0, 0, time.UTC)
	cfg := &config.Config{
		Discovery: config.Discovery{Rules: []config.DiscoveryRule{
			{Name: "ign-tmp", Action: "ignore", Kind: "pm2", Identity: config.StringList{"tmp-*"}, File: "agents.yaml"},
			{Name: "web-units", Action: "watch", Kind: "systemd", Identity: config.StringList{"app-*.service"}, File: config.UIFile},
		}},
		AgentChecks: []config.AgentCheck{
			{Name: "covered-proc", Kind: "pm2", Target: "covered", Severity: "warning", On: sel("h", nil), File: "agents.yaml"},
		},
	}
	in := AgentInput{ID: "a", DisplayHost: "h",
		Inventory: []agentproto.InventoryItem{
			inv("pm2", "real"), inv("pm2", "covered"), inv("pm2", "tmp-1"),
			inv("systemd", "app-x.service"), inv("systemd", "nginx.service"), inv("systemd", "redis.service"),
			inv("systemd", "cron.service"), inv("systemd", "kept.service"), inv("disk", "/"),
			{Kind: "java", Identity: "GradleDaemon", State: agentproto.StateIgnoredBuiltin},
		},
		Previous: map[string]string{
			"systemd|kept.service": "h:systemd:kept.service",
			"systemd|old.service":  "h:systemd:old.service",
		},
	}
	decisions := []Decision{
		{ID: 7, AgentID: "a", Kind: "systemd", Identity: "nginx.service", Action: "watch", CreatedBy: "alice", CreatedAt: t0},
		{ID: 8, Kind: "systemd", Identity: "redis.service", Action: "ignore", CreatedBy: "bob", CreatedAt: t1},
		{ID: 9, AgentID: "other", Kind: "systemd", Identity: "redis.service", Action: "watch"},
	}
	return cfg, in, decisions, t0, t1
}

func TestComputeWhy(t *testing.T) {
	cfg, in, decisions, t0, t1 := whyFixture()
	o := Compute(cfg, in, decisions)
	require.Equal(t, map[string]Why{
		"pm2|real":              {Action: "watch", Reason: WhyDefault},
		"pm2|covered":           {Action: "watch", Reason: WhyDefault},
		"pm2|tmp-1":             {Action: "ignore", Reason: WhyRule, RuleName: "ign-tmp", RuleFile: "agents.yaml"},
		"systemd|app-x.service": {Action: "watch", Reason: WhyRule, RuleName: "web-units", RuleFile: config.UIFile},
		"systemd|nginx.service": {Action: "watch", Reason: WhyDecision, Decision: &Decision{ID: 7, AgentID: "a",
			Kind: "systemd", Identity: "nginx.service", Action: "watch", CreatedBy: "alice", CreatedAt: t0}},
		"systemd|redis.service": {Action: "ignore", Reason: WhyDecision, Decision: &Decision{ID: 8,
			Kind: "systemd", Identity: "redis.service", Action: "ignore", CreatedBy: "bob", CreatedAt: t1}},
		"systemd|cron.service": {Action: "waiting", Reason: WhyDefault},
		"systemd|kept.service": {Action: "watch", Reason: WhyKept},
		"systemd|old.service":  {Action: "watch", Reason: WhyKept, Missing: true},
		"disk|/":               {Action: "watch", Reason: WhyDefault},
		"java|GradleDaemon":    {Action: "ignore", Reason: WhyBuiltin},
	}, o.Why)
	// the covered item's check is the agent check, not a discovered one
	require.Equal(t, "agent_check", find(t, o, "h:covered-proc").Source)
}

func TestComputeWhyMatchesVerdict(t *testing.T) {
	cfg, in, decisions, _, _ := whyFixture()
	o := Compute(cfg, in, decisions)
	has := func(items []WaitingItem, kind, identity string) bool {
		for _, w := range items {
			if w.Kind == kind && w.Identity == identity {
				return true
			}
		}
		return false
	}
	checked := func(kind, identity string) bool {
		for _, c := range o.Checks {
			if (c.Source == "discovered" || c.Source == "agent_check") && c.Kind == kind && c.Identity == identity {
				return true
			}
		}
		return false
	}
	require.NotEmpty(t, o.Why)
	for key, w := range o.Why {
		kind, identity, _ := strings.Cut(key, "|")
		require.Equal(t, w.Action == "watch", checked(kind, identity), key)
		require.Equal(t, w.Action == "ignore", has(o.Ignored, kind, identity), key)
		require.Equal(t, w.Action == "waiting", has(o.Waiting, kind, identity), key)
	}
}

func TestComputeWhyAgentBeatsGlobal(t *testing.T) {
	in := AgentInput{ID: "a", DisplayHost: "h", Inventory: []agentproto.InventoryItem{inv("pm2", "api")}}
	o := Compute(&config.Config{}, in, []Decision{
		{ID: 1, Kind: "pm2", Identity: "api", Action: "ignore"},
		{ID: 2, AgentID: "a", Kind: "pm2", Identity: "api", Action: "watch"},
	})
	w := o.Why["pm2|api"]
	require.Equal(t, "watch", w.Action)
	require.Equal(t, WhyDecision, w.Reason)
	require.Equal(t, int64(2), w.Decision.ID)
	find(t, o, "h:pm2:api")

	o = Compute(&config.Config{}, in, []Decision{
		{ID: 1, Kind: "pm2", Identity: "api", Action: "watch"},
		{ID: 2, AgentID: "a", Kind: "pm2", Identity: "api", Action: "ignore"},
	})
	w = o.Why["pm2|api"]
	require.Equal(t, "ignore", w.Action)
	require.Equal(t, int64(2), w.Decision.ID)
	require.Equal(t, []string{"h:agent"}, names(o))
}

func TestComputeWhyDecisionKeepsRuleSettings(t *testing.T) {
	cfg := &config.Config{Discovery: config.Discovery{Rules: []config.DiscoveryRule{
		{Name: "r", Action: "watch", Kind: "pm2", Severity: "warning", HealthURL: "http://127.0.0.1/h"},
	}}}
	o := Compute(cfg, AgentInput{ID: "a", DisplayHost: "h", Inventory: []agentproto.InventoryItem{inv("pm2", "api")}},
		[]Decision{{ID: 3, AgentID: "a", Kind: "pm2", Identity: "api", Action: "watch"}})
	require.Equal(t, WhyDecision, o.Why["pm2|api"].Reason)
	c := find(t, o, "h:pm2:api")
	require.Equal(t, "warning", c.Check.Severity)
	require.Equal(t, "http://127.0.0.1/h", c.Spec.HealthURL)
}

func TestComputeAgentCheckFile(t *testing.T) {
	cfg := &config.Config{AgentChecks: []config.AgentCheck{
		{Name: "db-port", Kind: "tcp", Target: "127.0.0.1:5432", Severity: "warning", On: sel("h", nil), File: "agents.yaml"},
	}}
	o := Compute(cfg, AgentInput{ID: "a", DisplayHost: "h", Inventory: []agentproto.InventoryItem{inv("pm2", "api")}}, nil)
	require.Equal(t, "agents.yaml", find(t, o, "h:db-port").File)
	require.Equal(t, "", find(t, o, "h:pm2:api").File)
	require.Equal(t, "", find(t, o, "h:agent").File)
}

func TestComputeWhyEmpty(t *testing.T) {
	o := Compute(&config.Config{}, AgentInput{ID: "a", DisplayHost: "h"}, nil)
	require.NotNil(t, o.Why)
	require.Empty(t, o.Why)
}

// TestComputeNameAfterRewatchCollision pins existing behaviour: after one of
// two colliding identities is stopped and watched again, it gets the plain
// name while the other keeps its suffixed one.
func TestComputeNameAfterRewatchCollision(t *testing.T) {
	in := AgentInput{ID: "a", DisplayHost: "h", Inventory: []agentproto.InventoryItem{inv("pm2", "a b"), inv("pm2", "a-b")}}
	nameOf := func(o Output, identity string) string {
		for _, c := range o.Checks {
			if c.Source == "discovered" && c.Identity == identity {
				return c.Name
			}
		}
		return ""
	}
	prevOf := func(o Output) map[string]string {
		p := map[string]string{}
		for _, c := range o.Checks {
			if c.Source == "discovered" {
				p[c.Kind+"|"+c.Identity] = c.Name
			}
		}
		return p
	}
	suffixed := regexp.MustCompile(`^h:pm2:a-b-[0-9a-f]{6}$`)

	o1 := Compute(&config.Config{}, in, nil)
	first, other := nameOf(o1, "a b"), nameOf(o1, "a-b")
	require.Regexp(t, suffixed, first)
	require.Regexp(t, suffixed, other)
	require.NotEqual(t, first, other)

	in.Previous = prevOf(o1)
	o2 := Compute(&config.Config{}, in, []Decision{{Kind: "pm2", Identity: "a b", Action: "ignore"}})
	require.Equal(t, "", nameOf(o2, "a b"))
	require.Equal(t, other, nameOf(o2, "a-b"))

	in.Previous = prevOf(o2)
	o3 := Compute(&config.Config{}, in, nil)
	require.Equal(t, other, nameOf(o3, "a-b"))
	require.Equal(t, "h:pm2:a-b", nameOf(o3, "a b"))
	require.NotEqual(t, first, nameOf(o3, "a b"))
}

func TestComputeFactsPrecedence(t *testing.T) {
	cfg := &config.Config{TagRules: []config.TagRule{{
		Match: config.TagMatch{Host: config.StringList{"h"}}, Tags: map[string]string{"arch": "rule-arch"},
	}}}
	o := Compute(cfg, AgentInput{
		ID: "a", DisplayHost: "h",
		Facts: map[string]string{"os": "ubuntu", "arch": "amd64", "virt": "kvm",
			"instance_type": "t3.large", "env": "fact-env"},
		TokenTags:  map[string]string{"os": "tok-os", "env": "dev"},
		AWSTags:    map[string]string{"region": "us-east-1"},
		StaticTags: map[string]string{"virt": "static-virt"},
	}, nil)
	want := map[string]string{
		"os": "tok-os", "env": "dev", "arch": "rule-arch", "virt": "static-virt",
		"instance_type": "t3.large", "region": "us-east-1", "host": "h", "agent": "a",
	}
	require.Equal(t, want, o.Tags)
	require.Equal(t, want, find(t, o, "h:agent").Check.Tags)
}

func TestComputeStaticFactKeyRanking(t *testing.T) {
	// Manager.compute puts a reported "os" among the facts, whoever set it.
	o := Compute(&config.Config{}, AgentInput{ID: "a", DisplayHost: "h",
		Facts:     map[string]string{"os": "centos"},
		TokenTags: map[string]string{"os": "tok"},
	}, nil)
	require.Equal(t, "tok", o.Tags["os"])
}

func TestComputeTagRuleMatchesFacts(t *testing.T) {
	cfg := &config.Config{TagRules: []config.TagRule{{
		Match: tm("", map[string][]string{"os": {"ubuntu"}}), Tags: map[string]string{"family": "debian"},
	}}}
	o := Compute(cfg, AgentInput{ID: "a", DisplayHost: "h", Facts: map[string]string{"os": "ubuntu"}}, nil)
	require.Equal(t, "debian", o.Tags["family"])
	o = Compute(cfg, AgentInput{ID: "a", DisplayHost: "h", Facts: map[string]string{"os": "rhel"}}, nil)
	require.NotContains(t, o.Tags, "family")
}

func runsRule(runs ...string) config.TagRule {
	return config.TagRule{Name: "r", Match: config.TagMatch{Runs: runs}, Tags: map[string]string{"role": "app"}}
}

func TestComputeRunsRule(t *testing.T) {
	items := []agentproto.InventoryItem{inv("pm2", "worker"), inv("java", "billing-svc.jar"), inv("systemd", "nginx.service")}
	cases := []struct {
		runs []string
		want bool
	}{
		{[]string{"pm2"}, true},
		{[]string{"node"}, false},
		{[]string{"java:billing*"}, true},
		{[]string{"java:orders*"}, false},
		{[]string{"systemd:nginx.service"}, true},  // the unit is only waiting for approval
		{[]string{"node", "systemd:nginx*"}, true}, // any entry
	}
	for _, c := range cases {
		t.Run(strings.Join(c.runs, ","), func(t *testing.T) {
			cfg := &config.Config{TagRules: []config.TagRule{runsRule(c.runs...)}}
			o := Compute(cfg, AgentInput{ID: "a", DisplayHost: "h", Inventory: items}, nil)
			if c.want {
				require.Equal(t, "app", o.Tags["role"])
			} else {
				require.NotContains(t, o.Tags, "role")
			}
		})
	}
}

func TestComputeRunsAndSemantics(t *testing.T) {
	items := []agentproto.InventoryItem{inv("pm2", "worker")}
	r := runsRule("pm2")
	r.Match.Host = config.StringList{"web-*"}
	cfg := &config.Config{TagRules: []config.TagRule{r}}
	o := Compute(cfg, AgentInput{ID: "a", DisplayHost: "app-1", Inventory: items}, nil)
	require.NotContains(t, o.Tags, "role")
	o = Compute(cfg, AgentInput{ID: "a", DisplayHost: "web-1", Inventory: items}, nil)
	require.Equal(t, "app", o.Tags["role"])

	r = runsRule("pm2")
	r.Match.Tags = map[string]config.StringList{"env": {"prod"}}
	cfg = &config.Config{TagRules: []config.TagRule{r}}
	o = Compute(cfg, AgentInput{ID: "a", DisplayHost: "h", Inventory: items,
		TokenTags: map[string]string{"env": "dev"}}, nil)
	require.NotContains(t, o.Tags, "role")
	o = Compute(cfg, AgentInput{ID: "a", DisplayHost: "h", Inventory: items,
		TokenTags: map[string]string{"env": "prod"}}, nil)
	require.Equal(t, "app", o.Tags["role"])
}

func TestComputeRunsUsesRawInventory(t *testing.T) {
	cfg := &config.Config{
		TagRules: []config.TagRule{{Name: "tmp", Match: config.TagMatch{Runs: config.StringList{"pm2:tmp-*"}},
			Tags: map[string]string{"x": "1"}}},
		Discovery: config.Discovery{Rules: []config.DiscoveryRule{
			{Action: "ignore", Kind: "pm2", Identity: config.StringList{"tmp-*"}},
		}},
	}
	o := Compute(cfg, AgentInput{ID: "a", DisplayHost: "h",
		Inventory: []agentproto.InventoryItem{inv("pm2", "tmp-1")}}, nil)
	require.Equal(t, "1", o.Tags["x"])
	require.Len(t, o.Ignored, 1)
	require.Equal(t, "tmp-1", o.Ignored[0].Identity)
}

func TestComputeRunsScopesDiscoveryRule(t *testing.T) {
	tagRule := config.TagRule{Name: "web", Match: config.TagMatch{Runs: config.StringList{"systemd:nginx.service"}},
		Tags: map[string]string{"role": "web"}}
	disc := config.Discovery{Rules: []config.DiscoveryRule{
		{Action: "watch", Kind: "systemd", Identity: config.StringList{"nginx.service"},
			On: sel("", map[string][]string{"role": {"web"}})},
	}}
	in := AgentInput{ID: "a", DisplayHost: "h", Inventory: []agentproto.InventoryItem{inv("systemd", "nginx.service")}}

	o := Compute(&config.Config{TagRules: []config.TagRule{tagRule}, Discovery: disc}, in, nil)
	require.Contains(t, names(o), "h:systemd:nginx.service")
	require.Empty(t, o.Waiting)

	o = Compute(&config.Config{Discovery: disc}, in, nil)
	require.NotContains(t, names(o), "h:systemd:nginx.service")
	require.Len(t, o.Waiting, 1)
	require.Equal(t, "nginx.service", o.Waiting[0].Identity)
}

func TestComputeRunsIgnoresBuiltin(t *testing.T) {
	cfg := &config.Config{TagRules: []config.TagRule{runsRule("java")}}
	o := Compute(cfg, AgentInput{ID: "a", DisplayHost: "h", Inventory: []agentproto.InventoryItem{
		{Kind: "java", Identity: "GradleDaemon", State: agentproto.StateIgnoredBuiltin},
	}}, nil)
	require.NotContains(t, o.Tags, "role")
}

func TestComputeRunsRuleStopsMatching(t *testing.T) {
	cfg := &config.Config{TagRules: []config.TagRule{{Name: "workers",
		Match: config.TagMatch{Runs: config.StringList{"pm2:worker"}}, Tags: map[string]string{"tier": "app"}}}}
	prev := map[string]string{"pm2|worker": "h:pm2:worker"}
	o1 := Compute(cfg, AgentInput{ID: "a", DisplayHost: "h", Previous: prev,
		Inventory: []agentproto.InventoryItem{inv("pm2", "worker")}}, nil)
	require.Equal(t, "app", o1.Tags["tier"])
	require.Equal(t, "app", find(t, o1, "h:pm2:worker").Check.Tags["tier"])

	o2 := Compute(cfg, AgentInput{ID: "a", DisplayHost: "h", Previous: prev,
		Inventory: []agentproto.InventoryItem{}}, nil)
	require.NotContains(t, o2.Tags, "tier")
	kept := find(t, o2, "h:pm2:worker") // kept watched
	require.NotContains(t, kept.Check.Tags, "tier")
	require.Equal(t, o1.Assignment.Version, o2.Assignment.Version, "tags are not part of the assignment")
}

func TestComputeRunsTagLossRetiresScopedChecks(t *testing.T) {
	appOnly := sel("", map[string][]string{"role": {"app"}})
	cfg := &config.Config{
		TagRules: []config.TagRule{runsRule("java")},
		Discovery: config.Discovery{Rules: []config.DiscoveryRule{
			{Action: "watch", Kind: "java", Identity: config.StringList{"billing*"}, On: appOnly},
			{Action: "ignore", Kind: "java"},
		}},
		AgentChecks: []config.AgentCheck{{Name: "port", Kind: "tcp", Target: "127.0.0.1:8080",
			Severity: "critical", On: appOnly}},
	}
	o1 := Compute(cfg, AgentInput{ID: "a", DisplayHost: "h",
		Inventory: []agentproto.InventoryItem{inv("java", "billing-svc.jar")}}, nil)
	require.Equal(t, "app", o1.Tags["role"])
	require.Contains(t, names(o1), "h:java:billing-svc.jar")
	require.Contains(t, names(o1), AgentCheckName("h", "port"))

	// The java process is down: the raw inventory no longer has it, so the
	// tag goes and the checks it scoped retire (Judgment call c).
	o2 := Compute(cfg, AgentInput{ID: "a", DisplayHost: "h", Inventory: []agentproto.InventoryItem{},
		Previous: map[string]string{"java|billing-svc.jar": "h:java:billing-svc.jar"}}, nil)
	require.NotContains(t, o2.Tags, "role")
	require.NotContains(t, names(o2), "h:java:billing-svc.jar")
	require.NotContains(t, names(o2), AgentCheckName("h", "port"))
}

func TestComputeCertWarnDays(t *testing.T) {
	cfg := &config.Config{
		Defaults: config.Defaults{
			SettingsPatch: config.SettingsPatch{CertWarnDays: new(7)},
			Overrides: []config.Override{{Match: config.Match{Type: config.StringList{"agent-http"}},
				SettingsPatch: config.SettingsPatch{CertWarnDays: new(30)}}},
		},
		Discovery: config.Discovery{Rules: []config.DiscoveryRule{
			{Action: "watch", Kind: "pm2", HealthURL: "https://127.0.0.1:3000/health"},
		}},
		AgentChecks: []config.AgentCheck{
			{Name: "web", Kind: "http", Target: "https://x/", On: sel("", nil)},
			{Name: "port", Kind: "tcp", Target: "x:1", On: sel("", nil)},
			{Name: "ng", Kind: "systemd", Target: "nginx.service", HealthURL: "https://127.0.0.1/h", On: sel("", nil)},
			{Name: "ng2", Kind: "systemd", Target: "cron.service", On: sel("", nil)},
		},
	}
	o := Compute(cfg, AgentInput{ID: "a", DisplayHost: "h", Inventory: []agentproto.InventoryItem{
		inv("pm2", "web"), inv("java", "x.jar"),
	}}, nil)
	web := find(t, o, "h:web")
	require.Equal(t, 30, web.Spec.CertWarnDays)
	require.Equal(t, 30, web.Settings.CertWarnDays)
	for name, want := range map[string]int{"h:port": 0, "h:ng": 7, "h:ng2": 0, "h:pm2:web": 7, "h:java:x.jar": 0} {
		require.Equal(t, want, find(t, o, name).Spec.CertWarnDays, name)
	}
	require.Equal(t, 7, find(t, o, "h:ng").Settings.CertWarnDays)
}

// hostInv are the three host resource items a 0.6 agent reports.
func hostInv() []agentproto.InventoryItem {
	var out []agentproto.InventoryItem
	for _, k := range agentproto.HostKinds {
		out = append(out, agentproto.InventoryItem{Kind: k, Identity: k, Display: k, State: "measured",
			Description: "host"})
	}
	return out
}

func hostSpecOf(warn, crit, window, pressure int) *agentproto.HostSpec {
	return &agentproto.HostSpec{WarnPct: warn, CritPct: crit, WindowS: window, PressureWarnPct: pressure}
}

func TestComputeHostWatchedByDefault(t *testing.T) {
	o := Compute(&config.Config{}, AgentInput{ID: "a1", DisplayHost: "app-01",
		Inventory: append(hostInv(), inv("pm2", "worker"))}, nil)
	require.Equal(t, []string{"app-01:agent", "app-01:cpu", "app-01:io", "app-01:memory", "app-01:pm2:worker"}, names(o))
	c := find(t, o, "app-01:cpu")
	require.Equal(t, "cpu", c.Check.Type)
	require.Equal(t, "critical", c.Check.Severity)
	require.Equal(t, "discovered", c.Source)
	require.Equal(t, "cpu", c.Kind)
	require.Equal(t, "cpu", c.Identity)
	require.Equal(t, agentproto.CheckSpec{Name: "app-01:cpu", Kind: "cpu", Target: "cpu", IntervalMS: 60000,
		TimeoutMS: 10000, Host: hostSpecOf(90, 95, 300, 40)}, c.Spec)
	require.Equal(t, 2, c.Settings.FailThreshold)
	require.Equal(t, 2, c.Settings.RecoveryThreshold)
	mem := find(t, o, "app-01:memory")
	require.Equal(t, "critical", mem.Check.Severity)
	require.Equal(t, hostSpecOf(90, 95, 300, 40), mem.Spec.Host)
	io := find(t, o, "app-01:io")
	require.Equal(t, "critical", io.Check.Severity)
	require.Equal(t, hostSpecOf(90, 95, 300, 40), io.Spec.Host)
	require.Nil(t, find(t, o, "app-01:pm2:worker").Spec.Host)
	require.Equal(t, WhyDefault, o.Why["cpu|cpu"].Reason)
	require.Equal(t, "watch", o.Why["cpu|cpu"].Action)
}

func TestComputeHostIgnoreRule(t *testing.T) {
	cfg := &config.Config{Discovery: config.Discovery{Rules: []config.DiscoveryRule{
		{Name: "build-boxes-no-cpu", Action: "ignore", Kind: "cpu", On: sel("build-*", nil)},
	}}}
	o := Compute(cfg, AgentInput{ID: "a1", DisplayHost: "build-7", Inventory: hostInv()}, nil)
	require.NotContains(t, names(o), "build-7:cpu")
	require.Contains(t, names(o), "build-7:memory")
	require.Contains(t, names(o), "build-7:io")
	require.Contains(t, o.Ignored, WaitingItem{Kind: "cpu", Identity: "cpu", Display: "cpu", State: "measured",
		Description: "host"})
	o = Compute(cfg, AgentInput{ID: "a2", DisplayHost: "app-01", Inventory: hostInv()}, nil)
	require.Contains(t, names(o), "app-01:cpu")
}

func TestComputeHostThresholdPrecedence(t *testing.T) {
	cfg := &config.Config{Discovery: config.Discovery{
		Memory: &config.HostPatch{WarnPct: new(80), Window: &config.Duration{Duration: 10 * time.Minute}},
		Rules: []config.DiscoveryRule{{Name: "db-memory", Action: "watch", Kind: "memory",
			On: sel("", map[string][]string{"postgres": {"yes"}}), Memory: &config.HostPatch{CritPct: new(92)}}},
	}}
	o := Compute(cfg, AgentInput{ID: "a1", DisplayHost: "db-01", StaticTags: map[string]string{"postgres": "yes"},
		Inventory: hostInv()}, nil)
	require.Equal(t, hostSpecOf(80, 92, 600, 40), find(t, o, "db-01:memory").Spec.Host)
	require.Equal(t, hostSpecOf(90, 95, 300, 40), find(t, o, "db-01:cpu").Spec.Host, "other kinds keep theirs")
	o = Compute(cfg, AgentInput{ID: "a2", DisplayHost: "app-01", Inventory: hostInv()}, nil)
	require.Equal(t, hostSpecOf(80, 95, 600, 40), find(t, o, "app-01:memory").Spec.Host)
}

func TestComputeHostSeverity(t *testing.T) {
	cfg := &config.Config{Discovery: config.Discovery{
		Severity: map[string]string{"cpu": "warning"},
		Rules:    []config.DiscoveryRule{{Name: "quiet-mem", Action: "watch", Kind: "memory", Severity: "info"}},
	}}
	o := Compute(cfg, AgentInput{ID: "a1", DisplayHost: "app-01", Inventory: hostInv()}, nil)
	require.Equal(t, "warning", find(t, o, "app-01:cpu").Check.Severity, "discovery.severity overrides the default")
	require.Equal(t, "info", find(t, o, "app-01:memory").Check.Severity)
	require.Equal(t, "critical", find(t, o, "app-01:io").Check.Severity, "the built-in default")
}

func TestComputeHostAgentCheck(t *testing.T) {
	cfg := &config.Config{
		Discovery: config.Discovery{Memory: &config.HostPatch{WarnPct: new(80)}},
		AgentChecks: []config.AgentCheck{{Name: "db-mem-tight", Kind: "memory", Severity: "critical",
			On: sel("app-*", nil), Memory: &config.HostPatch{Window: &config.Duration{Duration: time.Minute}}}},
	}
	for _, items := range [][]agentproto.InventoryItem{hostInv(), nil} {
		o := Compute(cfg, AgentInput{ID: "a1", DisplayHost: "app-01", Inventory: items}, nil)
		c := find(t, o, "app-01:db-mem-tight")
		require.Equal(t, "agent_check", c.Source)
		require.Equal(t, "memory", c.Kind)
		require.Equal(t, "memory", c.Identity)
		require.Equal(t, "memory", c.Check.Type)
		require.Equal(t, "memory", c.Spec.Kind)
		require.Equal(t, "memory", c.Spec.Target)
		require.Equal(t, hostSpecOf(80, 95, 60, 40), c.Spec.Host)
		require.Equal(t, 60000, c.Spec.IntervalMS)
		require.NotContains(t, names(o), "app-01:memory", "covered by the agent check")
		if items != nil {
			require.Contains(t, names(o), "app-01:cpu")
			require.Contains(t, names(o), "app-01:io")
		}
	}
}

func TestComputeHostNameTaken(t *testing.T) {
	cfg := &config.Config{AgentChecks: []config.AgentCheck{{Name: "cpu", Kind: "systemd", Target: "cpu.service",
		On: sel("app-*", nil)}}}
	o := Compute(cfg, AgentInput{ID: "a1", DisplayHost: "app-01", Inventory: hostInv()}, nil)
	require.Equal(t, "systemd", find(t, o, "app-01:cpu").Check.Type)
	c := find(t, o, "app-01:cpu-2")
	require.Equal(t, "cpu", c.Check.Type)
	require.Equal(t, "app-01:cpu-2", c.Spec.Name)
}

func TestComputeHostRuleNeverCopiesHealthURL(t *testing.T) {
	cfg := &config.Config{Discovery: config.Discovery{Rules: []config.DiscoveryRule{{Name: "all", Action: "watch",
		Kind: "cpu", HealthURL: "http://localhost/health", Expect: &config.Expect{MaxMS: 100}}}}}
	o := Compute(cfg, AgentInput{ID: "a1", DisplayHost: "app-01", Inventory: hostInv()}, nil)
	c := find(t, o, "app-01:cpu")
	require.Empty(t, c.Spec.HealthURL)
	require.Nil(t, c.Spec.Expect)
	require.Zero(t, c.Spec.CertWarnDays)
	require.NotNil(t, c.Spec.Host)
}

func TestHostDefaultsMatchProtocol(t *testing.T) {
	for _, k := range agentproto.HostKinds {
		require.Equal(t, agentproto.DefaultHostSpec(k), *hostSpec(config.DefaultHosts[k]), k)
	}
}

func maxMSConfig(d config.Defaults) *config.Config {
	return &config.Config{
		Defaults: d,
		Discovery: config.Discovery{Rules: []config.DiscoveryRule{
			{Action: "watch", Kind: "pm2", HealthURL: "http://127.0.0.1:3000/health"},
			{Action: "watch", Kind: "java"},
		}},
		AgentChecks: []config.AgentCheck{
			{Name: "web", Kind: "http", Target: "https://x/", On: sel("", nil)},
			{Name: "web2", Kind: "http", Target: "https://x/", On: sel("", nil),
				Expect: &config.Expect{Status: config.StatusSet{{Lo: 200, Hi: 200}}, MaxMS: 300}},
			{Name: "port", Kind: "tcp", Target: "x:1", On: sel("", nil)},
			{Name: "ng", Kind: "systemd", Target: "nginx.service", HealthURL: "http://localhost/h", On: sel("", nil)},
			{Name: "ng2", Kind: "systemd", Target: "nginx2.service", Expect: &config.Expect{MaxMS: 500}, On: sel("", nil)},
			{Name: "d", Kind: "disk", Target: "/var", On: sel("", nil)},
		},
	}
}

var maxMSInput = AgentInput{ID: "a", DisplayHost: "h", Inventory: []agentproto.InventoryItem{
	inv("pm2", "web"), inv("java", "x.jar"),
}}

func TestComputeMaxMS(t *testing.T) {
	cfg := maxMSConfig(config.Defaults{SettingsPatch: config.SettingsPatch{MaxMS: new(5000)},
		ByType: map[string]config.SettingsPatch{"agent-http": {MaxMS: new(16000)}}})
	o := Compute(cfg, maxMSInput, nil)

	web := find(t, o, "h:web")
	require.Equal(t, &agentproto.Expect{MaxMS: 16000}, web.Spec.Expect)
	require.Equal(t, 16000, web.Settings.MaxMS)

	web2 := find(t, o, "h:web2")
	require.Equal(t, &agentproto.Expect{Status: []string{"200"}, MaxMS: 300}, web2.Spec.Expect)
	require.Equal(t, 300, web2.Settings.MaxMS)

	for _, n := range []string{"h:port", "h:ng", "h:pm2:web"} {
		d := find(t, o, n)
		require.NotNil(t, d.Spec.Expect, n)
		require.Equal(t, 5000, d.Spec.Expect.MaxMS, n)
		require.Equal(t, 5000, d.Settings.MaxMS, n)
	}

	ng2 := find(t, o, "h:ng2")
	require.Equal(t, &agentproto.Expect{MaxMS: 500}, ng2.Spec.Expect)
	require.Equal(t, 0, ng2.Settings.MaxMS, "nothing applies max_ms on a process check without a health URL")

	for _, n := range []string{"h:d", "h:java:x.jar"} {
		d := find(t, o, n)
		require.Nil(t, d.Spec.Expect, n)
		require.Equal(t, 0, d.Settings.MaxMS, n)
	}
}

func TestComputeWithoutMaxMSUnchanged(t *testing.T) {
	o := Compute(maxMSConfig(config.Defaults{}), maxMSInput, nil)
	for _, n := range []string{"h:web", "h:port", "h:ng", "h:pm2:web"} {
		require.Nil(t, find(t, o, n).Spec.Expect, n)
	}
	require.Equal(t, &agentproto.Expect{Status: []string{"200"}, MaxMS: 300}, find(t, o, "h:web2").Spec.Expect)
	require.Equal(t, &agentproto.Expect{MaxMS: 500}, find(t, o, "h:ng2").Spec.Expect)
}

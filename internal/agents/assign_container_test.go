package agents

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/kinds"
)

// imgItem is ctrItem with an image.
func imgItem(identity, image, watch string, policies ...string) agentproto.InventoryItem {
	it := ctrItem(identity, watch, policies...)
	it.Container.Image = image
	return it
}

// TestContainerVerdictOrder: a decision beats a discovery rule, which beats
// the uptight.watch label, which beats the restart-policy default.
func TestContainerVerdictOrder(t *testing.T) {
	cfg := &config.Config{Discovery: config.Discovery{Rules: []config.DiscoveryRule{
		{Name: "ignore-sidecars", Action: "ignore", Kind: "container", Image: config.StringList{"oauth2-proxy/*", "datadog/agent"}},
		{Name: "shop", Action: "watch", Kind: "container", Identity: config.StringList{"shop/*"}, Severity: "warning"},
	}}}
	in := AgentInput{ID: "a1", DisplayHost: "app-01", Inventory: []agentproto.InventoryItem{
		// rule (image) beats label true and the default
		imgItem("auth/proxy", "quay.io/oauth2-proxy/oauth2-proxy:v7.6.0", "true", agentproto.RestartAlways),
		// rule (identity) beats label false
		imgItem("shop/web", "nginx:1.25", "false", agentproto.RestartNo),
		// decision beats the rule
		imgItem("shop/cron", "busybox", "", agentproto.RestartAlways),
		// label beats the default
		imgItem("tools/adminer", "adminer", "true", agentproto.RestartNo),
		imgItem("tools/redis", "redis:7", "false", agentproto.RestartAlways),
		// the default
		imgItem("tools/db", "postgres:16", "", agentproto.RestartUnlessStopped),
		imgItem("ci/runner", "docker.io/library/alpine", "", agentproto.RestartOnFailure),
		// the image rule matches from any registry
		imgItem("mon/dd", "public.ecr.aws/datadog/agent:7", "", agentproto.RestartAlways),
	}}
	decisions := []Decision{{AgentID: "a1", Kind: "container", Identity: "shop/cron", Action: "ignore"}}
	o := Compute(cfg, in, decisions)

	for key, want := range map[string]Why{
		"container|auth/proxy":    {Action: "ignore", Reason: WhyRule, RuleName: "ignore-sidecars"},
		"container|mon/dd":        {Action: "ignore", Reason: WhyRule, RuleName: "ignore-sidecars"},
		"container|shop/web":      {Action: "watch", Reason: WhyRule, RuleName: "shop"},
		"container|tools/adminer": {Action: "watch", Reason: WhyDefault, Note: "label uptight.watch=true", Chosen: true},
		"container|tools/redis":   {Action: "ignore", Reason: WhyDefault, Note: "label uptight.watch=false", Chosen: true},
		"container|tools/db":      {Action: "watch", Reason: WhyDefault, Note: "restart policy always or unless-stopped"},
		"container|ci/runner":     {Action: "waiting", Reason: WhyDefault, Note: "no restart policy keeps it running"},
	} {
		require.Equal(t, want, o.Why[key], key)
	}
	cron := o.Why["container|shop/cron"]
	require.Equal(t, "ignore", cron.Action)
	require.Equal(t, WhyDecision, cron.Reason)

	web := checkDef(t, o, "app-01:container:shop-web")
	require.Equal(t, "warning", web.Check.Severity, "the watch rule's severity")
	require.Equal(t, check.StatusDown, web.Spec.Container.RemovedLevel, "a rule chose the watch")
	require.Equal(t, check.StatusDown, checkDef(t, o, "app-01:container:tools-adminer").Spec.Container.RemovedLevel)
	require.Equal(t, check.StatusWarning, checkDef(t, o, "app-01:container:tools-db").Spec.Container.RemovedLevel)
	require.Equal(t, int((time.Minute).Milliseconds()), checkDef(t, o, "app-01:container:tools-db").Spec.IntervalMS)
	require.Equal(t, []string{"app-01:agent", "app-01:container:shop-web", "app-01:container:tools-adminer",
		"app-01:container:tools-db"}, names(o))

	// Every container item is kept for the inventory page, whatever its
	// verdict.
	require.Len(t, o.Items["container"], len(in.Inventory))
	require.Equal(t, "auth/proxy", o.Items["container"][0].Identity)
	require.Equal(t, "quay.io/oauth2-proxy/oauth2-proxy:v7.6.0", o.Items["container"][0].Container.Image)
	require.Nil(t, o.Items["pm2"])
}

// TestContainerImageRuleOnlyContainers: an image rule never selects an
// item of another kind, nor a container without an image.
func TestContainerImageRuleOnlyContainers(t *testing.T) {
	cfg := &config.Config{Discovery: config.Discovery{Rules: []config.DiscoveryRule{
		{Name: "all", Action: "ignore", Image: config.StringList{"*"}},
	}}}
	noImage := ctrItem("shop/x", "", agentproto.RestartAlways)
	noImage.Container.Image = ""
	o := Compute(cfg, AgentInput{ID: "a1", DisplayHost: "app-01", Inventory: []agentproto.InventoryItem{
		inv("pm2", "api"), noImage, imgItem("shop/y", "nginx", "", agentproto.RestartAlways),
	}}, nil)
	require.Equal(t, "watch", o.Why["pm2|api"].Action)
	require.Equal(t, "watch", o.Why["container|shop/x"].Action)
	require.Equal(t, WhyRule, o.Why["container|shop/y"].Reason)
	require.Equal(t, "ignore", o.Why["container|shop/y"].Action)
}

// TestContainerRemovedKeepsRuleChoice: a container an image rule watched
// keeps a down removed level once it is gone: its last image still
// selects it.
func TestContainerRemovedKeepsRuleChoice(t *testing.T) {
	cfg := &config.Config{Discovery: config.Discovery{Rules: []config.DiscoveryRule{
		{Name: "nginx", Action: "watch", Kind: "container", Image: config.StringList{"nginx"}},
	}}}
	in := AgentInput{ID: "a1", DisplayHost: "app-01", Inventory: []agentproto.InventoryItem{
		imgItem("shop/web", "nginx:1", "", agentproto.RestartNo),
	}}
	o := Compute(cfg, in, nil)
	require.Equal(t, check.StatusDown, checkDef(t, o, "app-01:container:shop-web").Spec.Container.RemovedLevel)
	in.Previous, in.PrevChecks = prevFrom(o)
	in.Inventory = nil
	o = Compute(cfg, in, nil)
	require.Equal(t, WhyRule, o.Why["container|shop/web"].Reason)
	require.Equal(t, "nginx", o.Why["container|shop/web"].RuleName)
	require.True(t, o.Why["container|shop/web"].Missing)
	require.Equal(t, check.StatusDown, checkDef(t, o, "app-01:container:shop-web").Spec.Container.RemovedLevel)
	require.Empty(t, o.Items["container"], "a missing item is no inventory item")
}

// TestDockerServiceCoverYieldsToRules: docker.service and
// containerd.service default to ignored beside the Docker runtime item, but
// a discovery rule still watches them.
func TestDockerServiceCoverYieldsToRules(t *testing.T) {
	inv := []agentproto.InventoryItem{
		{Kind: agentproto.ContainerRuntimeKind, Identity: agentproto.RuntimeDocker,
			Container: &agentproto.ContainerItem{Runtime: "docker", Version: "29.5.2", APIVersion: "1.54"}},
		{Kind: "systemd", Identity: "docker.service"},
		{Kind: "systemd", Identity: "containerd.service"},
	}
	o := Compute(&config.Config{}, AgentInput{ID: "a1", DisplayHost: "app-01", Inventory: inv}, nil)
	require.Equal(t, Why{Action: "ignore", Reason: WhyDefault, Note: "covered by app-01:docker-daemon"},
		o.Why["systemd|containerd.service"])
	rt := checkDef(t, o, "app-01:docker-daemon")
	require.Equal(t, "container-runtime", rt.Check.Type)
	require.Equal(t, "critical", rt.Check.Severity)
	require.Equal(t, "docker", rt.Spec.Target)
	require.Len(t, o.Items["container-runtime"], 1)

	cfg := &config.Config{Discovery: config.Discovery{Rules: []config.DiscoveryRule{
		{Name: "units", Action: "watch", Kind: "systemd", Identity: config.StringList{"docker.service"}},
	}}}
	o = Compute(cfg, AgentInput{ID: "a1", DisplayHost: "app-01", Inventory: inv}, nil)
	require.Equal(t, WhyRule, o.Why["systemd|docker.service"].Reason)
	checkDef(t, o, "app-01:systemd:docker.service")
	require.Equal(t, "ignore", o.Why["systemd|containerd.service"].Action)
}

// TestContainerVersionGate: an agent older than kinds.ContainersSince gets
// no container or container-runtime check, discovered or agent check, and
// its Output keeps no container items.
func TestContainerVersionGate(t *testing.T) {
	cfg := &config.Config{AgentChecks: []config.AgentCheck{
		{Name: "billing-api", Kind: "container", Target: "billing/api", On: sel("", nil)},
	}}
	m := &Manager{now: time.Now}
	a := factTestAgent()
	a.DisplayHost = "app-01"
	a.Inventory = []agentproto.InventoryItem{
		{Kind: agentproto.ContainerRuntimeKind, Identity: agentproto.RuntimeDocker},
		ctrItem("shop/web", "", agentproto.RestartAlways),
		inv("pm2", "api"),
	}
	for version, want := range map[string]bool{"0.9.2": false, "0.10.0": true, "1.0.0": true, "dev": true} {
		a.Version = version
		out := m.compute(cfg, a, nil, nil)
		has := false
		for _, c := range out.Checks {
			if c.Kind == "container" || c.Kind == "container-runtime" {
				has = true
			}
		}
		require.Equal(t, want, has, version)
		kinds := map[string]int{}
		for _, s := range out.Assignment.Checks {
			kinds[s.Kind]++
		}
		if want {
			require.Equal(t, map[string]int{"pm2": 1, "container": 2, "container-runtime": 1}, kinds, version)
		} else {
			require.Equal(t, map[string]int{"pm2": 1}, kinds, version)
		}
		require.Equal(t, want, out.Items["container"] != nil, version)
		_, ok := out.Why["container|shop/web"]
		require.Equal(t, want, ok, version)
		require.Equal(t, out.Assignment.ComputeVersion(), out.Assignment.Version, version)
		if want {
			require.Nil(t, out.Gated, version)
		} else {
			require.Equal(t, map[string]string{"container": "0.10.0", "container-runtime": "0.10.0"}, out.Gated, version)
		}
	}
}

// TestGatedKindsLogged: an agent the version gate stops from running a
// kind is logged once, when that changes, not on every push.
func TestGatedKindsLogged(t *testing.T) {
	logs := captureLogs(t)
	m, _, _ := newTestManager(t)
	gated := Output{Version: "0.9.2", Gated: map[string]string{"container": "0.10.0"}}
	m.setOutput("a1", gated)
	m.setOutput("a1", gated)
	require.Equal(t, 1, strings.Count(logs.String(), "agent too old for some kinds"))
	require.Contains(t, logs.String(), "needs=\"container ≥ 0.10.0\"")
	m.setOutput("a1", Output{Version: "0.10.0"})
	m.setOutput("a1", gated)
	require.Equal(t, 2, strings.Count(logs.String(), "agent too old for some kinds"))
}

func TestSanitizeContainerItem(t *testing.T) {
	long := strings.Repeat("x", 300)
	reps := make([]agentproto.ContainerReplica, 40)
	for i := range reps {
		reps[i] = agentproto.ContainerReplica{Name: long, RestartPolicy: "sometimes"}
	}
	reps[0].RestartPolicy = agentproto.RestartAlways
	c := &agentproto.ContainerItem{Runtime: "docker", Image: "user:secret@registry.example.com/team/app:1",
		Project: long, Service: "web", Watch: "yes", Replicas: reps, Version: "29", Socket: "/run/docker.sock"}
	it := agentproto.InventoryItem{Kind: "container", Identity: "team/app", Container: c}
	require.Empty(t, sanitizeContainerItem(&it))
	got := it.Container
	require.NotSame(t, c, got)
	require.Equal(t, "registry.example.com/team/app:1", got.Image, "userinfo is stripped")
	require.Len(t, got.Project, agentproto.MaxContainerField)
	require.Empty(t, got.Watch)
	require.Len(t, got.Replicas, agentproto.MaxContainerReplicas)
	require.Equal(t, agentproto.RestartAlways, got.Replicas[0].RestartPolicy)
	require.Empty(t, got.Replicas[1].RestartPolicy)
	require.Len(t, got.Replicas[1].Name, agentproto.MaxContainerField)
	require.Empty(t, got.Version+got.Socket, "runtime fields are cleared on a container item")
	require.Len(t, c.Replicas, 40, "the input is not modified")
	require.Equal(t, long, c.Replicas[1].Name)

	rt := agentproto.InventoryItem{Kind: "container-runtime", Identity: "docker", Container: &agentproto.ContainerItem{
		Runtime: "docker", Version: "29.5.2", APIVersion: "1.54", Socket: "/var/run/docker.sock", Image: "x", Replicas: reps}}
	require.Empty(t, sanitizeContainerItem(&rt))
	require.Equal(t, &agentproto.ContainerItem{Runtime: "docker", Version: "29.5.2", APIVersion: "1.54",
		Socket: "/var/run/docker.sock"}, rt.Container)

	bare := agentproto.InventoryItem{Kind: "container", Identity: "x"}
	require.Empty(t, sanitizeContainerItem(&bare))
	require.Nil(t, bare.Container)
}

func TestTruncateItemsClearsContainerOnOtherKinds(t *testing.T) {
	c := &agentproto.ContainerItem{Runtime: "docker"}
	out := truncateItems([]agentproto.InventoryItem{
		{Kind: "pm2", Identity: "api", Container: c},
		{Kind: "container", Identity: "shop/web", Container: c},
		{Kind: "container-runtime", Identity: "docker", Container: c},
	})
	require.Nil(t, out[0].Container)
	require.Same(t, c, out[1].Container)
	require.Same(t, c, out[2].Container)
}

func TestSanitizeContainerInfo(t *testing.T) {
	require.Nil(t, sanitizeContainerInfo("container", nil))
	require.Nil(t, sanitizeContainerInfo("container", &check.ContainerInfo{Kind: "container-runtime"}),
		"an info of another kind is dropped")
	exit, big, neg := 137, 250, -1
	started := time.Now()
	ci := &check.ContainerInfo{Kind: "container", Runtime: "docker", Image: "u:p@reg.io/a/b:1",
		HealthOutput: strings.Repeat("h", 500), Health: "sick", Running: 5, Total: 3, Runs: -2, RunsWindowS: 1e6,
		CPUPct: &big, MemPct: &neg, MemOfHost: true, Version: "29",
		Replicas: []check.ContainerReplicaInfo{{Name: "a", ID: strings.Repeat("f", 64), State: "exited",
			Health: "unhealthy", ExitCode: &exit, OOMKilled: true, RestartCount: -3, StartedAt: &started}}}
	got := sanitizeContainerInfo("container", ci)
	require.Equal(t, "reg.io/a/b:1", got.Image)
	require.Len(t, got.HealthOutput, maxHealthOutput)
	require.Empty(t, got.Health)
	require.Equal(t, 3, got.Running, "running never exceeds total")
	require.Equal(t, 0, got.Runs)
	require.Equal(t, maxRunsWindowS, got.RunsWindowS)
	require.Nil(t, got.CPUPct)
	require.Nil(t, got.MemPct)
	require.False(t, got.MemOfHost)
	require.Empty(t, got.Version)
	require.Len(t, got.Replicas[0].ID, 12)
	require.Equal(t, 0, got.Replicas[0].RestartCount)
	require.Equal(t, "unhealthy", got.Replicas[0].Health)
	require.NotSame(t, ci.Replicas[0].ExitCode, got.Replicas[0].ExitCode)
	require.Equal(t, 137, *got.Replicas[0].ExitCode)

	rt := sanitizeContainerInfo("container-runtime", &check.ContainerInfo{Kind: "container-runtime",
		Runtime: "docker", Version: "29.5.2", APIVersion: "1.54", Socket: "/var/run/docker.sock", Image: "x", Running: 3})
	require.Equal(t, &check.ContainerInfo{Kind: "container-runtime", Runtime: "docker", Version: "29.5.2",
		APIVersion: "1.54", Socket: "/var/run/docker.sock"}, rt)
}

func TestSanitizeBuiltinCounts(t *testing.T) {
	require.Nil(t, sanitizeBuiltinCounts(nil))
	require.Nil(t, sanitizeBuiltinCounts(map[string]int{"container:ci": 0, "a b": 3, "": 1, "x\x00": 2}))
	in := map[string]int{"container:kubernetes": 12, "container:auto-remove": 3, strings.Repeat("k", 65): 1,
		"container:swarm": 1 << 40}
	for i := range 40 {
		in["z:"+string(rune('a'+i))] = 1
	}
	got := sanitizeBuiltinCounts(in)
	require.Len(t, got, agentproto.MaxBuiltinCounts)
	require.Equal(t, 12, got["container:kubernetes"])
	require.Equal(t, 3, got["container:auto-remove"])
	require.Equal(t, 1<<31-1, got["container:swarm"])
	require.NotContains(t, got, strings.Repeat("k", 65))
}

// TestPushContainers: a push keeps container items with their payload
// (stored and recomputed from), assigns the watched ones, ingests their
// results' detail sanitised, and records the builtin counts.
func TestPushContainers(t *testing.T) {
	m, st, sink := newTestManager(t)
	ctx := context.Background()
	id := agentTestID(1)
	items := []agentproto.InventoryItem{
		{Kind: "container-runtime", Identity: "docker", Display: "docker", State: "running",
			Container: &agentproto.ContainerItem{Runtime: "docker", Version: "29.5.2", APIVersion: "1.54"}},
		imgItem("shop/web", "nginx:1.25.4", "", agentproto.RestartAlways),
		imgItem("ci/job", "alpine", "", agentproto.RestartNo),
		{Kind: "systemd", Identity: "docker.service", State: "running"},
	}
	key := enrollPush(t, m, id, "app-01", items)
	require.Equal(t, []string{"app-01:agent", "app-01:container:shop-web", "app-01:docker-daemon"}, agentNames(m, id))

	a, err := st.AgentByID(ctx, id)
	require.NoError(t, err)
	require.Equal(t, "nginx:1.25.4", a.Inventory[1].Container.Image, "the payload is stored")
	require.Equal(t, agentproto.RestartAlways, a.Inventory[1].Container.Replicas[0].RestartPolicy)

	// A fresh manager computes the same checks from the stored inventory.
	m2, _ := loadTestManager(t, st, time.Now)
	require.Equal(t, agentNames(m, id), agentNames(m2, id))
	out, ok := m2.Output(id)
	require.True(t, ok)
	require.Len(t, out.Items["container"], 2)
	require.Equal(t, "ignore", out.Why["systemd|docker.service"].Action)

	now := time.Now()
	_, err = m.Push(ctx, key, agentproto.PushRequest{AgentID: id, Hostname: "app-01", Version: "1",
		InventoryHash: agentproto.InventoryHash(items), SentAt: now,
		BuiltinCounts: map[string]int{"container:kubernetes": 4, "container:auto-remove": 2},
		Results: []agentproto.ResultMsg{
			{Check: "app-01:container:shop-web", Status: check.StatusUp, Message: "running 1/1", At: now,
				Container: &check.ContainerInfo{Kind: "container", Runtime: "docker", Running: 1, Total: 1,
					Health: "healthy", Image: "u:p@nginx:1.25.4"}},
			{Check: "app-01:docker-daemon", Status: check.StatusUp, Message: "docker 29.5.2", At: now,
				Container: &check.ContainerInfo{Kind: "container", Running: 1}}, // the wrong kind
		}})
	require.NoError(t, err)
	got := map[string]check.Result{}
	for _, c := range callsOf(sink, "handle") {
		got[c.Name] = c.Result
	}
	require.NotNil(t, got["app-01:container:shop-web"].Container)
	require.Equal(t, "nginx:1.25.4", got["app-01:container:shop-web"].Container.Image)
	require.Equal(t, "healthy", got["app-01:container:shop-web"].Container.Health)
	require.Contains(t, got, "app-01:docker-daemon")
	require.Nil(t, got["app-01:docker-daemon"].Container, "an info of another kind is dropped")
	require.Equal(t, map[string]int{"container:kubernetes": 4, "container:auto-remove": 2}, m.BuiltinCounts(id))

	// A push without counts forgets them.
	_, err = m.Push(ctx, key, agentproto.PushRequest{AgentID: id, Hostname: "app-01", Version: "1",
		InventoryHash: agentproto.InventoryHash(items), SentAt: time.Now()})
	require.NoError(t, err)
	require.Nil(t, m.BuiltinCounts(id))
}

// TestContainerRemovedKeepsImageRuleSeverity: a container a warning image
// rule watched keeps the rule's severity once its containers are gone (it
// never turns critical as it starts reporting removed), and the image it
// was last reported with survives a central restart (StoredSpec).
func TestContainerRemovedKeepsImageRuleSeverity(t *testing.T) {
	cfg := &config.Config{Discovery: config.Discovery{Rules: []config.DiscoveryRule{
		{Name: "shop-img", Action: "watch", Kind: "container", Image: config.StringList{"shop/*"}, Severity: "warning"},
	}}}
	in := AgentInput{ID: "a1", DisplayHost: "app-01", Inventory: []agentproto.InventoryItem{
		imgItem("shop/web", "registry.example.com/shop/web:3", "", agentproto.RestartNo),
	}}
	o := Compute(cfg, in, nil)
	web := checkDef(t, o, "app-01:container:shop-web")
	require.Equal(t, "warning", web.Check.Severity)
	require.Equal(t, "registry.example.com/shop/web:3", web.Image)
	in.Previous, in.PrevChecks = prevFrom(o)
	in.Inventory = nil
	o = Compute(cfg, in, nil)
	web = checkDef(t, o, "app-01:container:shop-web")
	require.Equal(t, "warning", web.Check.Severity, "the rule still decides the missing item")
	require.Equal(t, check.StatusDown, web.Spec.Container.RemovedLevel)
	require.Equal(t, Why{Action: "watch", Reason: WhyRule, RuleName: "shop-img", Missing: true}, o.Why["container|shop/web"])
	require.Equal(t, "registry.example.com/shop/web:3", web.Image, "carried while missing")
}

// TestDockerServiceCoverNeedsWatchedRuntime: docker.service and
// containerd.service are covered only while the runtime item is itself
// watched by a check the agent runs: not when a decision or rule ignores
// it, it is disabled, or the agent is too old for it.
func TestDockerServiceCoverNeedsWatchedRuntime(t *testing.T) {
	runtime := agentproto.InventoryItem{Kind: agentproto.ContainerRuntimeKind, Identity: agentproto.RuntimeDocker,
		State: agentproto.ContainerStateRunning, Container: &agentproto.ContainerItem{Runtime: "docker"}}
	units := []agentproto.InventoryItem{{Kind: "systemd", Identity: "docker.service"},
		{Kind: "systemd", Identity: "containerd.service"}}
	compute := func(cfg *config.Config, rt agentproto.InventoryItem, version string, decs []Decision) Output {
		return Compute(cfg, AgentInput{ID: "a1", DisplayHost: "app-01", Version: version,
			Inventory: append([]agentproto.InventoryItem{rt}, units...)}, decs)
	}
	o := compute(&config.Config{}, runtime, "", nil)
	require.Equal(t, "covered by app-01:docker-daemon", o.Why["systemd|docker.service"].Note)
	checkDef(t, o, "app-01:docker-daemon")

	uncovered := func(t *testing.T, o Output) {
		t.Helper()
		for _, u := range units {
			w := o.Why["systemd|"+u.Identity]
			require.Equal(t, "waiting", w.Action, u.Identity)
			require.Empty(t, w.Note, u.Identity)
		}
		for _, c := range o.Checks {
			require.NotEqual(t, "app-01:docker-daemon", c.Name)
		}
	}
	t.Run("decision", func(t *testing.T) {
		uncovered(t, compute(&config.Config{}, runtime, "", []Decision{{AgentID: "a1", Kind: agentproto.ContainerRuntimeKind,
			Identity: agentproto.RuntimeDocker, Action: "ignore"}}))
	})
	t.Run("rule", func(t *testing.T) {
		cfg := &config.Config{Discovery: config.Discovery{Rules: []config.DiscoveryRule{
			{Name: "no-runtime", Action: "ignore", Kind: agentproto.ContainerRuntimeKind},
		}}}
		uncovered(t, compute(cfg, runtime, "", nil))
	})
	t.Run("disabled", func(t *testing.T) {
		off := runtime
		off.State = agentproto.ContainerStateDisabled
		o := compute(&config.Config{}, off, "", nil)
		uncovered(t, o)
		require.Equal(t, Why{Action: "ignore", Reason: WhyDefault, Note: "containers.enabled: false on this host"},
			o.Why["container-runtime|docker"])
	})
	t.Run("gated", func(t *testing.T) {
		m := &Manager{now: time.Now}
		a := factTestAgent()
		a.DisplayHost, a.Version = "app-01", "0.9.2"
		a.Inventory = append([]agentproto.InventoryItem{runtime}, units...)
		uncovered(t, m.compute(&config.Config{}, a, nil, nil))
	})
}

// TestContainersDisabledRetiresChecks: an agent that reports its runtime
// disabled (containers.enabled: false) gets no container or runtime check:
// the watched ones are retired at once, with a reason that says why,
// instead of each turning into a 'no data' warning.
func TestContainersDisabledRetiresChecks(t *testing.T) {
	runtime := agentproto.InventoryItem{Kind: agentproto.ContainerRuntimeKind, Identity: agentproto.RuntimeDocker,
		State: agentproto.ContainerStateRunning, Container: &agentproto.ContainerItem{Runtime: "docker"}}
	cfg := &config.Config{Discovery: config.Discovery{Rules: []config.DiscoveryRule{
		{Name: "shop", Action: "watch", Kind: "container", Identity: config.StringList{"shop/*"}},
	}}}
	in := AgentInput{ID: "a1", DisplayHost: "app-01", Now: time.Now(), Inventory: []agentproto.InventoryItem{runtime,
		ctrItem("shop/web", "", agentproto.RestartNo), ctrItem("tools/db", "", agentproto.RestartAlways)}}
	o := Compute(cfg, in, nil)
	require.Equal(t, []string{"app-01:agent", "app-01:container:shop-web", "app-01:container:tools-db",
		"app-01:docker-daemon"}, names(o))
	in.Previous, in.PrevChecks = prevFrom(o)
	off := runtime
	off.State = agentproto.ContainerStateDisabled
	in.Inventory = []agentproto.InventoryItem{off}
	o = Compute(cfg, in, nil)
	require.Equal(t, []string{"app-01:agent"}, names(o))
	require.Equal(t, map[string]string{
		"app-01:container:shop-web": kinds.ReasonContainersOff,
		"app-01:container:tools-db": kinds.ReasonContainersOff,
	}, o.Expired)
	require.Equal(t, "ignore", o.Why["container-runtime|docker"].Action)
}

// TestContainerRemovedDefaultRetiresAfterGrace: a default-watched container
// (restart policy) whose containers are gone reports removed for
// kinds.RemovedGrace, then its check is retired, so torn-down review apps
// and CI stacks do not warn for ever; a chosen watch stays.
func TestContainerRemovedDefaultRetiresAfterGrace(t *testing.T) {
	cfg := &config.Config{Discovery: config.Discovery{Rules: []config.DiscoveryRule{
		{Name: "shop", Action: "watch", Kind: "container", Identity: config.StringList{"shop/*"}},
	}}}
	t0 := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	in := AgentInput{ID: "a1", DisplayHost: "ci-01", Now: t0, Inventory: []agentproto.InventoryItem{
		ctrItem("ci-1234/web", "", agentproto.RestartUnlessStopped), ctrItem("shop/web", "", agentproto.RestartNo)}}
	o := Compute(cfg, in, nil)
	require.Equal(t, []string{"ci-01:agent", "ci-01:container:ci-1234-web", "ci-01:container:shop-web"}, names(o))
	in.Previous, in.PrevChecks = prevFrom(o)
	in.Inventory = nil
	o = Compute(cfg, in, nil)
	require.Equal(t, []string{"ci-01:agent", "ci-01:container:ci-1234-web", "ci-01:container:shop-web"}, names(o))
	require.Equal(t, t0, o.Why["container|ci-1234/web"].MissingSince)
	require.True(t, o.Why["container|shop/web"].MissingSince.IsZero(), "a chosen watch is kept")
	require.Nil(t, o.Expired)

	in.MissingSince = map[string]time.Time{"container|ci-1234/web": t0}
	in.Now = t0.Add(kinds.RemovedGrace)
	o = Compute(cfg, in, nil)
	require.Equal(t, []string{"ci-01:agent", "ci-01:container:shop-web"}, names(o))
	require.Equal(t, map[string]string{"ci-01:container:ci-1234-web": ReasonRemoved}, o.Expired)
}

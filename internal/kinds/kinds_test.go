package kinds

import (
	"os"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/check"
)

func TestLists(t *testing.T) {
	require.Equal(t, []string{"pm2", "java", "node", "systemd", "disk", "cpu", "memory", "io", "container", "container-runtime"},
		DiscoveryKinds())
	require.Equal(t, DiscoveryKinds(), DecisionKinds())
	require.Equal(t, []string{"pm2", "java", "node", "systemd", "tcp", "http", "disk", "cpu", "memory", "io", "container"},
		AgentCheckKinds())
	require.Equal(t, []string{"pm2", "java", "node", "systemd", "container", "container-runtime"}, RunsKinds())
	require.Equal(t, []string{"pm2", "java", "node", "systemd"}, RunsGlobKinds())
	require.Equal(t, []string{"pm2", "java", "node", "systemd", "agent-tcp", "agent-http", "disk", "cpu", "memory", "io",
		"container", "container-runtime"}, CheckTypes())
	require.Equal(t, append(CheckTypes(), "agent"), AgentCheckTypes())
	require.Len(t, All(), 12)

	// The lists are copies.
	l := DiscoveryKinds()
	l[0] = "x"
	require.Equal(t, "pm2", DiscoveryKinds()[0])
}

func TestLookup(t *testing.T) {
	k, ok := ByCheckType("agent-tcp")
	require.True(t, ok)
	require.Equal(t, "tcp", k.Name)
	k, ok = Get("tcp")
	require.True(t, ok)
	require.Equal(t, "agent-tcp", k.Type())
	k, ok = ByCheckType("container")
	require.True(t, ok)
	require.Equal(t, "container", k.Name)
	_, ok = Get("agent")
	require.False(t, ok, "the heartbeat is not a kind")
	_, ok = Get("log")
	require.False(t, ok)
	_, ok = ByCheckType("tcp")
	require.False(t, ok, "tcp is a kind; its checks are agent-tcp")

	require.True(t, IsDiscovery("container-runtime"))
	require.False(t, IsAgentCheck("container-runtime"), "the runtime is watched by default, never configured")
	require.True(t, IsAgentCheck("container"))
	require.False(t, IsDiscovery("tcp"))
	require.False(t, IsDiscovery("nope"))
	require.False(t, IsAgentCheck(""))
}

func TestMinAgent(t *testing.T) {
	for _, k := range All() {
		if k.MinAgent != "" {
			_, ok := agentproto.ParseStrictVersion(k.MinAgent)
			require.True(t, ok, k.Name)
		}
	}
	require.Equal(t, "0.6.0", MinAgent("cpu"))
	require.Equal(t, ContainersSince, MinAgent("container"))
	require.Equal(t, ContainersSince, MinAgent("container-runtime"))
	require.Empty(t, MinAgent("pm2"))
	require.Empty(t, MinAgent("probe"), "an unregistered kind has its own gate")
}

func TestDefaults(t *testing.T) {
	for _, k := range []string{"pm2", "cpu", "container", "container-runtime", "nope"} {
		require.Equal(t, "critical", DefaultSeverity(k), k)
	}
	for _, k := range []string{"pm2", "disk", "container", "container-runtime", "nope"} {
		p, grace := MissingPolicy(k)
		require.Equal(t, MissingKeep, p, k)
		require.Zero(t, grace, k)
	}
	c, _ := Get("container")
	require.Equal(t, time.Minute, c.Interval)
	require.Equal(t, 2, c.FailThreshold)
	require.Equal(t, 2, c.RecoveryThreshold)
	require.Equal(t, RunsBare, c.Runs)
	require.False(t, c.HealthURL || c.Expect || c.FixedIdentity)
	r, _ := Get("container-runtime")
	require.Zero(t, r.Interval, "the runtime keeps the agent check built-ins")
}

func ctr(policy, watch string) agentproto.InventoryItem {
	return agentproto.InventoryItem{Kind: "container", Identity: "shop/web", Container: &agentproto.ContainerItem{
		Runtime: "docker", Watch: watch, Replicas: []agentproto.ContainerReplica{{Name: "shop-web-1", RestartPolicy: policy}}}}
}

func TestDefaultVerdict(t *testing.T) {
	require.Equal(t, Verdict{Action: ActionWatch}, DefaultVerdict(agentproto.InventoryItem{Kind: "pm2", Identity: "api"}))
	require.Equal(t, Verdict{Action: ActionWatch}, DefaultVerdict(agentproto.InventoryItem{Kind: "cpu", Identity: "cpu"}))
	require.Equal(t, Verdict{Action: ActionWaiting}, DefaultVerdict(agentproto.InventoryItem{Kind: "systemd", Identity: "x"}))
	require.Equal(t, Verdict{Action: ActionWatch}, DefaultVerdict(agentproto.InventoryItem{Kind: "nope"}))
	require.Equal(t, ActionWatch, DefaultVerdict(agentproto.InventoryItem{Kind: "container-runtime", Identity: "docker"}).Action)

	for _, tc := range []struct {
		name   string
		it     agentproto.InventoryItem
		action string
		chosen bool
	}{
		{"always", ctr(agentproto.RestartAlways, ""), ActionWatch, false},
		{"unless-stopped", ctr(agentproto.RestartUnlessStopped, ""), ActionWatch, false},
		{"on-failure waits", ctr(agentproto.RestartOnFailure, ""), ActionWaiting, false},
		{"no policy waits", ctr(agentproto.RestartNo, ""), ActionWaiting, false},
		{"empty policy waits", ctr("", ""), ActionWaiting, false},
		{"label watch", ctr(agentproto.RestartNo, "true"), ActionWatch, true},
		{"label ignore beats policy", ctr(agentproto.RestartAlways, "false"), ActionIgnore, true},
		{"odd label is no label", ctr(agentproto.RestartAlways, "yes"), ActionWatch, false},
		{"missing item", agentproto.InventoryItem{Kind: "container", Identity: "shop/web"}, ActionWaiting, false},
	} {
		v := DefaultVerdict(tc.it)
		require.Equal(t, tc.action, v.Action, tc.name)
		require.Equal(t, tc.chosen, v.Chosen, tc.name)
		require.NotEmpty(t, v.Note, tc.name)
	}
}

func TestCovered(t *testing.T) {
	pm2 := agentproto.InventoryItem{Kind: "pm2", Identity: "api"}
	require.Empty(t, Covered("app-01", []agentproto.InventoryItem{pm2}))
	require.NotNil(t, Covered("app-01", nil))
	other := agentproto.InventoryItem{Kind: "container-runtime", Identity: "podman"}
	require.Empty(t, Covered("app-01", []agentproto.InventoryItem{other}), "only Docker covers docker.service")
	docker := agentproto.InventoryItem{Kind: "container-runtime", Identity: "docker"}
	require.Equal(t, map[string]string{
		"systemd|docker.service":     "covered by app-01:docker-daemon",
		"systemd|containerd.service": "covered by app-01:docker-daemon",
	}, Covered("app-01", []agentproto.InventoryItem{pm2, docker}))
}

func TestCheckName(t *testing.T) {
	require.Equal(t, "app-01:docker-daemon", CheckName("app-01", "container-runtime", "docker"))
	require.Equal(t, "app-01:podman-daemon", CheckName("app-01", "container-runtime", "podman"))
	require.Empty(t, CheckName("app-01", "container-runtime", "Docker"))
	require.Empty(t, CheckName("app-01", "container-runtime", "a/b"))
	require.Empty(t, CheckName("app-01", "container-runtime", ""))
	require.Empty(t, CheckName("app-01", "container", "shop/web"), "containers take the standard name")
	require.Empty(t, CheckName("app-01", "pm2", "api"))
}

func TestFillSpec(t *testing.T) {
	s := agentproto.CheckSpec{Kind: "container"}
	FillSpec(&s, true)
	require.Equal(t, &agentproto.ContainerSpec{RemovedLevel: check.StatusDown}, s.Container)
	FillSpec(&s, false)
	require.Equal(t, &agentproto.ContainerSpec{RemovedLevel: check.StatusWarning}, s.Container)
	p := agentproto.CheckSpec{Kind: "pm2"}
	FillSpec(&p, true)
	require.Equal(t, agentproto.CheckSpec{Kind: "pm2"}, p)
	r := agentproto.CheckSpec{Kind: "container-runtime"}
	FillSpec(&r, true)
	require.Nil(t, r.Container)
}

func TestItemTags(t *testing.T) {
	tags, auth := ItemTags(ctr(agentproto.RestartAlways, ""))
	require.Nil(t, tags)
	require.False(t, auth)
}

func TestRegisterRefuses(t *testing.T) {
	n := len(All())
	for name, k := range map[string]Kind{
		"no name":            {Discovery: true},
		"pipe":               {Name: "a|b", Discovery: true},
		"duplicate":          {Name: "pm2", Discovery: true},
		"duplicate type":     {Name: "x1", CheckType: "agent-tcp", AgentCheck: true},
		"heartbeat":          {Name: "agent", Discovery: true},
		"heartbeat type":     {Name: "x2", CheckType: "agent", Discovery: true},
		"bad version":        {Name: "x3", Discovery: true, MinAgent: "1.0"},
		"bad missing":        {Name: "x4", Discovery: true, Missing: "drop"},
		"retire no grace":    {Name: "x5", Discovery: true, Missing: MissingRetireAfter},
		"runs not discovery": {Name: "x6", AgentCheck: true, Runs: RunsBare},
		"bad runs":           {Name: "x7", Discovery: true, Runs: 9},
		"nothing":            {Name: "x8"},
	} {
		require.Panics(t, func() { Register(k) }, name)
	}
	require.Len(t, All(), n, "a refused kind is not registered")
}

func TestListJoin(t *testing.T) {
	require.Equal(t, "a, b, c", List([]string{"a", "b", "c"}))
	require.Equal(t, "a, b or c", ListOr([]string{"a", "b", "c"}))
	require.Equal(t, "a and b", ListAnd([]string{"a", "b"}))
	require.Equal(t, "a", ListOr([]string{"a"}))
	require.Empty(t, ListAnd(nil))
}

// TestMinAgentReleased ties every kind's MinAgent to the release being
// built: scripts/build.sh runs the tests with UPTIGHT_RELEASE_VERSION set
// to the Makefile's VERSION, and a kind that needs a newer agent than that
// release fails the build. Otherwise every agent packaged from the tree
// would be gated out of the kind (ContainersSince above VERSION: no
// container check, no container in the inventory). Without the variable
// (go test, a dev build) it is skipped.
func TestMinAgentReleased(t *testing.T) {
	release := os.Getenv("UPTIGHT_RELEASE_VERSION")
	rel, ok := agentproto.ParseStrictVersion(release)
	if !ok {
		t.Skip("UPTIGHT_RELEASE_VERSION is not a release version")
	}
	for _, k := range All() {
		if k.MinAgent == "" {
			continue
		}
		min, _ := agentproto.ParseStrictVersion(k.MinAgent)
		if slices.Compare(min[:], rel[:]) > 0 {
			t.Errorf("kind %s needs agent %s but this release is %s: bump VERSION in the Makefile to %s (or lower the kind's MinAgent)",
				k.Name, k.MinAgent, release, k.MinAgent)
		}
	}
}

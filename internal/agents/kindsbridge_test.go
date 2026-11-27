package agents

import (
	"testing"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
)

// These tests cover the kinds registry's hooks as Compute runs them through
// hooksFor (internal/kinds/container.go), with no registerKind.

func ctrItem(identity, watch string, policies ...string) agentproto.InventoryItem {
	c := &agentproto.ContainerItem{Runtime: agentproto.RuntimeDocker, Image: "nginx:1", Watch: watch}
	for i, p := range policies {
		c.Replicas = append(c.Replicas, agentproto.ContainerReplica{Name: identity + "-" + string(rune('1'+i)), RestartPolicy: p})
	}
	return agentproto.InventoryItem{Kind: agentproto.ContainerKind, Identity: identity, Container: c}
}

func TestRegistryHooksContainerVerdictAndSpec(t *testing.T) {
	in := AgentInput{ID: "a1", DisplayHost: "app-01", Inventory: []agentproto.InventoryItem{
		ctrItem("shop/web", "", agentproto.RestartAlways),
		ctrItem("shop/api", "true", agentproto.RestartNo),
		ctrItem("shop/job", "", agentproto.RestartOnFailure),
		ctrItem("shop/tmp", "false", agentproto.RestartAlways),
		ctrItem("shop/decided", "", agentproto.RestartNo),
		{Kind: agentproto.ContainerKind, Identity: "bare"}, // no payload
	}}
	decisions := []Decision{{AgentID: "a1", Kind: agentproto.ContainerKind, Identity: "shop/decided", Action: "watch"}}
	o := Compute(&config.Config{}, in, decisions)

	web := checkDef(t, o, "app-01:container:shop-web")
	require.Equal(t, &agentproto.ContainerSpec{RemovedLevel: check.StatusWarning}, web.Spec.Container,
		"a default watch goes to warning when removed")
	require.Equal(t, "critical", web.Check.Severity)
	require.Equal(t, "restart policy always or unless-stopped", o.Why["container|shop/web"].Note)
	require.Equal(t, WhyDefault, o.Why["container|shop/web"].Reason)

	api := checkDef(t, o, "app-01:container:shop-api")
	require.Equal(t, check.StatusDown, api.Spec.Container.RemovedLevel, "uptight.watch=true chose the watch")
	require.True(t, o.Why["container|shop/api"].Chosen)

	decided := checkDef(t, o, "app-01:container:shop-decided")
	require.Equal(t, check.StatusDown, decided.Spec.Container.RemovedLevel, "a decision chose the watch")

	require.ElementsMatch(t, []WaitingItem{
		{Kind: agentproto.ContainerKind, Identity: "shop/job"},
		{Kind: agentproto.ContainerKind, Identity: "bare"},
	}, o.Waiting)
	require.Equal(t, []WaitingItem{{Kind: agentproto.ContainerKind, Identity: "shop/tmp"}}, o.Ignored)
}

func TestRegistryHooksRuntimeNameAndCovers(t *testing.T) {
	inv := []agentproto.InventoryItem{
		{Kind: agentproto.ContainerRuntimeKind, Identity: agentproto.RuntimeDocker},
		{Kind: "systemd", Identity: "docker.service"},
		{Kind: "systemd", Identity: "containerd.service"},
		{Kind: "systemd", Identity: "nginx.service"},
	}
	o := Compute(&config.Config{}, AgentInput{ID: "a1", DisplayHost: "app-01", Inventory: inv}, nil)
	checkDef(t, o, "app-01:docker-daemon")
	require.ElementsMatch(t, []WaitingItem{{Kind: "systemd", Identity: "docker.service"},
		{Kind: "systemd", Identity: "containerd.service"}}, o.Ignored)
	require.Equal(t, "covered by app-01:docker-daemon", o.Why["systemd|docker.service"].Note)
	require.Equal(t, []WaitingItem{{Kind: "systemd", Identity: "nginx.service"}}, o.Waiting)

	// a decision still wins over a cover
	o = Compute(&config.Config{}, AgentInput{ID: "a1", DisplayHost: "app-01", Inventory: inv},
		[]Decision{{Kind: "systemd", Identity: "docker.service", Action: "watch"}})
	checkDef(t, o, "app-01:systemd:docker.service")

	// without the runtime item nothing is covered
	o = Compute(&config.Config{}, AgentInput{ID: "a1", DisplayHost: "app-01", Inventory: inv[1:]}, nil)
	require.Empty(t, o.Ignored)
}

func TestRegistryHooksMissingKeepsChoice(t *testing.T) {
	in := AgentInput{ID: "a1", DisplayHost: "app-01", Inventory: []agentproto.InventoryItem{
		ctrItem("shop/web", "", agentproto.RestartAlways),
		ctrItem("shop/api", "true", agentproto.RestartNo),
	}}
	o := Compute(&config.Config{}, in, nil)
	prev, prevChecks := prevFrom(o)

	// both containers are gone: kept, each with the removed level it had
	in.Inventory, in.Previous, in.PrevChecks = nil, prev, prevChecks
	o = Compute(&config.Config{}, in, nil)
	require.Equal(t, WhyKept, o.Why["container|shop/web"].Reason)
	require.Equal(t, check.StatusWarning, checkDef(t, o, "app-01:container:shop-web").Spec.Container.RemovedLevel)
	require.Equal(t, check.StatusDown, checkDef(t, o, "app-01:container:shop-api").Spec.Container.RemovedLevel)

	// and again from the kept checks (a second recompute while missing)
	in.Previous, in.PrevChecks = prevFrom(o)
	o = Compute(&config.Config{}, in, nil)
	require.Equal(t, check.StatusWarning, checkDef(t, o, "app-01:container:shop-web").Spec.Container.RemovedLevel)
	require.Equal(t, check.StatusDown, checkDef(t, o, "app-01:container:shop-api").Spec.Container.RemovedLevel)
}

func TestRegistryHooksAgentCheckSpec(t *testing.T) {
	cfg := &config.Config{AgentChecks: []config.AgentCheck{
		{Name: "shop", Kind: agentproto.ContainerKind, Target: "shop/web", On: sel("", nil)},
	}}
	o := Compute(cfg, AgentInput{ID: "a1", DisplayHost: "app-01"}, nil)
	require.Equal(t, &agentproto.ContainerSpec{RemovedLevel: check.StatusDown}, checkDef(t, o, "app-01:shop").Spec.Container,
		"an agent check is a chosen watch")
}

func TestRegisterKindOverridesRegistryHook(t *testing.T) {
	withKind(t, agentproto.ContainerRuntimeKind, KindHooks{Name: func(host, identity string) string {
		return host + ":rt:" + identity
	}})
	o := Compute(&config.Config{}, AgentInput{ID: "a1", DisplayHost: "app-01", Inventory: []agentproto.InventoryItem{
		{Kind: agentproto.ContainerRuntimeKind, Identity: agentproto.RuntimeDocker},
		ctrItem("shop/web", "", agentproto.RestartAlways),
	}}, nil)
	checkDef(t, o, "app-01:rt:docker")
	h, ok := hooksFor(agentproto.ContainerRuntimeKind)
	require.True(t, ok)
	require.Equal(t, "critical", h.Severity, "unset fields still come from the registry")
	require.True(t, hookedKind(agentproto.ContainerRuntimeKind))
}

func TestContainerItemsKeptOnceRegistered(t *testing.T) {
	// central keeps container items once assign_container.go registers
	// their sanitiser
	require.True(t, hookedKind(agentproto.ContainerKind))
	require.True(t, hookedKind(agentproto.ContainerRuntimeKind))
	items, dropped := sanitizeInventory([]agentproto.InventoryItem{ctrItem("shop/web", "", agentproto.RestartAlways)})
	require.Empty(t, dropped)
	require.Len(t, items, 1)
}

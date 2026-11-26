package agents

import (
	"testing"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/kinds"
)

func TestSupportsHostChecks(t *testing.T) {
	for v, want := range map[string]bool{
		"0.5.2": false, "0.5.99": false, "0.4.0": false,
		"0.6.0": true, "v0.6.1": true, "1.0.0": true, "dev": true, "": true, "0.6.0-rc1": true,
	} {
		require.Equal(t, want, supportsHostChecks(v), v)
	}
	require.Equal(t, "0.6.0", HostSince)
	require.Equal(t, HostSince, kinds.MinAgent("cpu"))
}

func TestKindSupported(t *testing.T) {
	since := kinds.ContainersSince
	for _, k := range []string{agentproto.ContainerKind, agentproto.ContainerRuntimeKind} {
		require.False(t, kindSupported("0.9.2", k), k)
		require.False(t, kindSupported("0.6.0", k), k)
		require.True(t, kindSupported(since, k), k)
		require.True(t, kindSupported("v"+since, k), k)
		require.True(t, kindSupported("99.0.0", k), k)
		require.True(t, kindSupported("dev", k), "a dev build counts as current")
		require.True(t, kindSupported("", k))
		require.Equal(t, since, NeedsAgent("0.9.2", k))
		require.Empty(t, NeedsAgent(since, k))
	}
	for _, k := range []string{"pm2", "java", "node", "systemd", "tcp", "http", "disk", "probe", "nonsense"} {
		require.True(t, kindSupported("0.1.0", k), k)
		require.Empty(t, NeedsAgent("0.1.0", k), k)
	}
	require.Equal(t, "0.6.0", NeedsAgent("0.5.0", "memory"))
}

func TestGateKindsHost(t *testing.T) {
	cfg := &config.Config{Discovery: config.Discovery{Rules: []config.DiscoveryRule{
		{Name: "no-io", Action: "ignore", Kind: "io"}}}}
	o := Compute(cfg, AgentInput{ID: "a1", DisplayHost: "app-01",
		Inventory: append(hostInv(), pm2Item("worker"))}, nil)
	require.Contains(t, o.Why, "cpu|cpu")
	require.NotEmpty(t, o.Ignored)
	w := gateKinds("0.5.2", o)
	require.Equal(t, []string{"app-01:agent", "app-01:pm2:worker"}, names(w))
	require.Len(t, w.Assignment.Checks, 1)
	require.Equal(t, "pm2", w.Assignment.Checks[0].Kind)
	require.NotEqual(t, o.Assignment.Version, w.Assignment.Version)
	require.Equal(t, w.Assignment.ComputeVersion(), w.Assignment.Version)
	require.Empty(t, w.Ignored)
	require.NotContains(t, w.Why, "cpu|cpu")
	require.NotContains(t, w.Why, "memory|memory")
	require.NotContains(t, w.Why, "io|io")
	require.Contains(t, w.Why, "pm2|worker")
	require.Contains(t, o.Why, "cpu|cpu", "the input is not changed")
	require.Len(t, o.Checks, 4)

	require.Equal(t, o, gateKinds("0.6.0", o), "a current agent keeps everything")

	plain := Compute(&config.Config{}, AgentInput{ID: "a1", DisplayHost: "app-01",
		Inventory: []agentproto.InventoryItem{pm2Item("worker")}}, nil)
	require.Equal(t, plain.Assignment.Version, gateKinds("0.5.2", plain).Assignment.Version)
}

func containerItem(identity string) agentproto.InventoryItem {
	return agentproto.InventoryItem{Kind: agentproto.ContainerKind, Identity: identity, Display: identity,
		State: agentproto.ContainerStateRunning, Container: &agentproto.ContainerItem{Runtime: agentproto.RuntimeDocker,
			Image: "nginx:1.25.4", Replicas: []agentproto.ContainerReplica{{Name: "web", RestartPolicy: agentproto.RestartAlways}}}}
}

// TestGateKindsContainer pins that an agent older than kinds.ContainersSince
// is never assigned a container or container-runtime check: not an
// agent_check of kind container its tags select, and not a kept item of an
// agent that was downgraded. Ignored and waiting items of those kinds go
// too, so no page offers to watch what the agent cannot run.
func TestGateKindsContainer(t *testing.T) {
	cfg := &config.Config{
		AgentChecks: []config.AgentCheck{{Name: "billing-api", Kind: agentproto.ContainerKind, Target: "billing/api",
			Severity: "critical", On: config.Selector{Host: []string{"app-*"}}}},
		Discovery: config.Discovery{Rules: []config.DiscoveryRule{
			{Name: "no-sidecar", Action: "ignore", Kind: agentproto.ContainerKind, Identity: []string{"sidecar"}}}},
	}
	runtime := agentproto.InventoryItem{Kind: agentproto.ContainerRuntimeKind, Identity: agentproto.RuntimeDocker,
		Display: "Docker", State: agentproto.ContainerStateRunning, Container: &agentproto.ContainerItem{
			Runtime: agentproto.RuntimeDocker, Version: "29.5.2", APIVersion: "1.54"}}
	in := AgentInput{ID: "a1", DisplayHost: "app-01",
		Inventory: []agentproto.InventoryItem{pm2Item("worker"), runtime, containerItem("shop/web"), containerItem("sidecar")},
		Previous:  map[string]string{"container|shop/old": "app-01:container:shop-old"}}
	o := Compute(cfg, in, nil)
	kindsOf := func(specs []agentproto.CheckSpec) map[string]int {
		out := map[string]int{}
		for _, s := range specs {
			out[s.Kind]++
		}
		return out
	}
	require.Equal(t, 3, kindsOf(o.Assignment.Checks)[agentproto.ContainerKind], "shop/web, the kept shop/old and billing-api")
	require.Equal(t, 1, kindsOf(o.Assignment.Checks)[agentproto.ContainerRuntimeKind])
	require.NotEmpty(t, o.Ignored)

	for _, old := range []string{"0.9.2", "0.6.0", "0.3.0"} {
		w := gateKinds(old, o)
		got := kindsOf(w.Assignment.Checks)
		require.Zero(t, got[agentproto.ContainerKind], old)
		require.Zero(t, got[agentproto.ContainerRuntimeKind], old)
		require.Equal(t, 1, got["pm2"], old)
		require.Equal(t, []string{"app-01:agent", "app-01:pm2:worker"}, names(w), old)
		require.Empty(t, w.Ignored, old)
		require.Empty(t, w.Waiting, old)
		for k := range w.Why {
			require.Equal(t, "pm2|worker", k, old)
		}
		require.Equal(t, w.Assignment.ComputeVersion(), w.Assignment.Version, old)
	}
	require.Equal(t, o, gateKinds(kinds.ContainersSince, o))
	require.Equal(t, o, gateKinds("dev", o))
}

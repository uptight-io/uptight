package agents

import (
	"context"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/config"
	"github.com/brandonmc21/uptight/internal/store"
)

func TestSupportsHostChecks(t *testing.T) {
	for v, want := range map[string]bool{
		"0.5.2": false, "0.5.99": false, "0.4.0": false,
		"0.6.0": true, "v0.6.1": true, "1.0.0": true, "dev": true, "": true, "0.6.0-rc1": true,
	} {
		require.Equal(t, want, supportsHostChecks(v), v)
	}
	require.Equal(t, "0.6.0", HostSince)
}

func TestSanitizeHost(t *testing.T) {
	require.Nil(t, sanitizeHost("cpu", nil))
	require.Nil(t, sanitizeHost("cpu", &check.HostInfo{Kind: "memory"}))
	require.Nil(t, sanitizeHost("pm2", &check.HostInfo{Kind: "pm2"}), "only host kinds carry a measurement")

	in := &check.HostInfo{Kind: "io", Source: strings.Repeat("s", 50), Pct: new(101), PressurePct: new(-1),
		WindowS: -5, CoveredS: 1e9, CPUs: math.NaN(), Device: strings.Repeat("d", 100), HostDevice: true}
	out := sanitizeHost("io", in)
	require.NotNil(t, out)
	require.Len(t, out.Source, 32)
	require.Len(t, out.Device, 64)
	require.Nil(t, out.Pct)
	require.Nil(t, out.PressurePct)
	require.Zero(t, out.WindowS)
	require.Equal(t, 86400, out.CoveredS)
	require.Zero(t, out.CPUs)
	require.True(t, out.HostDevice)
	require.Len(t, in.Device, 100, "the input is not changed")

	for cpus, want := range map[float64]float64{2: 2, 1.5: 1.5, 1e300: 0, -1: 0, math.Inf(1): 0, 65536: 65536} {
		require.Equal(t, want, sanitizeHost("cpu", &check.HostInfo{Kind: "cpu", CPUs: cpus}).CPUs, cpus)
	}
	require.Nil(t, sanitizeHost("memory", &check.HostInfo{Kind: "memory", OOMKills: new(-1)}).OOMKills)
	m := sanitizeHost("memory", &check.HostInfo{Kind: "memory", UsedBytes: 100, TotalBytes: 10})
	require.Zero(t, m.UsedBytes)
	require.Zero(t, m.TotalBytes)
	m = sanitizeHost("memory", &check.HostInfo{Kind: "memory", UsedBytes: math.MaxUint64, TotalBytes: math.MaxUint64 - 1})
	require.Equal(t, uint64(math.MaxUint64), m.UsedBytes, "no overflow near the top")
	m = sanitizeHost("memory", &check.HostInfo{Kind: "memory", UsedBytes: 9, TotalBytes: 10})
	require.Equal(t, uint64(9), m.UsedBytes)
	require.Equal(t, uint64(10), m.TotalBytes)

	keep := &check.HostInfo{Kind: "memory", Source: "host", Pct: new(91), PressurePct: new(3), OOMKills: new(2),
		WindowS: 300, CoveredS: 300}
	got := sanitizeHost("memory", keep)
	require.Equal(t, *keep, *got)
	*got.Pct, *got.PressurePct, *got.OOMKills = 1, 1, 1
	require.Equal(t, 91, *keep.Pct, "the copy owns its pointers")
	require.Equal(t, 3, *keep.PressurePct)
	require.Equal(t, 2, *keep.OOMKills)
	for _, p := range []int{0, 100} {
		require.Equal(t, p, *sanitizeHost("cpu", &check.HostInfo{Kind: "cpu", Pct: new(p), PressurePct: new(p)}).Pct)
	}
}

func TestHasHostKindItem(t *testing.T) {
	require.False(t, hasHostKindItem(nil))
	require.False(t, hasHostKindItem([]agentproto.InventoryItem{pm2Item("worker")}))
	require.True(t, hasHostKindItem(append([]agentproto.InventoryItem{pm2Item("worker")}, hostInv()[2])))
}

func TestWithoutHostChecks(t *testing.T) {
	cfg := &config.Config{Discovery: config.Discovery{Rules: []config.DiscoveryRule{
		{Name: "no-io", Action: "ignore", Kind: "io"}}}}
	o := Compute(cfg, AgentInput{ID: "a1", DisplayHost: "app-01",
		Inventory: append(hostInv(), pm2Item("worker"))}, nil)
	require.Contains(t, o.Why, "cpu|cpu")
	require.NotEmpty(t, o.Ignored)
	w := withoutHostChecks(o)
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

	plain := Compute(&config.Config{}, AgentInput{ID: "a1", DisplayHost: "app-01",
		Inventory: []agentproto.InventoryItem{pm2Item("worker")}}, nil)
	require.Equal(t, plain.Assignment.Version, withoutHostChecks(plain).Assignment.Version)
}

func TestAskHost(t *testing.T) {
	m := factTestManager()
	clk := newFakeClock()
	m.now = clk.Now
	require.True(t, m.askHost("a"))
	require.False(t, m.askHost("a"))
	require.True(t, m.askHost("b"))
	clk.Set(clk.Now().Add(hostAskEvery - time.Second))
	require.False(t, m.askHost("a"), "asked less than hostAskEvery ago")
	clk.Set(clk.Now().Add(time.Second))
	require.True(t, m.askHost("a"), "the previous ask brought no inventory: ask again")
	require.False(t, m.askHost("a"))
	m.markHostAsked("c")
	require.False(t, m.askHost("c"), "this process stored c's inventory")
	m.markHostAsked("a")
	clk.Set(clk.Now().Add(time.Hour))
	require.False(t, m.askHost("a"), "stored after asking: never asked again")
}

func hostAgent(version string) store.Agent {
	return store.Agent{ID: agentTestID(1), DisplayHost: "app-01", TokenName: "default", Version: version,
		Inventory: hostInv()}
}

func outKinds(out Output) (checks, assigned []string) {
	for _, c := range out.Checks {
		checks = append(checks, c.Kind)
	}
	for _, s := range out.Assignment.Checks {
		assigned = append(assigned, s.Kind)
	}
	return checks, assigned
}

func TestComputeHostChecksNeedAgent060(t *testing.T) {
	m := factTestManager()
	cfg := &config.Config{AgentChecks: []config.AgentCheck{{Name: "cpu-busy", Kind: "cpu", On: sel("app-*", nil)}}}
	out := m.compute(cfg, hostAgent("0.5.2"), nil, nil)
	checks, assigned := outKinds(out)
	for _, k := range agentproto.HostKinds {
		require.NotContains(t, checks, k)
		require.NotContains(t, assigned, k)
	}
	require.Equal(t, []string{"app-01:agent"}, names(out))

	out = m.compute(cfg, hostAgent("0.6.0"), nil, nil)
	require.Equal(t, []string{"app-01:agent", "app-01:cpu-busy", "app-01:io", "app-01:memory"}, names(out))
	require.NotContains(t, names(out), "app-01:cpu", "the agent check covers it")
	_, assigned = outKinds(out)
	require.ElementsMatch(t, []string{"cpu", "memory", "io"}, assigned)
}

func TestComputeHostDowngradeRetires(t *testing.T) {
	st := openTestStore(t)
	clk := newFakeClock()
	m, _ := loadTestManager(t, st, clk.Now)
	ctx := context.Background()
	id := agentTestID(1)
	items := append(hostInv(), pm2Item("worker"))
	key := enrollPushVersion(t, m, clk, id, "app-01", "0.6.0", items)
	require.Equal(t, []string{"app-01:agent", "app-01:cpu", "app-01:io", "app-01:memory", "app-01:pm2:worker"},
		agentNames(m, id))
	before, ok := m.Output(id)
	require.True(t, ok)

	resp := pushVersion(t, m, clk, key, id, "app-01", "0.5.2", []agentproto.InventoryItem{pm2Item("worker")})
	require.Equal(t, []string{"app-01:agent", "app-01:pm2:worker"}, agentNames(m, id))
	require.NotEqual(t, before.Assignment.Version, resp.AssignmentVersion)
	out, ok := m.Output(id)
	require.True(t, ok)
	for _, k := range agentproto.HostKinds {
		require.NotContains(t, out.Why, k+"|"+k)
		var retired bool
		require.NoError(t, st.Pool().QueryRow(ctx, `SELECT retired_at IS NOT NULL FROM checks WHERE name = $1`,
			"app-01:"+k).Scan(&retired))
		require.True(t, retired, k)
	}
}

func TestPushRequestsInventoryAfterOldCentral(t *testing.T) {
	st := openTestStore(t)
	clk := newFakeClock()
	ctx := context.Background()
	full := append(hostInv(), pm2Item("worker"))
	old := []agentproto.InventoryItem{pm2Item("worker")}
	for i, version := range []string{"0.6.0", "0.5.2"} {
		id := agentTestID(i + 1)
		host := []string{"app-01", "app-02"}[i]
		m0, _ := loadTestManager(t, st, clk.Now)
		key := enrollPushVersion(t, m0, clk, id, host, version, old)
		// What a 0.5.2 central leaves: the hash of what the agent sent, the
		// inventory without the host items.
		require.NoError(t, st.SetInventory(ctx, id, old, agentproto.InventoryHash(full)))
		// The upgraded central: a new process.
		m, _ := loadTestManager(t, st, clk.Now)
		push := func(items []agentproto.InventoryItem) agentproto.PushResponse {
			resp, err := m.Push(ctx, key, agentproto.PushRequest{AgentID: id, Hostname: host, Version: version,
				InventoryHash: agentproto.InventoryHash(full), Inventory: items, SentAt: clk.Now()})
			require.NoError(t, err)
			return resp
		}
		if version == "0.5.2" {
			require.False(t, push(nil).NeedInventory, "an old agent is never asked")
			require.False(t, push(nil).NeedInventory)
			continue
		}
		require.True(t, push(nil).NeedInventory)
		require.False(t, push(nil).NeedInventory, "not asked again at once")
		// The first NeedInventory response was lost: the agent keeps
		// sending only its hash, and is asked again after hostAskEvery.
		clk.Set(clk.Now().Add(hostAskEvery))
		require.True(t, push(nil).NeedInventory, "asked again after a lost response")
		require.False(t, push(nil).NeedInventory)
		push(full)
		require.Contains(t, agentNames(m, id), "app-01:cpu")
		require.False(t, push(nil).NeedInventory)
		clk.Set(clk.Now().Add(hostAskEvery))
		require.False(t, push(nil).NeedInventory, "stored: never asked again")
	}

	// An agent whose stored hash matches its stored items lost nothing:
	// never asked, even without host items (none were readable on its box).
	m1, _ := loadTestManager(t, st, clk.Now)
	id4 := agentTestID(4)
	key4 := enrollPushVersion(t, m1, clk, id4, "app-04", "0.6.0", old)
	m2, _ := loadTestManager(t, st, clk.Now)
	resp4, err := m2.Push(ctx, key4, agentproto.PushRequest{AgentID: id4, Hostname: "app-04", Version: "0.6.0",
		InventoryHash: agentproto.InventoryHash(old), SentAt: clk.Now()})
	require.NoError(t, err)
	require.False(t, resp4.NeedInventory)

	// An agent whose inventory this process stored is never asked, even
	// when central dropped other items from it.
	m, _ := loadTestManager(t, st, clk.Now)
	id := agentTestID(3)
	bad := append([]agentproto.InventoryItem{{Kind: "bogus", Identity: "x"}}, old...)
	key := enrollPushVersion(t, m, clk, id, "app-03", "0.6.0", bad)
	resp, err := m.Push(ctx, key, agentproto.PushRequest{AgentID: id, Hostname: "app-03", Version: "0.6.0",
		InventoryHash: agentproto.InventoryHash(bad), SentAt: clk.Now()})
	require.NoError(t, err)
	require.False(t, resp.NeedInventory)
}

func TestSanitizeInventoryHost(t *testing.T) {
	kept, dropped := sanitizeInventory([]agentproto.InventoryItem{
		{Kind: "cpu", Identity: "cpu"}, {Kind: "cpu", Identity: "x"}, {Kind: "memory", Identity: "memory"},
		{Kind: "io", Identity: "io"},
	})
	require.Equal(t, []agentproto.InventoryItem{{Kind: "cpu", Identity: "cpu"}, {Kind: "memory", Identity: "memory"},
		{Kind: "io", Identity: "io"}}, kept)
	require.Equal(t, []string{`cpu item "x": invalid identity`}, dropped)
}

func TestPushIngestsHostDetail(t *testing.T) {
	m, _, sink := newTestManager(t)
	ctx := context.Background()
	id := agentTestID(1)
	items := append(hostInv(), pm2Item("api"))
	key := enrollPush(t, m, id, "app-01", items)
	require.Contains(t, agentNames(m, id), "app-01:memory")

	now := time.Now()
	_, err := m.Push(ctx, key, agentproto.PushRequest{AgentID: id, Hostname: "app-01", Version: "1",
		InventoryHash: agentproto.InventoryHash(items), SentAt: now,
		Results: []agentproto.ResultMsg{
			{Check: "app-01:memory", Status: check.StatusWarning, Message: "memory 91% used", At: now,
				Host: &check.HostInfo{Kind: "memory", Pct: new(91), Device: strings.Repeat("d", 100)}},
			{Check: "app-01:pm2:api", Status: check.StatusUp, Message: "online", At: now,
				Host: &check.HostInfo{Kind: "pm2", Pct: new(1)}},
			{Check: "app-01:cpu", Status: check.StatusUp, Message: "cpu 1% busy", At: now,
				Host: &check.HostInfo{Kind: "memory", Pct: new(1)}},
		}})
	require.NoError(t, err)
	seen := map[string]bool{}
	for _, c := range callsOf(sink, "handle") {
		switch c.Name {
		case "app-01:memory":
			require.NotNil(t, c.Result.Host)
			require.Equal(t, 91, *c.Result.Host.Pct)
			require.Len(t, c.Result.Host.Device, 64)
		case "app-01:pm2:api", "app-01:cpu":
			require.Nil(t, c.Result.Host, c.Name)
		default:
			continue
		}
		seen[c.Name] = true
	}
	require.Len(t, seen, 3)
}

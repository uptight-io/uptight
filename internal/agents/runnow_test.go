package agents

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/config"
)

func pm2Item(name string) agentproto.InventoryItem {
	return agentproto.InventoryItem{Kind: "pm2", Identity: name, Display: name, State: "online"}
}

// enrollPushVersion is enrollPush with the agent reporting version and
// sending clk's time. It returns the agent key.
func enrollPushVersion(t *testing.T, m *Manager, clk *fakeClock, id, host, version string,
	items []agentproto.InventoryItem) string {
	t.Helper()
	ctx := context.Background()
	resp, err := m.Enroll(ctx, agentproto.EnrollRequest{Token: managerTestToken, AgentID: id, Hostname: host,
		Version: version})
	require.NoError(t, err)
	pushVersion(t, m, clk, resp.AgentKey, id, host, version, items)
	return resp.AgentKey
}

// pushVersion pushes items as agent id at clk's time and returns the response.
func pushVersion(t *testing.T, m *Manager, clk *fakeClock, key, id, host, version string,
	items []agentproto.InventoryItem) agentproto.PushResponse {
	t.Helper()
	resp, err := m.Push(context.Background(), key, agentproto.PushRequest{AgentID: id, Hostname: host,
		Version: version, InventoryHash: agentproto.InventoryHash(items), Inventory: items, SentAt: clk.Now()})
	require.NoError(t, err)
	return resp
}

// hasRunNow reports whether m holds a run-now queue for agent id.
func hasRunNow(m *Manager, id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.runNow[id]
	return ok
}

func TestSupportsRunNow(t *testing.T) {
	for v, want := range map[string]bool{
		"0.3.8": true, "0.3.10": true, "0.4.0": true, "1": true, "1.0.0": true, "v0.3.8": true,
		"0.3.8-rc1": true, "dev": true, "": true,
		"0.3.7": false, "0.3.7-rc1": false, "0.2.9": false, "v0.3": false,
	} {
		require.Equal(t, want, supportsRunNow(v), v)
	}
}

func TestRunNowQueueDedupAndDeliverOnce(t *testing.T) {
	st := openTestStore(t)
	clk := newFakeClock()
	m, _ := loadTestManager(t, st, clk.Now)
	ctx := context.Background()
	id := agentTestID(1)
	items := []agentproto.InventoryItem{pm2Item("worker")}
	key := enrollPushVersion(t, m, clk, id, "h1", "1", items)

	for range 2 {
		tk, err := m.QueueRunNow(ctx, "h1:pm2:worker")
		require.NoError(t, err)
		require.Equal(t, RunNowTicket{Host: "h1", AgentID: id, QueuedAt: clk.Now(),
			ExpectedWithin: 30*time.Second + 10*time.Second, Since: "0.3.8"}, tk)
	}
	resp := pushVersion(t, m, clk, key, id, "h1", "1", items)
	require.Equal(t, []string{"h1:pm2:worker"}, resp.RunNow)
	resp = pushVersion(t, m, clk, key, id, "h1", "1", items)
	require.Nil(t, resp.RunNow)
}

func TestRunNowQueueExpires(t *testing.T) {
	st := openTestStore(t)
	clk := newFakeClock()
	m, _ := loadTestManager(t, st, clk.Now)
	ctx := context.Background()
	id := agentTestID(1)
	items := []agentproto.InventoryItem{pm2Item("worker")}
	key := enrollPushVersion(t, m, clk, id, "h1", "1", items)
	t0 := clk.Now()
	queue := func(name string) {
		t.Helper()
		_, err := m.QueueRunNow(ctx, name)
		require.NoError(t, err)
	}

	queue("h1:pm2:worker")
	require.Equal(t, []string{"h1:pm2:worker"}, m.takeRunNow(id, t0.Add(119*time.Second)))

	queue("h1:pm2:worker")
	require.Nil(t, m.takeRunNow(id, t0.Add(120*time.Second)), "expired at exactly 2 minutes")
	require.False(t, hasRunNow(m, id))

	// Queuing again refreshes the expiry.
	queue("h1:pm2:worker")
	clk.Advance(30 * time.Second)
	pushVersion(t, m, clk, key, id, "h1", "1", items)
	queue("h1:pm2:worker")
	require.Equal(t, []string{"h1:pm2:worker"}, m.takeRunNow(id, t0.Add(140*time.Second)))

	// Expired requests are pruned when another one is queued.
	queue("h1:pm2:worker")
	clk.Advance(121 * time.Second)
	id2 := agentTestID(2)
	enrollPushVersion(t, m, clk, id2, "h2", "1", items)
	queue("h2:pm2:worker")
	require.False(t, hasRunNow(m, id))
	require.True(t, hasRunNow(m, id2))
}

func TestRunNowQueuePerAgent(t *testing.T) {
	st := openTestStore(t)
	clk := newFakeClock()
	m, _ := loadTestManager(t, st, clk.Now)
	ctx := context.Background()
	id1, id2 := agentTestID(1), agentTestID(2)
	items := []agentproto.InventoryItem{pm2Item("worker")}
	key1 := enrollPushVersion(t, m, clk, id1, "h1", "1", items)
	key2 := enrollPushVersion(t, m, clk, id2, "h2", "1", items)

	_, err := m.QueueRunNow(ctx, "h1:pm2:worker")
	require.NoError(t, err)
	require.Nil(t, pushVersion(t, m, clk, key2, id2, "h2", "1", items).RunNow)
	require.Equal(t, []string{"h1:pm2:worker"}, pushVersion(t, m, clk, key1, id1, "h1", "1", items).RunNow)
}

func TestRunNowRefusals(t *testing.T) {
	ctx := context.Background()
	items := []agentproto.InventoryItem{pm2Item("worker")}
	for _, tc := range []struct {
		name, check, version string
		setup                func(t *testing.T, m *Manager, clk *fakeClock, id string)
		msg                  string
	}{
		{name: "heartbeat", check: "h1:agent", version: "1",
			msg: "the heartbeat check is updated by every push from agent h1; there is nothing to run"},
		{name: "unknown", check: "h1:pm2:nope", version: "1", msg: NoLiveAgentMsg},
		{name: "old agent", check: "h1:pm2:worker", version: "0.3.7",
			msg: "agent h1 runs 0.3.7; Run now needs 0.3.8 or newer"},
		{name: "silent", check: "h1:pm2:worker", version: "1",
			setup: func(_ *testing.T, _ *Manager, clk *fakeClock, _ string) { clk.Advance(46 * time.Second) },
			msg:   "agent h1 is silent (last seen 46s ago); it cannot run checks now"},
		{name: "revoked", check: "h1:pm2:worker", version: "1",
			setup: func(t *testing.T, m *Manager, clk *fakeClock, id string) {
				// At store level only: the Registry still has the check.
				require.NoError(t, m.st.RevokeAgent(ctx, id, clk.Now()))
			},
			msg: "agent h1 is revoked; it cannot run checks now"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := openTestStore(t)
			clk := newFakeClock()
			m, _ := loadTestManager(t, st, clk.Now)
			id := agentTestID(1)
			enrollPushVersion(t, m, clk, id, "h1", tc.version, items)
			if tc.setup != nil {
				tc.setup(t, m, clk, id)
			}
			_, err := m.QueueRunNow(ctx, tc.check)
			var re *RunNowError
			require.True(t, errors.As(err, &re), "%v", err)
			require.Equal(t, tc.msg, re.Msg)
			require.False(t, hasRunNow(m, id))
		})
	}

	t.Run("not ready", func(t *testing.T) {
		m := NewManager(openTestStore(t), nil, config.AgentsConfig{}, &fakeSink{}, time.Now)
		_, err := m.QueueRunNow(ctx, "h1:pm2:worker")
		require.ErrorIs(t, err, ErrNotReady)
	})
}

func TestRevokeDropsRunNowQueue(t *testing.T) {
	st := openTestStore(t)
	clk := newFakeClock()
	m, _ := loadTestManager(t, st, clk.Now)
	ctx := context.Background()
	id1, id2 := agentTestID(1), agentTestID(2)
	items := []agentproto.InventoryItem{pm2Item("worker")}
	enrollPushVersion(t, m, clk, id1, "h1", "1", items)
	enrollPushVersion(t, m, clk, id2, "h2", "1", items)

	_, err := m.QueueRunNow(ctx, "h1:pm2:worker")
	require.NoError(t, err)
	_, err = m.QueueRunNow(ctx, "h2:pm2:worker")
	require.NoError(t, err)
	require.True(t, hasRunNow(m, id1))
	require.True(t, hasRunNow(m, id2))

	require.NoError(t, m.Revoke(ctx, id1))
	require.False(t, hasRunNow(m, id1))
	require.NoError(t, m.Retire(ctx, id2))
	require.False(t, hasRunNow(m, id2))
}

func TestDropRunNow(t *testing.T) {
	st := openTestStore(t)
	clk := newFakeClock()
	m, _ := loadTestManager(t, st, clk.Now)
	ctx := context.Background()
	id := agentTestID(1)
	items := []agentproto.InventoryItem{pm2Item("worker")}
	key := enrollPushVersion(t, m, clk, id, "h1", "1", items)

	_, err := m.QueueRunNow(ctx, "h1:pm2:worker")
	require.NoError(t, err)
	require.True(t, hasRunNow(m, id))
	m.DropRunNow()
	require.False(t, hasRunNow(m, id))
	require.Nil(t, pushVersion(t, m, clk, key, id, "h1", "1", items).RunNow, "a dropped request is not delivered")
}

func TestRunNowHostTypes(t *testing.T) {
	for _, typ := range []string{"pm2", "java", "node", "systemd", "disk", "agent-tcp", "agent-http",
		"cpu", "memory", "io"} {
		require.Contains(t, RunNowTypes, typ)
	}
	st := openTestStore(t)
	clk := newFakeClock()
	m, _ := loadTestManager(t, st, clk.Now)
	ctx := context.Background()
	id := agentTestID(1)
	key := enrollPushVersion(t, m, clk, id, "h1", "1", hostInv())
	for _, k := range agentproto.HostKinds {
		_, err := m.QueueRunNow(ctx, "h1:"+k)
		require.NoError(t, err, k)
	}
	resp := pushVersion(t, m, clk, key, id, "h1", "1", hostInv())
	require.Equal(t, []string{"h1:cpu", "h1:io", "h1:memory"}, resp.RunNow)
}

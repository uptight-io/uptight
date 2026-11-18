package agents

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/store"
)

// fakeClock is a settable clock.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{t: time.Now().Truncate(time.Second)} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
}

func agentTestID(n int) string { return fmt.Sprintf("%032x", n) }

// addAgent stores an enrolled agent, last seen at seen when non-nil.
func addAgent(t *testing.T, st *store.Store, id, host string, seen *time.Time) {
	t.Helper()
	ctx := context.Background()
	_, err := st.EnrollAgent(ctx, store.Agent{ID: id, Hostname: host, KeyHash: "hash-" + id, Version: "1",
		TokenName: "default", EnrolledAt: time.Now().Add(-time.Hour)})
	require.NoError(t, err)
	if seen != nil {
		require.NoError(t, st.TouchAgent(ctx, id, *seen, "1", host, nil))
	}
}

func callsOf(sink *fakeSink, op string) []sinkCall {
	var out []sinkCall
	for _, c := range sink.Calls() {
		if c.Op == op {
			out = append(out, c)
		}
	}
	return out
}

func TestSweepGraceAfterStart(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock()
	st := openTestStore(t)
	id := agentTestID(1)
	seen := clk.Now().Add(-10 * time.Minute)
	addAgent(t, st, id, "web1", &seen)

	m, sink := loadTestManager(t, st, clk.Now)
	load := clk.Now()

	clk.Set(load.Add(30 * time.Second))
	m.Sweep(ctx)
	require.Empty(t, callsOf(sink, "handle"), "within the grace period after Load")
	silent, err := m.SilentAgents(ctx)
	require.NoError(t, err)
	require.Equal(t, map[string]bool{id: false}, silent)

	clk.Set(load.Add(60 * time.Second))
	m.Sweep(ctx)
	calls := callsOf(sink, "handle")
	require.Len(t, calls, 1)
	require.Equal(t, "web1:agent", calls[0].Name)
	require.Equal(t, check.StatusDown, calls[0].Result.Status)
	require.Equal(t, "agent silent for 11m", calls[0].Result.Message)
	require.Equal(t, load.Add(60*time.Second), calls[0].Result.At)
	silent, err = m.SilentAgents(ctx)
	require.NoError(t, err)
	require.Equal(t, map[string]bool{id: true}, silent)
}

func TestSweepSkipsNeverSeenAndRevoked(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock()
	st := openTestStore(t)
	never, revoked := agentTestID(1), agentTestID(2)
	addAgent(t, st, never, "web1", nil)
	seen := clk.Now().Add(-10 * time.Minute)
	addAgent(t, st, revoked, "web2", &seen)
	require.NoError(t, st.RevokeAgent(ctx, revoked, clk.Now()))

	m, sink := loadTestManager(t, st, clk.Now)
	clk.Set(clk.Now().Add(10 * time.Minute))
	m.Sweep(ctx)
	require.Empty(t, callsOf(sink, "handle"))
	require.Empty(t, callsOf(sink, "resolve"))

	silent, err := m.SilentAgents(ctx)
	require.NoError(t, err)
	require.Equal(t, map[string]bool{never: true, revoked: true}, silent, "the silence rule holds for every agent")
}

func TestRevokeResolvesHeartbeat(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock()
	st := openTestStore(t)
	id := agentTestID(1)
	seen := clk.Now()
	addAgent(t, st, id, "web1", &seen)
	m, sink := loadTestManager(t, st, clk.Now)

	require.NoError(t, m.Revoke(ctx, id))
	calls := callsOf(sink, "resolve")
	require.Len(t, calls, 1)
	require.Equal(t, "web1:agent", calls[0].Name)
	require.Equal(t, "agent revoked", calls[0].Reason)
	a, err := st.AgentByID(ctx, id)
	require.NoError(t, err)
	require.NotNil(t, a.RevokedAt)

	require.ErrorIs(t, m.Revoke(ctx, agentTestID(9)), store.ErrAgentNotFound)
	require.ErrorIs(t, m.ResetKey(ctx, agentTestID(9)), store.ErrAgentNotFound)
	require.NoError(t, m.ResetKey(ctx, id))
	a, err = st.AgentByID(ctx, id)
	require.NoError(t, err)
	require.Nil(t, a.RevokedAt)
	require.Empty(t, a.KeyHash)
}

func TestRevokeResolvesEveryAgentCheck(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	m, sink := loadTestManager(t, st, time.Now)
	id := agentTestID(1)
	enrollPush(t, m, id, "web1", []agentproto.InventoryItem{{Kind: "pm2", Identity: "worker", State: "online"}})

	require.NoError(t, m.Revoke(ctx, id))
	var resolved []string
	for _, c := range callsOf(sink, "resolve") {
		require.Equal(t, "agent revoked", c.Reason, c.Name)
		resolved = append(resolved, c.Name)
	}
	slices.Sort(resolved)
	require.Equal(t, []string{"web1:agent", "web1:pm2:worker"}, resolved)
	require.Empty(t, agentNames(m, id), "a revoked agent has no live checks")

	require.NoError(t, m.RecomputeAll(ctx))
	require.Empty(t, agentNames(m, id), "a recompute does not bring them back")
	fresh, _ := loadTestManager(t, st, time.Now)
	require.Empty(t, agentNames(fresh, id), "nor does a restart")
}

// countingStore counts the Store calls the Manager makes.
type countingStore struct {
	Store
	agentByID, listAgents, summaries, syncs atomic.Int64
}

func (c *countingStore) AgentByID(ctx context.Context, id string) (store.Agent, error) {
	c.agentByID.Add(1)
	return c.Store.AgentByID(ctx, id)
}

func (c *countingStore) ListAgents(ctx context.Context) ([]store.Agent, error) {
	c.listAgents.Add(1)
	return c.Store.ListAgents(ctx)
}

func (c *countingStore) ListAgentSummaries(ctx context.Context) ([]store.Agent, error) {
	c.summaries.Add(1)
	return c.Store.ListAgentSummaries(ctx)
}

func (c *countingStore) SyncAgentChecks(ctx context.Context, id string, rows []store.AgentCheckRow, at time.Time) (store.SyncResult, error) {
	c.syncs.Add(1)
	return c.Store.SyncAgentChecks(ctx, id, rows, at)
}

func (c *countingStore) reset() {
	c.agentByID.Store(0)
	c.listAgents.Store(0)
	c.summaries.Store(0)
	c.syncs.Store(0)
}

func TestSweepReadsOnlySummaries(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock()
	cs := &countingStore{Store: openTestStore(t)}
	for i := range 50 {
		seen := clk.Now()
		addAgent(t, cs.Store.(*store.Store), agentTestID(i+1), fmt.Sprintf("web%d", i), &seen)
	}
	m, sink := loadTestManager(t, cs, clk.Now)

	cs.reset()
	clk.Set(clk.Now().Add(10 * time.Second))
	m.Sweep(ctx)
	require.Zero(t, cs.agentByID.Load(), "no silent agent, no full read")
	require.Zero(t, cs.listAgents.Load())
	require.EqualValues(t, 1, cs.summaries.Load())
	require.Empty(t, callsOf(sink, "handle"))

	cs.reset()
	list, err := m.Agents(ctx)
	require.NoError(t, err)
	require.Len(t, list, 50)
	require.False(t, list[0].Silent)
	require.EqualValues(t, 1, cs.summaries.Load(), "one list call for the agents view")
	require.Zero(t, cs.listAgents.Load())

	cs.reset()
	clk.Set(clk.Now().Add(time.Minute))
	m.Sweep(ctx)
	require.EqualValues(t, 50, cs.agentByID.Load(), "only silence candidates are read in full")
	require.Len(t, callsOf(sink, "handle"), 50)
}

func TestRecomputeAllSkipsUnchangedAgents(t *testing.T) {
	ctx := context.Background()
	cs := &countingStore{Store: openTestStore(t)}
	m, _ := loadTestManager(t, cs, time.Now)
	for i := range 5 {
		enrollPush(t, m, agentTestID(i+1), fmt.Sprintf("web%d", i),
			[]agentproto.InventoryItem{{Kind: "pm2", Identity: "worker", State: "online"}})
	}
	before := m.Registry().Names()

	cs.reset()
	require.NoError(t, m.RecomputeAll(ctx))
	require.Zero(t, cs.syncs.Load(), "an unchanged config syncs nothing")
	require.Zero(t, cs.listAgents.Load())
	require.Equal(t, before, m.Registry().Names())
	require.Len(t, m.Outputs(), 5)
}

func TestHeartbeatStoredOncePerInterval(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock()
	st := openTestStore(t)
	id := agentTestID(1)
	seen := clk.Now().Add(-10 * time.Minute)
	addAgent(t, st, id, "web1", &seen)
	m, sink := loadTestManager(t, st, clk.Now)

	start := clk.Now().Add(time.Minute) // past the grace period
	for i := range 10 {
		clk.Set(start.Add(time.Duration(i) * 5 * time.Second))
		m.Sweep(ctx)
	}
	calls := callsOf(sink, "handle")
	require.Len(t, calls, 2, "a silent agent's down is stored at most once per 30s")
	require.Equal(t, start, calls[0].Result.At)
	require.Equal(t, start.Add(30*time.Second), calls[1].Result.At)
}

func TestPushHeartbeatStoredOnChangeOrInterval(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock()
	m, sink := loadTestManager(t, openTestStore(t), clk.Now)
	id := agentTestID(1)
	resp, err := m.Enroll(ctx, agentproto.EnrollRequest{Token: managerTestToken, AgentID: id, Hostname: "web1", Version: "1"})
	require.NoError(t, err)
	push := func() {
		t.Helper()
		_, err := m.Push(ctx, resp.AgentKey, agentproto.PushRequest{AgentID: id, Hostname: "web1", Version: "1", SentAt: clk.Now()})
		require.NoError(t, err)
	}
	start := clk.Now()
	for i := range 4 { // pushes at 0s, 15s, 30s, 45s
		clk.Set(start.Add(time.Duration(i) * 15 * time.Second))
		push()
	}
	require.Len(t, callsOf(sink, "handle"), 2, "up heartbeats at 0s and 30s")

	clk.Set(start.Add(2 * time.Minute)) // silent
	m.Sweep(ctx)
	clk.Set(start.Add(2*time.Minute + 5*time.Second))
	push()
	calls := callsOf(sink, "handle")
	require.Len(t, calls, 4, "a status change is always stored")
	require.Equal(t, check.StatusDown, calls[2].Result.Status)
	require.Equal(t, check.StatusUp, calls[3].Result.Status)
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

package agents

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/store"
)

// upSupported is the report of an agent that may upgrade itself.
func upSupported() *agentproto.UpgradeReport {
	return &agentproto.UpgradeReport{Auto: true, Supported: true}
}

// upCfg is a settable config of agent_upgrades rings.
type upCfg struct{ p atomic.Pointer[config.Config] }

func newUpCfg(rings ...config.AgentUpgradeRing) *upCfg {
	c := &upCfg{}
	c.set(rings...)
	return c
}

func (c *upCfg) set(rings ...config.AgentUpgradeRing) {
	c.p.Store(&config.Config{AgentUpgrades: rings})
}

func (c *upCfg) get() *config.Config { return c.p.Load() }

// loadUpgradeManager returns a loaded Manager on st reading cfg, with clk's
// clock and central at version central ("" leaves it unset).
func loadUpgradeManager(t *testing.T, st Store, cfg *upCfg, clk *fakeClock, central string) *Manager {
	t.Helper()
	sc := config.AgentsConfig{
		EnrollmentTokens: []config.EnrollmentToken{{Name: "default", Token: managerTestToken}},
		PushInterval:     config.Duration{Duration: 15 * time.Second},
		SilentAfter:      config.Duration{Duration: 45 * time.Second},
		LateResultAge:    config.Duration{Duration: 5 * time.Minute},
	}
	m := NewManager(st, cfg.get, sc, &fakeSink{}, clk.Now)
	require.NoError(t, m.Load(context.Background()))
	if central != "" {
		m.SetCentralVersion(central)
	}
	return m
}

// upEnroll enrolls agent id as host at version and returns its key.
func upEnroll(t *testing.T, m *Manager, id, host, version string) string {
	t.Helper()
	resp, err := m.Enroll(context.Background(), agentproto.EnrollRequest{Token: managerTestToken, AgentID: id,
		Hostname: host, Version: version})
	require.NoError(t, err)
	return resp.AgentKey
}

// upPush pushes as agent id at clk's time with version and the upgrade
// report rep (nil: none).
func upPush(t *testing.T, m *Manager, clk *fakeClock, key, id, host, version string,
	rep *agentproto.UpgradeReport) agentproto.PushResponse {
	t.Helper()
	resp, err := m.Push(context.Background(), key, agentproto.PushRequest{AgentID: id, Hostname: host,
		Version: version, InventoryHash: agentproto.InventoryHash(nil), SentAt: clk.Now(), Upgrade: rep})
	require.NoError(t, err)
	return resp
}

func agentRow(t *testing.T, st Store, id string) store.Agent {
	t.Helper()
	a, err := st.AgentByID(context.Background(), id)
	require.NoError(t, err)
	return a
}

// rolloutOf is m.RolloutOf of every agent.
func rolloutOf(t *testing.T, m *Manager) Rollout {
	t.Helper()
	list, err := m.Agents(context.Background())
	require.NoError(t, err)
	return m.RolloutOf(list)
}

// upgradeCountingStore counts SetUpgradeReport calls.
type upgradeCountingStore struct {
	Store
	reports atomic.Int64
}

func (c *upgradeCountingStore) SetUpgradeReport(ctx context.Context, id string, u store.UpgradeState) error {
	c.reports.Add(1)
	return c.Store.SetUpgradeReport(ctx, id, u)
}

// recHandler records every log record.
type recHandler struct {
	mu   sync.Mutex
	recs []slog.Record
}

func (h *recHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *recHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.recs = append(h.recs, r.Clone())
	return nil
}

func (h *recHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *recHandler) WithGroup(string) slog.Handler      { return h }

// records returns the attributes, as strings, of every record with msg.
func (h *recHandler) records(msg string) []map[string]string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []map[string]string
	for _, r := range h.recs {
		if r.Message != msg {
			continue
		}
		m := map[string]string{}
		r.Attrs(func(a slog.Attr) bool {
			m[a.Key] = a.Value.String()
			return true
		})
		out = append(out, m)
	}
	return out
}

func recordLogs(t *testing.T) *recHandler {
	t.Helper()
	h := &recHandler{}
	prev := slog.Default()
	slog.SetDefault(slog.New(h))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return h
}

func TestSanitizeUpgradeReport(t *testing.T) {
	at := time.Date(2026, 11, 10, 15, 0, 0, 0, time.UTC)
	in := &agentproto.UpgradeReport{Auto: true, Supported: false, Reason: strings.Repeat("r", 300),
		Last: &agentproto.UpgradeOutcome{Version: "0.8.1", State: "failed",
			Error: strings.Repeat("x", 2990) + "€" + strings.Repeat("y", 2007), At: at}}
	out := sanitizeUpgradeReport(in)
	require.Len(t, out.Reason, 256)
	require.Len(t, in.Reason, 300, "the input is not modified")
	require.True(t, out.Auto)
	require.False(t, out.Supported)
	require.NotNil(t, out.Last)
	require.Len(t, out.Last.Error, 2048)
	require.True(t, utf8.ValidString(out.Last.Error))
	require.True(t, strings.HasSuffix(out.Last.Error, "y"))
	require.Equal(t, in.Last.Error[len(in.Last.Error)-2048:], out.Last.Error)
	require.Equal(t, at, out.Last.At)

	// A cut inside a multi-byte rune moves past it.
	out = sanitizeUpgradeReport(&agentproto.UpgradeReport{Last: &agentproto.UpgradeOutcome{Version: "0.8.1",
		State: "failed", Error: "€" + strings.Repeat("y", 2047)}})
	require.Equal(t, strings.Repeat("y", 2047), out.Last.Error)

	// NUL and control characters become U+FFFD.
	out = sanitizeUpgradeReport(&agentproto.UpgradeReport{Reason: "a\x00b",
		Last: &agentproto.UpgradeOutcome{Version: "0.8.1", State: "locked", Error: "E:\x00 lock"}})
	require.Equal(t, "a\uFFFDb", out.Reason)
	require.Equal(t, "E:\uFFFD lock", out.Last.Error)

	for _, last := range []agentproto.UpgradeOutcome{
		{Version: "0.8.1", State: "pwned"},
		{Version: "0.8", State: "failed"},
		{Version: "v0.8.1", State: "ok"},
		{Version: "", State: "ok"},
	} {
		out = sanitizeUpgradeReport(&agentproto.UpgradeReport{Auto: true, Last: &last})
		require.Nil(t, out.Last, "%+v", last)
		require.True(t, out.Auto)
	}
	for _, st := range agentproto.UpgradeStates {
		out = sanitizeUpgradeReport(&agentproto.UpgradeReport{Last: &agentproto.UpgradeOutcome{Version: "1.2.3", State: st}})
		require.NotNil(t, out.Last, st)
	}
	require.NotNil(t, sanitizeUpgradeReport(&agentproto.UpgradeReport{
		Last: &agentproto.UpgradeOutcome{Version: "1.2.3", State: "rolled_back"}}).Last)

	// Only the known methods are kept.
	for method, want := range map[string]string{"apt": "apt", "self": "self", "": "", "curl|sh": "", "SELF": ""} {
		require.Equal(t, want, sanitizeUpgradeReport(&agentproto.UpgradeReport{Method: method}).Method, method)
	}
}

// TestPushStoresUpgradeMethod: a self-updating agent's method is stored,
// shown in the rollout, and a change of method alone is a new report.
func TestPushStoresUpgradeMethod(t *testing.T) {
	st := &upgradeCountingStore{Store: openTestStore(t)}
	clk := newFakeClock()
	m := loadUpgradeManager(t, st, newUpCfg(), clk, "0.8.1")
	id := agentTestID(1)
	key := upEnroll(t, m, id, "mac-01", "0.8.0")
	rep := &agentproto.UpgradeReport{Auto: true, Supported: false, Method: agentproto.UpgradeMethodSelf,
		Reason: "this build has no release key"}
	upPush(t, m, clk, key, id, "mac-01", "0.8.0", rep)
	u := agentRow(t, st, id).Upgrade
	require.Equal(t, "self", u.Method)
	require.EqualValues(t, 1, st.reports.Load())

	clk.Advance(15 * time.Second)
	rep.Supported, rep.Reason = true, ""
	upPush(t, m, clk, key, id, "mac-01", "0.8.0", rep)
	require.True(t, agentRow(t, st, id).Upgrade.Supported)
	require.EqualValues(t, 2, st.reports.Load())

	clk.Advance(15 * time.Second)
	rep.Method = agentproto.UpgradeMethodApt
	upPush(t, m, clk, key, id, "mac-01", "0.8.0", rep)
	require.Equal(t, "apt", agentRow(t, st, id).Upgrade.Method)
	require.EqualValues(t, 3, st.reports.Load(), "a changed method alone is stored")

	list, err := m.Agents(t.Context())
	require.NoError(t, err)
	ro := m.RolloutOf(list)
	require.Equal(t, "apt", ro.Agents[id].Method)
	require.Equal(t, "0.8.1", ro.Agents[id].UpgradeNowVersion, "a supported agent may be upgraded now, whatever its method")
}

// TestPushRollbackAfterNewVersionSeen: central sees the new version once
// (the request is marked Done), then the agent rolls back and reports
// rolled_back from the old version: the manual upgrade shows as failed.
func TestPushRollbackAfterNewVersionSeen(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	clk := newFakeClock()
	m := loadUpgradeManager(t, st, newUpCfg(), clk, "0.10.1")
	id := agentTestID(1)
	key := upEnroll(t, m, id, "mac-01", "0.10.0")
	rep := &agentproto.UpgradeReport{Auto: true, Supported: true, Method: agentproto.UpgradeMethodSelf}
	upPush(t, m, clk, key, id, "mac-01", "0.10.0", rep)
	_, _, err := m.RequestUpgrade(ctx, id)
	require.NoError(t, err)
	require.Equal(t, &agentproto.UpgradeOrder{Version: "0.10.1"}, upPush(t, m, clk, key, id, "mac-01", "0.10.0", rep).Upgrade)

	// The new binary's push reaches central, but its own side fails.
	clk.Advance(time.Minute)
	upPush(t, m, clk, key, id, "mac-01", "0.10.1", rep)
	require.True(t, agentRow(t, st, id).UpgradeRequested.Done)
	require.Equal(t, UpgradeNone, rolloutOf(t, m).Agents[id].State)

	// Ten minutes later it rolls back and reports so.
	clk.Advance(10 * time.Minute)
	rb := *rep
	rb.Last = &agentproto.UpgradeOutcome{Version: "0.10.1", State: "rolled_back", At: clk.Now(),
		Error: "0.10.1 did not reach central within 10m0s; rolled back to 0.10.0"}
	require.Nil(t, upPush(t, m, clk, key, id, "mac-01", "0.10.0", &rb).Upgrade, "not ordered again by itself")
	got := rolloutOf(t, m).Agents[id]
	require.Equal(t, UpgradeFailed, got.State)
	require.Equal(t, "manual upgrade to 0.10.1 failed: rolled_back: 0.10.1 did not reach central within 10m0s; rolled back to 0.10.0", got.Reason)
	require.Equal(t, "rolled_back", got.Last.State)
	require.Equal(t, "0.10.1", got.Last.Version)
}

func TestPushStoresUpgradeReport(t *testing.T) {
	st := &upgradeCountingStore{Store: openTestStore(t)}
	clk := newFakeClock()
	m := loadUpgradeManager(t, st, newUpCfg(), clk, "0.8.1")
	id := agentTestID(1)
	key := upEnroll(t, m, id, "web-01", "0.8.0")
	tA := time.Date(2026, 11, 10, 15, 0, 0, 0, time.UTC)
	rep := &agentproto.UpgradeReport{Auto: true, Supported: true,
		Last: &agentproto.UpgradeOutcome{Version: "0.8.1", State: "failed", Error: "E: boom", At: tA}}

	t1 := clk.Now()
	upPush(t, m, clk, key, id, "web-01", "0.8.0", rep)
	u := agentRow(t, st, id).Upgrade
	require.NotNil(t, u)
	require.True(t, u.LastSeenAt.Equal(t1))
	require.Equal(t, "E: boom", u.Last.Error)
	require.EqualValues(t, 1, st.reports.Load())

	clk.Advance(15 * time.Second)
	upPush(t, m, clk, key, id, "web-01", "0.8.0", rep)
	require.True(t, agentRow(t, st, id).Upgrade.LastSeenAt.Equal(t1), "the same outcome keeps its first sighting")
	require.EqualValues(t, 1, st.reports.Load(), "an unchanged report is not written")

	clk.Advance(15 * time.Second)
	t3 := clk.Now()
	rep.Last.At = tA.Add(time.Hour)
	upPush(t, m, clk, key, id, "web-01", "0.8.0", rep)
	require.True(t, agentRow(t, st, id).Upgrade.LastSeenAt.Equal(t3))
	require.EqualValues(t, 2, st.reports.Load())

	clk.Advance(15 * time.Second)
	rep.Supported, rep.Reason = false, "not installed from the deb"
	upPush(t, m, clk, key, id, "web-01", "0.8.0", rep)
	u = agentRow(t, st, id).Upgrade
	require.False(t, u.Supported)
	require.Equal(t, "not installed from the deb", u.Reason)
	require.True(t, u.LastSeenAt.Equal(t3), "Last did not change")
	require.EqualValues(t, 3, st.reports.Load())

	// No report: the stored one stays.
	upPush(t, m, clk, key, id, "web-01", "0.8.0", nil)
	require.EqualValues(t, 3, st.reports.Load())
	require.NotNil(t, agentRow(t, st, id).Upgrade)
}

func TestPushVersionSince(t *testing.T) {
	st := openTestStore(t)
	clk := newFakeClock()
	m := loadUpgradeManager(t, st, newUpCfg(), clk, "0.8.1")
	id := agentTestID(1)
	key := upEnroll(t, m, id, "web-01", "0.8.0")
	clk.Advance(time.Minute)
	t1 := clk.Now()
	upPush(t, m, clk, key, id, "web-01", "0.8.1", nil)
	require.True(t, agentRow(t, st, id).VersionSince.Equal(t1))
	clk.Advance(time.Minute)
	upPush(t, m, clk, key, id, "web-01", "0.8.1", nil)
	require.True(t, agentRow(t, st, id).VersionSince.Equal(t1))
	clk.Advance(time.Minute)
	t3 := clk.Now()
	upPush(t, m, clk, key, id, "web-01", "0.8.2", nil)
	require.True(t, agentRow(t, st, id).VersionSince.Equal(t3))
}

func TestPushNoOrderForOldAgent(t *testing.T) {
	st := openTestStore(t)
	clk := newFakeClock()
	m := loadUpgradeManager(t, st, newUpCfg(upRing("all", rHostAll, rCanary(0))), clk, "0.8.1")
	for i, v := range []string{"0.7.4", "dev"} {
		id := agentTestID(i + 1)
		host := fmt.Sprintf("web-%02d", i+1)
		key := upEnroll(t, m, id, host, v)
		resp := upPush(t, m, clk, key, id, host, v, upSupported())
		require.Nil(t, resp.Upgrade, v)
		require.Nil(t, agentRow(t, st, id).UpgradeRequested, v)
	}
}

func TestPushNoLockWhenCurrent(t *testing.T) {
	st := &countingStore{Store: openTestStore(t)}
	clk := newFakeClock()
	m := loadUpgradeManager(t, st, newUpCfg(upRing("all", rHostAll)), clk, "0.8.1")
	id := agentTestID(1)
	key := upEnroll(t, m, id, "web-01", "0.8.1")
	st.reset()
	for range 3 {
		require.Nil(t, upPush(t, m, clk, key, id, "web-01", "0.8.1", upSupported()).Upgrade)
		clk.Advance(15 * time.Second)
	}
	require.EqualValues(t, 0, st.summaries.Load())
}

func TestSweepGraceDuringUpgrade(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	clk := newFakeClock()
	sink := &fakeSink{}
	sc := config.AgentsConfig{
		EnrollmentTokens: []config.EnrollmentToken{{Name: "default", Token: managerTestToken}},
		SilentAfter:      config.Duration{Duration: 45 * time.Second},
	}
	m := NewManager(st, newUpCfg().get, sc, sink, clk.Now)
	require.NoError(t, m.Load(ctx))
	m.SetCentralVersion("0.8.1")
	pending, plain := agentTestID(1), agentTestID(2)
	t0 := clk.Now()
	for i, id := range []string{pending, plain} {
		host := fmt.Sprintf("web-%02d", i+1)
		key := upEnroll(t, m, id, host, "0.8.0")
		upPush(t, m, clk, key, id, host, "0.8.0", upSupported())
	}
	require.NoError(t, st.SetUpgradeRequest(ctx, pending, store.UpgradeRequest{Version: "0.8.1", At: t0, Attempt: 1}))
	downs := func(host string) int {
		n := 0
		for _, c := range callsOf(sink, "handle") {
			if c.Name == host+":agent" && c.Result.Status == check.StatusDown {
				n++
			}
		}
		return n
	}

	clk.Set(t0.Add(60 * time.Second))
	m.Sweep(ctx)
	require.Equal(t, 0, downs("web-01"), "silent within the grace while upgrading")
	require.Equal(t, 1, downs("web-02"))

	clk.Set(t0.Add(3 * time.Minute))
	m.Sweep(ctx)
	require.Equal(t, 1, downs("web-01"), "silent past the grace")
}

func TestRequestUpgrade(t *testing.T) {
	ctx := context.Background()
	refused := func(t *testing.T, m *Manager, id, want string) {
		t.Helper()
		_, _, err := m.RequestUpgrade(ctx, id)
		var ue *UpgradeError
		require.ErrorAs(t, err, &ue)
		require.Equal(t, want, ue.Msg)
	}

	t.Run("refusals", func(t *testing.T) {
		st := openTestStore(t)
		clk := newFakeClock()
		cfg := newUpCfg()
		dev := loadUpgradeManager(t, st, cfg, clk, "")
		require.Equal(t, "dev", dev.CentralVersion())
		id := agentTestID(1)
		key := upEnroll(t, dev, id, "web-01", "0.8.0")
		upPush(t, dev, clk, key, id, "web-01", "0.8.0", upSupported())
		refused(t, dev, id, "central is a dev build")

		m := loadUpgradeManager(t, st, cfg, clk, "0.8.1")
		old := agentTestID(2)
		upPush(t, m, clk, upEnroll(t, m, old, "web-02", "0.7.4"), old, "web-02", "0.7.4", nil)
		refused(t, m, old, "agent runs 0.7.4; install 0.8.0 once by hand")

		off := agentTestID(3)
		upPush(t, m, clk, upEnroll(t, m, off, "web-03", "0.8.0"), off, "web-03", "0.8.0",
			&agentproto.UpgradeReport{Auto: false, Supported: true})
		refused(t, m, off, "auto_upgrade is off in the agent's agent.yaml")

		failed := agentTestID(4)
		kf := upEnroll(t, m, failed, "web-04", "0.8.0")
		seen := clk.Now()
		upPush(t, m, clk, kf, failed, "web-04", "0.8.0", &agentproto.UpgradeReport{Auto: true, Supported: true,
			Last: &agentproto.UpgradeOutcome{Version: "0.8.1", State: "failed", Error: "E: boom", At: seen}})
		clk.Advance(30 * time.Minute)
		upPush(t, m, clk, kf, failed, "web-04", "0.8.0", &agentproto.UpgradeReport{Auto: true, Supported: true,
			Last: &agentproto.UpgradeOutcome{Version: "0.8.1", State: "failed", Error: "E: boom", At: seen}})
		refused(t, m, failed, fmt.Sprintf("the agent's last attempt at 0.8.1 failed at %s UTC; try again after %s UTC",
			hhmm(seen), hhmm(seen.Add(time.Hour))))

		cur := agentTestID(5)
		upPush(t, m, clk, upEnroll(t, m, cur, "web-05", "0.8.1"), cur, "web-05", "0.8.1", upSupported())
		refused(t, m, cur, "agent already runs 0.8.1 (central is 0.8.1)")

		_, _, err := m.RequestUpgrade(ctx, agentTestID(99))
		require.ErrorIs(t, err, store.ErrAgentNotFound)
		require.NoError(t, m.Retire(ctx, cur))
		_, _, err = m.RequestUpgrade(ctx, cur)
		require.ErrorIs(t, err, store.ErrAgentNotFound)
	})

	t.Run("success", func(t *testing.T) {
		st := openTestStore(t)
		clk := newFakeClock()
		// The agents have no env tag: they are in no ring.
		m := loadUpgradeManager(t, st, newUpCfg(upRing("qa")), clk, "0.8.1")
		id := agentTestID(1)
		key := upEnroll(t, m, id, "web-01", "0.8.0")
		require.Nil(t, upPush(t, m, clk, key, id, "web-01", "0.8.0", upSupported()).Upgrade)
		now := clk.Now()
		r, silent, err := m.RequestUpgrade(ctx, id)
		require.NoError(t, err)
		require.False(t, silent)
		require.True(t, r.At.Equal(now))
		r.At = time.Time{}
		require.Equal(t, store.UpgradeRequest{Version: "0.8.1", Attempt: 1, Manual: true, Canary: false}, r)
		q := agentRow(t, st, id).UpgradeRequested
		require.NotNil(t, q)
		require.True(t, q.Manual)
		require.Equal(t, &agentproto.UpgradeOrder{Version: "0.8.1"},
			upPush(t, m, clk, key, id, "web-01", "0.8.0", upSupported()).Upgrade)
		refused(t, m, id, fmt.Sprintf("an upgrade to 0.8.1 is already in progress (requested %s UTC)", hhmm(now)))

		quiet := agentTestID(2)
		upPush(t, m, clk, upEnroll(t, m, quiet, "web-02", "0.8.0"), quiet, "web-02", "0.8.0", upSupported())
		clk.Advance(time.Minute)
		_, silent, err = m.RequestUpgrade(ctx, quiet)
		require.NoError(t, err)
		require.True(t, silent)
	})
}

func TestUpgradeErrorIsDistinct(t *testing.T) {
	var err error = &UpgradeError{Msg: "x"}
	require.Equal(t, "x", err.Error())
	require.False(t, errors.Is(err, store.ErrAgentNotFound))
}

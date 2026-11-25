package agents

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/config"
	"github.com/brandonmc21/uptight/internal/store"
	"github.com/brandonmc21/uptight/internal/testutil"
)

// TestMain silences the Manager's logs so test output stays readable.
func TestMain(m *testing.M) {
	slog.SetDefault(slog.New(slog.DiscardHandler))
	os.Exit(m.Run())
}

const managerTestToken = "0123456789abcdef0123456789abcdef"

// sinkCall is one recorded Sink call.
type sinkCall struct {
	Op, Name, Reason string
	Result           check.Result
	Loc              Location
}

// fakeSink records every Sink call.
type fakeSink struct {
	mu    sync.Mutex
	calls []sinkCall
}

func (f *fakeSink) record(c sinkCall) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, c)
}

func (f *fakeSink) HandleResult(_ context.Context, name string, r check.Result) {
	f.record(sinkCall{Op: "handle", Name: name, Result: r})
}

func (f *fakeSink) RecordHistory(_ context.Context, name string, r check.Result) {
	f.record(sinkCall{Op: "history", Name: name, Result: r})
}

func (f *fakeSink) HandleProbeResult(_ context.Context, name string, loc Location, r check.Result) {
	f.record(sinkCall{Op: "probe", Name: name, Loc: loc, Result: r})
}

func (f *fakeSink) RecordProbeHistory(_ context.Context, name string, loc Location, r check.Result) {
	f.record(sinkCall{Op: "probe-history", Name: name, Loc: loc, Result: r})
}

func (f *fakeSink) Resolve(_ context.Context, name, reason string, at time.Time, _ *config.Check) error {
	f.record(sinkCall{Op: "resolve", Name: name, Reason: reason, Result: check.Result{At: at}})
	return nil
}

func (f *fakeSink) Calls() []sinkCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

// openTestStore returns a migrated store on a fresh database.
func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, testutil.NewDB(t))
	require.NoError(t, err)
	t.Cleanup(st.Close)
	require.NoError(t, st.Migrate(ctx))
	return st
}

// loadTestManager returns a loaded Manager on st with an empty config, a
// recording sink and the given clock.
func loadTestManager(t *testing.T, st Store, now func() time.Time) (*Manager, *fakeSink) {
	t.Helper()
	return loadTestManagerCfg(t, st, &config.Config{}, now)
}

// loadTestManagerCfg is loadTestManager with the given config.
func loadTestManagerCfg(t *testing.T, st Store, cfg *config.Config, now func() time.Time) (*Manager, *fakeSink) {
	t.Helper()
	sink := &fakeSink{}
	sc := config.AgentsConfig{
		EnrollmentTokens: []config.EnrollmentToken{{Name: "default", Token: managerTestToken}},
		PushInterval:     config.Duration{Duration: 15 * time.Second},
		SilentAfter:      config.Duration{Duration: 45 * time.Second},
		LateResultAge:    config.Duration{Duration: 5 * time.Minute},
	}
	m := NewManager(st, func() *config.Config { return cfg }, sc, sink, now)
	require.NoError(t, m.Load(context.Background()))
	require.True(t, m.Ready())
	return m, sink
}

func newTestManager(t *testing.T) (*Manager, *store.Store, *fakeSink) {
	t.Helper()
	st := openTestStore(t)
	m, sink := loadTestManager(t, st, time.Now)
	return m, st, sink
}

func TestConcurrentPushesKeepAllAgents(t *testing.T) {
	m, st, sink := newTestManager(t)
	ctx := context.Background()
	const agentCount, pushes = 20, 5

	keys := make([]string, agentCount)
	ids := make([]string, agentCount)
	for i := range agentCount {
		ids[i] = fmt.Sprintf("%032x", i+1)
		resp, err := m.Enroll(ctx, agentproto.EnrollRequest{Token: managerTestToken, AgentID: ids[i],
			Hostname: fmt.Sprintf("h%d", i), Version: "1"})
		require.NoError(t, err)
		keys[i] = resp.AgentKey
	}

	var wg sync.WaitGroup
	errs := make(chan error, agentCount*pushes)
	for i := range agentCount {
		for n := range pushes {
			wg.Go(func() {
				items := []agentproto.InventoryItem{{Kind: "pm2", Identity: fmt.Sprintf("a%d-%d", i, n),
					Display: "app", State: "online"}}
				_, err := m.Push(ctx, keys[i], agentproto.PushRequest{AgentID: ids[i], Hostname: fmt.Sprintf("h%d", i),
					Version: "1", InventoryHash: agentproto.InventoryHash(items), Inventory: items, SentAt: time.Now()})
				errs <- err
			})
		}
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}

	var want []string
	m.mu.Lock()
	for i, id := range ids {
		out, ok := m.outputs[id]
		require.True(t, ok, "agent %d has an output", i)
		for _, d := range out.Checks {
			want = append(want, d.Name)
		}
		// keep-watched: every app pushed by this agent is still assigned.
		require.Len(t, out.Checks, pushes+1, "agent %d", i)
	}
	m.mu.Unlock()
	slices.Sort(want)
	require.Len(t, want, agentCount*(pushes+1))

	reg := m.Registry()
	require.Equal(t, want, reg.Names())
	refs, err := st.AgentCheckIDs(ctx)
	require.NoError(t, err)
	require.Equal(t, want, slices.Sorted(maps.Keys(refs)))
	for name, ref := range refs {
		ci, ok := reg.Get(name)
		require.True(t, ok, name)
		require.Equal(t, ref.ID, ci.ID, name)
		require.Equal(t, ref.AgentID, ci.AgentID, name)
	}

	heartbeats := 0
	for _, c := range sink.Calls() {
		require.NotEqual(t, "resolve", c.Op, "no check is retired: %s", c.Name)
		if c.Op == "handle" {
			require.Equal(t, check.StatusUp, c.Result.Status)
			heartbeats++
		}
	}
	require.Equal(t, agentCount, heartbeats, "an unchanged heartbeat is stored once per interval")
}

// enrollPush enrolls agent id as host and pushes items, returning the key.
func enrollPush(t *testing.T, m *Manager, id, host string, items []agentproto.InventoryItem) string {
	t.Helper()
	ctx := context.Background()
	resp, err := m.Enroll(ctx, agentproto.EnrollRequest{Token: managerTestToken, AgentID: id, Hostname: host, Version: "1"})
	require.NoError(t, err)
	_, err = m.Push(ctx, resp.AgentKey, agentproto.PushRequest{AgentID: id, Hostname: host, Version: "1",
		InventoryHash: agentproto.InventoryHash(items), Inventory: items, SentAt: time.Now()})
	require.NoError(t, err)
	return resp.AgentKey
}

func agentNames(m *Manager, id string) []string {
	return slices.Sorted(maps.Keys(agentEntries(m.Registry(), id)))
}

func TestHostChangeFreesOldNames(t *testing.T) {
	m, st, _ := newTestManager(t)
	ctx := context.Background()
	x, y := agentTestID(1), agentTestID(2)
	items := []agentproto.InventoryItem{{Kind: "pm2", Identity: "worker", Display: "worker", State: "online"}}

	enrollPush(t, m, x, "app-01", items)
	require.Equal(t, []string{"app-01:agent", "app-01:pm2:worker"}, agentNames(m, x))

	require.NoError(t, m.ResetKey(ctx, x))
	enrollPush(t, m, x, "app-02", items)
	require.Equal(t, []string{"app-02:agent", "app-02:pm2:worker"}, agentNames(m, x))
	var retired bool
	require.NoError(t, st.Pool().QueryRow(ctx, `SELECT retired_at IS NOT NULL FROM checks WHERE name = 'app-01:pm2:worker'`).
		Scan(&retired))
	require.True(t, retired)

	enrollPush(t, m, y, "app-01", items)
	require.Equal(t, []string{"app-01:agent", "app-01:pm2:worker"}, agentNames(m, y))
}

func TestLoadIsolatesAgentErrors(t *testing.T) {
	st := openTestStore(t)
	m, _ := loadTestManager(t, st, time.Now)
	ctx := context.Background()
	bad, good := agentTestID(1), agentTestID(2)
	enrollPush(t, m, bad, "bad", []agentproto.InventoryItem{{Kind: "pm2", Identity: "a", State: "online"}})
	enrollPush(t, m, good, "good", []agentproto.InventoryItem{{Kind: "pm2", Identity: "a", State: "online"}})
	want := m.Registry().Names()

	// bad's stored inventory now holds an item whose name a git check owns, so
	// its sync fails on the next Load.
	items := []agentproto.InventoryItem{{Kind: "pm2", Identity: "a", State: "online"}, {Kind: "pm2", Identity: "b", State: "online"}}
	require.NoError(t, st.SetInventory(ctx, bad, items, agentproto.InventoryHash(items)))
	_, err := st.SyncChecks(ctx, []store.CheckRow{{Name: "bad:pm2:b", Type: "http", Env: "prod", Severity: "critical",
		Spec: []byte(`{}`)}}, time.Now())
	require.NoError(t, err)

	fresh, _ := loadTestManager(t, st, time.Now)
	require.Equal(t, want, fresh.Registry().Names(), "the failed agent keeps its stored checks")
	for _, name := range want {
		got, ok := fresh.Registry().Get(name)
		require.True(t, ok)
		old, _ := m.Registry().Get(name)
		require.Equal(t, old.ID, got.ID, name)
		require.Equal(t, old.AgentID, got.AgentID, name)
		require.Equal(t, old.Source, got.Source, name)
		require.Equal(t, old.Kind, got.Kind, name)
		require.Equal(t, old.Identity, got.Identity, name)
		require.Equal(t, old.Settings, got.Settings, name)
	}
}

// failSyncStore is a Store whose SyncAgentChecks fails while fail is set.
type failSyncStore struct {
	Store
	fail atomic.Bool
}

func (f *failSyncStore) SyncAgentChecks(ctx context.Context, id string, rows []store.AgentCheckRow, at time.Time) (store.SyncResult, error) {
	if f.fail.Load() {
		return store.SyncResult{}, errors.New("injected sync failure")
	}
	return f.Store.SyncAgentChecks(ctx, id, rows, at)
}

func TestPushSyncFailureStillIngestsAndReportsDown(t *testing.T) {
	fs := &failSyncStore{Store: openTestStore(t)}
	m, sink := loadTestManager(t, fs, time.Now)
	ctx := context.Background()
	id := agentTestID(1)
	key := enrollPush(t, m, id, "web1", []agentproto.InventoryItem{{Kind: "pm2", Identity: "worker", State: "online"}})

	fs.fail.Store(true)
	items := []agentproto.InventoryItem{{Kind: "pm2", Identity: "worker", State: "online"},
		{Kind: "pm2", Identity: "new", State: "online"}}
	now := time.Now()
	_, err := m.Push(ctx, key, agentproto.PushRequest{AgentID: id, Hostname: "web1", Version: "1",
		InventoryHash: agentproto.InventoryHash(items), Inventory: items, SentAt: now,
		Results: []agentproto.ResultMsg{{Check: "web1:pm2:worker", Status: check.StatusDown, Message: "stopped", At: now}}})
	require.ErrorContains(t, err, "injected sync failure")

	calls := callsOf(sink, "handle")
	require.Len(t, calls, 3, "first heartbeat, the worker result, the failure heartbeat")
	require.Equal(t, "web1:pm2:worker", calls[1].Name)
	require.Equal(t, check.StatusDown, calls[1].Result.Status)
	require.Equal(t, "web1:agent", calls[2].Name)
	require.Equal(t, check.StatusDown, calls[2].Result.Status)
	require.Contains(t, calls[2].Result.Message, "assignment sync failed")
	require.Equal(t, []string{"web1:agent", "web1:pm2:worker"}, agentNames(m, id), "old entries kept")
}

// syncBuffer is a goroutine-safe bytes.Buffer for captured logs.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// captureLogs sends the default logger to a buffer until the test ends.
func captureLogs(t *testing.T) *syncBuffer {
	t.Helper()
	buf := &syncBuffer{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return buf
}

func TestPushHostnameChangeLogsWarn(t *testing.T) {
	m, _, _ := newTestManager(t)
	id := agentTestID(1)
	key := enrollPush(t, m, id, "web1", nil)
	logs := captureLogs(t)

	ctx := WithRemoteAddr(context.Background(), "192.0.2.7:4242")
	_, err := m.Push(ctx, key, agentproto.PushRequest{AgentID: id, Hostname: "web1", Version: "1", SentAt: time.Now()})
	require.NoError(t, err)
	require.NotContains(t, logs.String(), "agent hostname changed")

	_, err = m.Push(ctx, key, agentproto.PushRequest{AgentID: id, Hostname: "web9", Version: "1", SentAt: time.Now()})
	require.NoError(t, err)
	out := logs.String()
	require.Contains(t, out, `level=WARN msg="agent hostname changed"`)
	require.Contains(t, out, "agent="+id)
	require.Contains(t, out, "old=web1")
	require.Contains(t, out, "new=web9")
	require.Contains(t, out, "remote=192.0.2.7:4242")
}

func TestIngestStopsAtDeadline(t *testing.T) {
	m, _, sink := newTestManager(t)
	now := time.Now()
	entries := map[string]CheckInfo{"h:pm2:a": {AgentID: "a", Source: "discovered"}}
	results := []agentproto.ResultMsg{{Check: "h:pm2:a", Status: check.StatusDown, At: now}}

	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.NoError(t, m.ingest(cctx, store.Agent{ID: "a"}, entries, nil, results, 0, now), "cancellation is ignored")
	require.Len(t, callsOf(sink, "handle"), 1)

	dctx, dcancel := context.WithDeadline(context.Background(), now.Add(-time.Second))
	defer dcancel()
	// A new result: the first one would be skipped as already ingested.
	results = []agentproto.ResultMsg{{Check: "h:pm2:a", Status: check.StatusDown, At: now.Add(time.Second)}}
	require.ErrorIs(t, m.ingest(dctx, store.Agent{ID: "a"}, entries, nil, results, 0, now), context.DeadlineExceeded)
	require.Len(t, callsOf(sink, "handle"), 1, "nothing is fed after the deadline")
}

func TestRecomputeAllDuringPushes(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	var live atomic.Pointer[config.Config]
	cfgFor := func(sev string) *config.Config {
		return &config.Config{Discovery: config.Discovery{Severity: map[string]string{"pm2": sev}}}
	}
	live.Store(cfgFor("critical"))
	cfg := func() *config.Config { return live.Load() }
	sc := config.AgentsConfig{EnrollmentTokens: []config.EnrollmentToken{{Name: "default", Token: managerTestToken}}}
	m := NewManager(st, cfg, sc, &fakeSink{}, time.Now)
	require.NoError(t, m.Load(ctx))

	const agentCount, pushes = 20, 5
	ids, keys := make([]string, agentCount), make([]string, agentCount)
	for i := range agentCount {
		ids[i] = agentTestID(i + 1)
		resp, err := m.Enroll(ctx, agentproto.EnrollRequest{Token: managerTestToken, AgentID: ids[i],
			Hostname: fmt.Sprintf("h%d", i), Version: "1"})
		require.NoError(t, err)
		keys[i] = resp.AgentKey
	}

	var wg sync.WaitGroup
	errs := make(chan error, agentCount*pushes+5)
	for i := range agentCount {
		wg.Go(func() {
			for n := range pushes {
				items := []agentproto.InventoryItem{{Kind: "pm2", Identity: fmt.Sprintf("a%d", n), State: "online"}}
				_, err := m.Push(ctx, keys[i], agentproto.PushRequest{AgentID: ids[i], Hostname: fmt.Sprintf("h%d", i),
					Version: "1", InventoryHash: agentproto.InventoryHash(items), Inventory: items, SentAt: time.Now()})
				errs <- err
			}
		})
	}
	wg.Go(func() {
		for n := range 5 {
			live.Store(cfgFor([]string{"warning", "critical"}[n%2]))
			errs <- m.RecomputeAll(ctx)
		}
	})
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}

	reg := m.Registry()
	for i, id := range ids {
		got := agentNames(m, id)
		want := []string{fmt.Sprintf("h%d:agent", i)}
		for n := range pushes {
			want = append(want, fmt.Sprintf("h%d:pm2:a%d", i, n)) // keep-watched
		}
		require.Equal(t, want, got, "agent %d", i)
		for _, name := range got[1:] {
			ci, _ := reg.Get(name)
			require.Equal(t, "warning", ci.Check.Severity, "the last config applies to %s", name)
		}
	}

	fresh := NewManager(st, cfg, sc, &fakeSink{}, time.Now)
	require.NoError(t, fresh.Load(ctx))
	require.Equal(t, reg.Names(), fresh.Registry().Names())
	for _, name := range reg.Names() {
		a, _ := reg.Get(name)
		b, _ := fresh.Registry().Get(name)
		require.Equal(t, a, b, name)
	}
}

func TestSanitizeInventoryDisk(t *testing.T) {
	kept, dropped := sanitizeInventory([]agentproto.InventoryItem{
		{Kind: "disk", Identity: "/var"}, {Kind: "disk", Identity: "var"}, {Kind: "docker", Identity: "x"},
	})
	require.Equal(t, []agentproto.InventoryItem{{Kind: "disk", Identity: "/var"}}, kept)
	require.Contains(t, dropped, `disk item "var": invalid identity`)
	require.Contains(t, dropped, `item "x": invalid kind "docker"`)
}

func TestTruncateItemsJavaRuntime(t *testing.T) {
	long := strings.Repeat("v", 100)
	got := truncateItems([]agentproto.InventoryItem{
		{Kind: "java", Identity: "a.jar", Vendor: "Eclipse Temurin", Version: "17.0.9", VendorSource: "release"},
		{Kind: "java", Identity: "b.jar", Vendor: long, Version: long, VendorSource: "path"},
		{Kind: "java", Identity: "c.jar", Vendor: "Azul Zulu", VendorSource: "guess"},
		{Kind: "java", Identity: "d.jar", Version: "21", VendorSource: "path"},
		{Kind: "node", Identity: "/srv/a.js", Vendor: "x", Version: "1", VendorSource: "path"},
	})
	require.Equal(t, agentproto.InventoryItem{Kind: "java", Identity: "a.jar", Vendor: "Eclipse Temurin", Version: "17.0.9", VendorSource: "release"}, got[0])
	require.Len(t, got[1].Vendor, agentproto.MaxRuntimeField)
	require.Len(t, got[1].Version, agentproto.MaxRuntimeField)
	require.Equal(t, "path", got[1].VendorSource)
	require.Equal(t, "", got[2].VendorSource, "an unknown source is dropped")
	require.Equal(t, "Azul Zulu", got[2].Vendor)
	require.Equal(t, agentproto.InventoryItem{Kind: "java", Identity: "d.jar", Version: "21"}, got[3], "no source without a vendor")
	require.Equal(t, agentproto.InventoryItem{Kind: "node", Identity: "/srv/a.js"}, got[4], "only java items carry a runtime")
}

func TestSanitizeDisk(t *testing.T) {
	require.Nil(t, sanitizeDisk(nil))
	in := &check.DiskInfo{Mount: "/" + strings.Repeat("m", 2000), FSType: strings.Repeat("f", 100),
		Device: strings.Repeat("d", 300), UsedPct: 91, InodesUsedPct: new(12)}
	out := sanitizeDisk(in)
	require.Len(t, out.Mount, maxIdentity)
	require.Len(t, out.FSType, 64)
	require.Len(t, out.Device, 256)
	require.Equal(t, 91, out.UsedPct)
	require.Equal(t, 12, *out.InodesUsedPct)
	require.Len(t, in.Mount, 2001, "the input is not changed")
	*out.InodesUsedPct = 1
	require.Equal(t, 12, *in.InodesUsedPct, "the copy owns its inode pointer")
}

func TestPushIngestsDiskDetail(t *testing.T) {
	m, _, sink := newTestManager(t)
	ctx := context.Background()
	id := agentTestID(1)
	items := []agentproto.InventoryItem{{Kind: "disk", Identity: "/var", Display: "/var", State: "mounted"}}
	key := enrollPush(t, m, id, "app-01", items)
	require.Contains(t, agentNames(m, id), "app-01:disk:var")

	now := time.Now()
	long := "/" + strings.Repeat("v", 1999)
	_, err := m.Push(ctx, key, agentproto.PushRequest{AgentID: id, Hostname: "app-01", Version: "1",
		InventoryHash: agentproto.InventoryHash(items), Inventory: items, SentAt: now,
		Results: []agentproto.ResultMsg{
			{Check: "app-01:disk:var", Status: check.StatusWarning, Message: "/var 91% used", At: now,
				Disk: &check.DiskInfo{Mount: "/var", FSType: "xfs", UsedPct: 91}},
			{Check: "app-01:disk:var", Status: check.StatusWarning, Message: "long", At: now.Add(time.Millisecond),
				Disk: &check.DiskInfo{Mount: long, FSType: "xfs", UsedPct: 92}},
		}})
	require.NoError(t, err)
	var got []check.Result
	for _, c := range callsOf(sink, "handle") {
		if c.Name == "app-01:disk:var" {
			got = append(got, c.Result)
		}
	}
	require.Len(t, got, 2)
	require.NotNil(t, got[0].Disk)
	require.Equal(t, "/var", got[0].Disk.Mount)
	require.Equal(t, 91, got[0].Disk.UsedPct)
	require.Len(t, got[1].Disk.Mount, maxIdentity)
}

func TestPushDropsDiskOnOtherKinds(t *testing.T) {
	m, _, sink := newTestManager(t)
	ctx := context.Background()
	id := agentTestID(1)
	items := []agentproto.InventoryItem{
		{Kind: "disk", Identity: "/var", Display: "/var", State: "mounted"},
		{Kind: "pm2", Identity: "api", Display: "api", State: "online"},
	}
	key := enrollPush(t, m, id, "app-01", items)
	names := agentNames(m, id)
	var pm2Name string
	for _, n := range names {
		if strings.Contains(n, ":pm2:") {
			pm2Name = n
		}
	}
	require.NotEmpty(t, pm2Name, "pm2 check assigned: %v", names)

	now := time.Now()
	disk := &check.DiskInfo{Mount: "/var", FSType: "xfs", UsedPct: 91}
	_, err := m.Push(ctx, key, agentproto.PushRequest{AgentID: id, Hostname: "app-01", Version: "1",
		InventoryHash: agentproto.InventoryHash(items), Inventory: items, SentAt: now,
		Results: []agentproto.ResultMsg{
			{Check: pm2Name, Status: check.StatusUp, Message: "online", At: now, Disk: disk},
			{Check: "app-01:disk:var", Status: check.StatusWarning, Message: "/var 91% used", At: now, Disk: disk},
		}})
	require.NoError(t, err)
	seen := map[string]bool{}
	for _, c := range callsOf(sink, "handle") {
		switch c.Name {
		case pm2Name:
			require.Nil(t, c.Result.Disk, "a pm2 result carries no disk detail")
			seen[c.Name] = true
		case "app-01:disk:var":
			require.NotNil(t, c.Result.Disk)
			seen[c.Name] = true
		}
	}
	require.Len(t, seen, 2)
}

func TestManagerOutputCarriesDecision(t *testing.T) {
	m, st, _ := newTestManager(t)
	ctx := context.Background()
	id := agentTestID(1)
	t0 := time.Date(2026, 11, 1, 10, 0, 0, 123456000, time.UTC)
	enrollPush(t, m, id, "h", []agentproto.InventoryItem{{Kind: "systemd", Identity: "nginx.service", Display: "nginx", State: "active"}})
	d, err := st.PutDecision(ctx, store.Decision{AgentID: id, Kind: "systemd", Identity: "nginx.service",
		Action: "watch", CreatedBy: "alice", CreatedAt: t0})
	require.NoError(t, err)
	require.NoError(t, m.RecomputeAll(ctx))

	out, ok := m.Output(id)
	require.True(t, ok)
	w := out.Why["systemd|nginx.service"]
	require.Equal(t, WhyDecision, w.Reason)
	require.NotNil(t, w.Decision)
	require.Equal(t, d.ID, w.Decision.ID)
	require.Equal(t, "alice", w.Decision.CreatedBy)
	require.WithinDuration(t, t0, w.Decision.CreatedAt, time.Microsecond)

	_, ok = m.Output("nope")
	require.False(t, ok)
}

func factTestManager() *Manager {
	return NewManager(nil, func() *config.Config { return &config.Config{} }, config.AgentsConfig{
		EnrollmentTokens: []config.EnrollmentToken{{Name: "default", Token: managerTestToken,
			Tags: map[string]string{"os": "tok", "env": "prod"}}},
	}, &fakeSink{}, time.Now)
}

func factTestAgent() store.Agent {
	return store.Agent{ID: agentTestID(1), DisplayHost: "h", TokenName: "default",
		ReportedTags: map[string]string{"os": "ubuntu", "kernel": "6.8", "region": "r", "env": "dev"}}
}

var factTestWant = map[string]string{"os": "tok", "kernel": "6.8", "region": "r", "env": "dev",
	"host": "h", "agent": agentTestID(1)}

func TestManagerComputeFactPrecedence(t *testing.T) {
	m := factTestManager()
	require.Equal(t, factTestWant, m.compute(&config.Config{}, factTestAgent(), nil, nil).Tags)
}

func TestBaseTagsFactPrecedence(t *testing.T) {
	m := factTestManager()
	require.Equal(t, factTestWant, m.BaseTags(factTestAgent()))
}

// An agent released before facts reports fact-named tags only from
// agent.yaml, so they keep agent.yaml precedence and it computes exactly the
// tags it did before this feature.
var factTestWantOld = map[string]string{"os": "ubuntu", "kernel": "6.8", "region": "r", "env": "dev",
	"host": "h", "agent": agentTestID(1)}

func TestFactRankingFollowsAgentVersion(t *testing.T) {
	m := factTestManager()
	for _, c := range []struct {
		version string
		want    map[string]string
	}{
		{"0.3.5", factTestWantOld},
		{"0.3.4", factTestWantOld},
		{"v0.2.9", factTestWantOld},
		{factsSince, factTestWant},
		{"0.3.6-rc1", factTestWant},
		{"0.4.0", factTestWant},
		{"0.5.0", factTestWant},
		{"1", factTestWant},
		{"dev", factTestWant},
		{"", factTestWant},
	} {
		a := factTestAgent()
		a.Version = c.version
		require.Equal(t, c.want, m.compute(&config.Config{}, a, nil, nil).Tags, "compute %q", c.version)
		require.Equal(t, c.want, m.BaseTags(a), "BaseTags %q", c.version)
	}
}

func TestReportsFacts(t *testing.T) {
	for v, want := range map[string]bool{
		"0.3.5": false, "0.3.4": false, "0.3": false, "0": false, "0.3.5-rc9": false, "v0.3.5": false,
		"0.3.6": true, "0.3.10": true, "0.4.0": true, "0.10.0": true, "1.0.0": true, "v1": true,
		"dev": true, "": true, "unknown": true, "99999999999": true,
	} {
		require.Equal(t, want, reportsFacts(v), v)
	}
}

func TestIsReportedFact(t *testing.T) {
	for _, c := range []struct {
		version, key string
		want         bool
	}{
		{"0.7.4", "ip", true},
		{"0.7.4-rc1", "ips", true},
		{"v0.8.0", "ec2.local_ipv4", true},
		{"dev", "ec2.public_ipv4", true},
		{"", "ip", true},
		{"0.7.3", "os", true},
		{"0.3.6", "availability_zone", true},
		{"0.7.3", "ip", false},
		{"0.7.3", "ec2.local_ipv4", false},
		{"0.3.5", "os", false},
		{"0.7.4", "role", false},
		{"0.7.4", "ec2.name", false},
	} {
		require.Equal(t, c.want, isReportedFact(c.version, c.key), "%q %q", c.version, c.key)
	}
}

// An agent older than ipFactsSince reports ip, ips or ec2.public_ipv4 only
// from agent.yaml or EC2 instance tags, so they keep that precedence; from
// ipFactsSince on they are facts, below the token tags.
func TestIPFactRankingFollowsAgentVersion(t *testing.T) {
	m := NewManager(nil, func() *config.Config { return &config.Config{} }, config.AgentsConfig{
		EnrollmentTokens: []config.EnrollmentToken{{Name: "default", Token: managerTestToken,
			Tags: map[string]string{"ip": "tok-ip", "ec2.public_ipv4": "tok-pub", "env": "prod"}}},
	}, &fakeSink{}, time.Now)
	agent := func(version string) store.Agent {
		return store.Agent{ID: agentTestID(1), DisplayHost: "h", TokenName: "default", Version: version,
			ReportedTags: map[string]string{"ip": "10.0.0.5", "ips": "10.0.0.5,10.0.0.6",
				"ec2.public_ipv4": "54.1.2.3", "os": "ubuntu"}}
	}
	for _, c := range []struct {
		version, ip, pub string
	}{
		{"0.7.3", "10.0.0.5", "54.1.2.3"},
		{ipFactsSince, "tok-ip", "tok-pub"},
		{"0.8.0", "tok-ip", "tok-pub"},
		{"dev", "tok-ip", "tok-pub"},
	} {
		a := agent(c.version)
		got := m.compute(&config.Config{}, a, nil, nil).Tags
		require.Equal(t, c.ip, got["ip"], c.version)
		require.Equal(t, c.pub, got["ec2.public_ipv4"], c.version)
		require.Equal(t, "10.0.0.5,10.0.0.6", got["ips"], c.version)
		require.Equal(t, got, m.BaseTags(a), c.version)
	}
}

func TestSanitizeTagsIPBeforeIPFactsSince(t *testing.T) {
	tags := map[string]string{"role": "web", "ip": "10.0.0.5", "zone": "z"}
	for i := range 94 {
		tags[fmt.Sprintf("k%02d", i)] = "v"
	}
	require.Len(t, tags, 97)
	out, dropped := sanitizeTags(tags, "0.7.3")
	require.Len(t, out, 96)
	require.Equal(t, "10.0.0.5", out["ip"], "an older agent's ip tag is an ordinary tag")
	require.NotContains(t, out, "zone")
	require.Len(t, dropped, 1)
	require.Contains(t, dropped[0], `"zone"`)
}

// An ip change re-syncs the agent's checks once (every agent check carries
// the agent's tags) and does not change the assignment; repeated identical
// pushes cost nothing.
func TestPushIPChangeDoesNotChurn(t *testing.T) {
	ctx := context.Background()
	cs := &countingStore{Store: openTestStore(t)}
	m, _ := loadTestManager(t, cs, time.Now)
	id := agentTestID(1)
	key := enrollPush(t, m, id, "app-01", nil)
	push := func(ip, av string) agentproto.PushResponse {
		t.Helper()
		resp, err := m.Push(ctx, key, agentproto.PushRequest{AgentID: id, Hostname: "app-01", Version: "0.7.4",
			Tags: map[string]string{"ip": ip, "ips": ip}, InventoryHash: agentproto.InventoryHash(nil),
			AssignmentVersion: av, SentAt: time.Now()})
		require.NoError(t, err)
		return resp
	}
	r1 := push("10.0.0.5", "")
	cs.reset()
	push("10.0.0.5", r1.AssignmentVersion)
	push("10.0.0.5", r1.AssignmentVersion)
	require.Zero(t, cs.syncs.Load(), "an unchanged ip syncs nothing")

	r2 := push("10.0.0.6", r1.AssignmentVersion)
	require.EqualValues(t, 1, cs.syncs.Load(), "an ip change re-syncs the checks once")
	require.Nil(t, r2.Assignment, "an ip change re-sends no assignment")
	require.Equal(t, r1.AssignmentVersion, r2.AssignmentVersion)
	require.Equal(t, "10.0.0.6", m.Outputs()[id].Tags["ip"])
	require.Equal(t, "10.0.0.6", agentEntries(m.Registry(), id)[HeartbeatName("app-01")].Check.Tags["ip"])

	push("10.0.0.6", r1.AssignmentVersion)
	require.EqualValues(t, 1, cs.syncs.Load())
}

func TestSanitizeTagsOldAgentKeepsAlphabeticalOrder(t *testing.T) {
	tags := map[string]string{"zone": "z"}
	for i := range 95 {
		tags[fmt.Sprintf("k%02d", i)] = "v"
	}
	tags["os"] = "centos"
	out, dropped := sanitizeTags(tags, "0.3.5")
	require.Len(t, out, 96)
	require.Equal(t, "centos", out["os"], "an old agent's os tag is an ordinary tag")
	require.NotContains(t, out, "zone")
	require.Len(t, dropped, 1)
	require.Contains(t, dropped[0], `"zone"`)
}

func TestPushRanksFactsByReportedVersion(t *testing.T) {
	st := openTestStore(t)
	cfg := &config.Config{TagRules: []config.TagRule{{Name: "linux",
		Match: config.TagMatch{Host: config.StringList{"app-01"}}, Tags: map[string]string{"os": "linux"}}}}
	m, _ := loadTestManagerCfg(t, st, cfg, time.Now)
	ctx := context.Background()
	id := agentTestID(1)
	key := enrollPush(t, m, id, "app-01", nil)
	push := func(version string) string {
		t.Helper()
		_, err := m.Push(ctx, key, agentproto.PushRequest{AgentID: id, Hostname: "app-01", Version: version,
			Tags: map[string]string{"os": "centos"}, InventoryHash: agentproto.InventoryHash(nil), SentAt: time.Now()})
		require.NoError(t, err)
		return m.Outputs()[id].Tags["os"]
	}
	require.Equal(t, "centos", push("0.3.5"), "old agent: agent.yaml beats the tag rule, as before")
	require.Equal(t, "linux", push(factsSince), "facts-aware agent: os is a fact, below the tag rule")
	require.Equal(t, "centos", push("0.3.4"), "downgraded agent: agent.yaml precedence again")
	a, err := st.AgentByID(ctx, id)
	require.NoError(t, err)
	require.Equal(t, "0.3.4", a.Version)
	require.NoError(t, m.RecomputeAll(ctx))
	require.Equal(t, "centos", m.Outputs()[id].Tags["os"], "recompute uses the stored version")
}

func TestSanitizeTagsDropsFactsFirst(t *testing.T) {
	tags := map[string]string{"role": "web"}
	for i := range 86 {
		tags[fmt.Sprintf("ec2.k%02d", i)] = "v"
	}
	for _, k := range agentproto.FactKeys {
		tags[k] = "f"
	}
	require.Len(t, tags, 99)
	out, dropped := sanitizeTags(tags, "")
	require.Len(t, out, 96)
	require.Equal(t, "web", out["role"])
	for i := range 86 {
		require.Contains(t, out, fmt.Sprintf("ec2.k%02d", i))
	}
	// The original eight facts are kept before the 0.7.4 keys.
	for _, k := range []string{"arch", "availability_zone", "instance_type", "kernel", "os", "os_name", "os_version",
		"virt", "ec2.local_ipv4"} {
		require.Contains(t, out, k)
	}
	require.Len(t, dropped, 3)
	for i, k := range []string{"ec2.public_ipv4", "ip", "ips"} {
		require.Contains(t, dropped[i], fmt.Sprintf("%q", k))
		require.Contains(t, dropped[i], "more than 96 tags")
	}

	out, dropped = sanitizeTags(map[string]string{"os_name": strings.Repeat("x", 257), "role": "web"}, "")
	require.Equal(t, map[string]string{"role": "web"}, out)
	require.Len(t, dropped, 1)
	require.Contains(t, dropped[0], "longer than 256 bytes")
}

func TestPushRunsTagFollowsInventory(t *testing.T) {
	st := openTestStore(t)
	cfg := &config.Config{TagRules: []config.TagRule{{Name: "workers",
		Match: config.TagMatch{Runs: config.StringList{"pm2:worker"}}, Tags: map[string]string{"tier": "app"}}}}
	m, _ := loadTestManagerCfg(t, st, cfg, time.Now)
	ctx := context.Background()
	id := agentTestID(1)
	worker := []agentproto.InventoryItem{{Kind: "pm2", Identity: "worker", Display: "worker", State: "online"}}
	key := enrollPush(t, m, id, "app-01", worker)

	tier := func() (string, bool, string, bool) {
		t.Helper()
		out := m.Outputs()[id]
		ci, ok := m.Registry().Get("app-01:pm2:worker")
		require.True(t, ok, "app-01:pm2:worker stays watched")
		tag, has := out.Tags["tier"]
		ctag, chas := ci.Check.Tags["tier"]
		return tag, has, ctag, chas
	}
	push := func(items []agentproto.InventoryItem, hash string) {
		t.Helper()
		_, err := m.Push(ctx, key, agentproto.PushRequest{AgentID: id, Hostname: "app-01", Version: "1",
			InventoryHash: hash, Inventory: items, SentAt: time.Now()})
		require.NoError(t, err)
	}
	requireTier := func(want bool) {
		t.Helper()
		tag, has, ctag, chas := tier()
		require.Equal(t, want, has, "output tier")
		require.Equal(t, want, chas, "check tier")
		if want {
			require.Equal(t, "app", tag)
			require.Equal(t, "app", ctag)
		}
	}

	requireTier(true)
	push([]agentproto.InventoryItem{}, agentproto.InventoryHash(nil))
	requireTier(false)
	push(worker, agentproto.InventoryHash(worker))
	requireTier(true)
	// no inventory, same hash: computed from the stored inventory
	push(nil, agentproto.InventoryHash(worker))
	requireTier(true)
}

func TestManagerOldAgentCertWarnDays(t *testing.T) {
	m := factTestManager()
	cfg := &config.Config{
		Defaults: config.Defaults{SettingsPatch: config.SettingsPatch{CertWarnDays: new(5)}},
		AgentChecks: []config.AgentCheck{
			{Name: "web", Kind: "http", Target: "https://x/", On: sel("h", nil)},
			{Name: "port", Kind: "tcp", Target: "x:1", On: sel("h", nil)},
		},
	}
	for _, c := range []struct {
		version string
		want    int
	}{
		{"0.4.2", 21}, {"0.3.9", 21},
		{"0.4.3", 5}, {"0.5.0", 5}, {"dev", 5}, {"", 5},
	} {
		a := factTestAgent()
		a.Version = c.version
		out := m.compute(cfg, a, nil, nil)
		web := find(t, out, "h:web")
		require.Equal(t, 5, web.Spec.CertWarnDays, c.version)
		require.Equal(t, c.want, web.Settings.CertWarnDays, c.version)
		port := find(t, out, "h:port")
		require.Equal(t, 0, port.Spec.CertWarnDays, c.version)
		require.Equal(t, 5, port.Settings.CertWarnDays, c.version)
	}
}

func TestStoredEntriesCertWarnDays(t *testing.T) {
	cfg := &config.Config{}
	refs := map[string]store.AgentCheckRef{
		"h:web":  {ID: 1, AgentID: "a"},
		"h:port": {ID: 2, AgentID: "a"},
	}
	specs := map[string]StoredSpec{
		"h:web":  {Source: "agent_check", Kind: "http", Spec: &agentproto.CheckSpec{Name: "h:web", Kind: "http", CertWarnDays: 14}},
		"h:port": {Source: "agent_check", Kind: "tcp", Spec: &agentproto.CheckSpec{Name: "h:port", Kind: "tcp"}},
	}
	old := map[string]config.Check{
		"h:web":  {Name: "h:web", Type: "agent-http"},
		"h:port": {Name: "h:port", Type: "agent-tcp"},
	}
	cur := storedEntries(cfg, "a", refs, specs, old, "0.4.3")
	require.Equal(t, 14, cur["h:web"].Settings.CertWarnDays)
	require.Equal(t, config.DefaultCertWarnDays, cur["h:port"].Settings.CertWarnDays)
	prev := storedEntries(cfg, "a", refs, specs, old, "0.4.2")
	require.Equal(t, 21, prev["h:web"].Settings.CertWarnDays)
	require.Equal(t, config.DefaultCertWarnDays, prev["h:port"].Settings.CertWarnDays)
}

// An agent resends a batch whose answer it never saw. Results central already
// ingested must not be stored or evaluated again: one real failure would
// count twice toward fail_threshold.
func TestIngestDropsReplayedResults(t *testing.T) {
	m, _, sink := newTestManager(t)
	ctx := context.Background()
	now := time.Now()
	entries := map[string]CheckInfo{"h:pm2:a": {AgentID: "a", Source: "discovered"}}
	first := []agentproto.ResultMsg{
		{Check: "h:pm2:a", Status: check.StatusDown, At: now.Add(-2 * time.Second)},
		{Check: "h:pm2:a", Status: check.StatusDown, At: now.Add(-time.Second)},
	}
	require.NoError(t, m.ingest(ctx, store.Agent{ID: "a"}, entries, nil, first, 0, now))
	require.Len(t, callsOf(sink, "handle"), 2)

	// The replay carries the same results plus a new one, and the skew
	// estimate has moved, so the corrected times differ.
	replay := append(slices.Clone(first), agentproto.ResultMsg{Check: "h:pm2:a", Status: check.StatusUp, At: now})
	require.NoError(t, m.ingest(ctx, store.Agent{ID: "a"}, entries, nil, replay, 40*time.Millisecond, now.Add(time.Second)))
	calls := callsOf(sink, "handle")
	require.Len(t, calls, 3, "only the new result is fed")
	require.Equal(t, check.StatusUp, calls[2].Result.Status)

	// A result that is merely older (the agent's clock stepped back) is new.
	back := []agentproto.ResultMsg{{Check: "h:pm2:a", Status: check.StatusDown, At: now.Add(-time.Hour)}}
	require.NoError(t, m.ingest(ctx, store.Agent{ID: "a"}, entries, nil, back, 0, now.Add(2*time.Second)))
	require.Equal(t, 4, len(callsOf(sink, "handle"))+len(callsOf(sink, "history")))
}

func TestStoredEntriesMaxMS(t *testing.T) {
	cfg := &config.Config{Defaults: config.Defaults{SettingsPatch: config.SettingsPatch{MaxMS: new(5000)}}}
	refs := map[string]store.AgentCheckRef{
		"h:web": {ID: 1, AgentID: "a"},
		"h:ng2": {ID: 2, AgentID: "a"},
		"h:ng3": {ID: 3, AgentID: "a"},
	}
	specs := map[string]StoredSpec{
		"h:web": {Source: "agent_check", Kind: "http",
			Spec: &agentproto.CheckSpec{Name: "h:web", Kind: "http", Expect: &agentproto.Expect{MaxMS: 700}}},
		"h:ng2": {Source: "agent_check", Kind: "systemd", Spec: &agentproto.CheckSpec{Name: "h:ng2", Kind: "systemd"}},
		"h:ng3": {Source: "agent_check", Kind: "systemd",
			Spec: &agentproto.CheckSpec{Name: "h:ng3", Kind: "systemd", Expect: &agentproto.Expect{MaxMS: 500}}},
	}
	old := map[string]config.Check{
		"h:web": {Name: "h:web", Type: "agent-http"},
		"h:ng2": {Name: "h:ng2", Type: "systemd"},
		"h:ng3": {Name: "h:ng3", Type: "systemd"},
	}
	got := storedEntries(cfg, "a", refs, specs, old, "0.6.0")
	require.Equal(t, 700, got["h:web"].Settings.MaxMS)
	require.Equal(t, 0, got["h:ng2"].Settings.MaxMS)
	require.Equal(t, 0, got["h:ng3"].Settings.MaxMS)
}

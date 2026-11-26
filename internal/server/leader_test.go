package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/configsrc"
	"uptight.io/uptight/internal/edition"
	"uptight.io/uptight/internal/edition/editiontest"
	"uptight.io/uptight/internal/ha"
	"uptight.io/uptight/internal/store"
	"uptight.io/uptight/internal/testutil"
)

const (
	haTTL   = 900 * time.Millisecond
	haRenew = 300 * time.Millisecond
)

// newHANode returns a server for node with a short lease, fast loops and
// sc's other settings from serverConfig.
func newHANode(t *testing.T, st *store.Store, src configsrc.Source, node string) *Server {
	t.Helper()
	return newHANodeConfig(t, st, src, node, serverConfig())
}

func newHANodeConfig(t *testing.T, st *store.Store, src configsrc.Source, node string, sc *config.ServerConfig) *Server {
	t.Helper()
	sc.HA.NodeID = node
	s := New(sc, st, src)
	s.LeaseTTL = haTTL
	s.RenewInterval = haRenew
	s.DispatchInterval = 50 * time.Millisecond
	s.SweepInterval = 100 * time.Millisecond
	return s
}

// leaderOf is s's fence while its elector leads; false before Run built one.
func leaderOf(s *Server) (store.Fence, bool) {
	e := s.elector.Load()
	if e == nil {
		return store.Fence{}, false
	}
	return e.Leader()
}

func leaseRow(t *testing.T, st *store.Store) store.Lease {
	t.Helper()
	l, ok, err := st.LeaseInfo(context.Background())
	require.NoError(t, err)
	require.True(t, ok, "no lease row")
	return l
}

func countRows(t *testing.T, st *store.Store, query string, args ...any) int {
	t.Helper()
	var n int
	require.NoError(t, st.Pool().QueryRow(context.Background(), query, args...).Scan(&n))
	return n
}

// intrude takes the lease from whoever holds it for an hour.
func intrude(t *testing.T, st *store.Store) {
	t.Helper()
	_, err := st.Pool().Exec(context.Background(), `UPDATE leader_lease SET holder = 'intruder/1', epoch = epoch + 1,
		expires_at = now() + interval '1 hour'`)
	require.NoError(t, err)
}

// siteDir is a Dir config with check site against tg and webhook hook to rc.
func siteDir(t *testing.T, tg *target, rc *receiver) string {
	t.Helper()
	dir := t.TempDir()
	writeConfig(t, dir, configYAML([]string{checkYAML("site", tg.URL)}, rc.URL, catchAll))
	return dir
}

func TestSingleNodeLeadsBeforeServing(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	dir := siteDir(t, newTarget(t, http.StatusOK), newReceiver(t))
	s := newHANode(t, st, configsrc.Dir{Path: dir}, "a")
	startRun(t, s)
	require.Eventually(t, s.serving, waitFor, tick)
	require.NotNil(t, s.runtime())
	_, ok := leaderOf(s)
	require.True(t, ok)
	require.Equal(t, s.elector.Load().Holder(), leaseRow(t, st).Holder)
	require.Equal(t, []string{"site"}, s.sched.Running())
}

func TestSlowStartupKeepsLease(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	dir := siteDir(t, newTarget(t, http.StatusOK), newReceiver(t))
	s := newHANode(t, st, configsrc.Dir{Path: dir}, "a")
	s.loadUIHook = func() error {
		time.Sleep(1500 * time.Millisecond)
		return nil
	}
	startRun(t, s)
	require.Eventually(t, s.serving, waitFor, tick)
	require.Equal(t, int64(1), leaseRow(t, st).Epoch, "no lapse and re-acquire")
	require.True(t, s.serving())
}

func TestStopDuringPromotion(t *testing.T) {
	dbURL := testutil.NewDB(t)
	st := openStore(t, dbURL)
	stB := openStore(t, dbURL)
	dir := siteDir(t, newTarget(t, http.StatusInternalServerError), newReceiver(t))

	a := newHANode(t, st, configsrc.Dir{Path: dir}, "a")
	stopA := startRun(t, a)
	require.Eventually(t, a.serving, waitFor, tick)

	b := newHANode(t, stB, configsrc.Dir{Path: dir}, "b")
	var armed atomic.Bool
	release := make(chan struct{})
	b.loadUIHook = func() error {
		if armed.Load() {
			<-release
		}
		return nil
	}
	stopB := startRun(t, b)
	require.Eventually(t, func() bool { return b.elector.Load() != nil }, waitFor, tick)

	armed.Store(true)
	require.NoError(t, stopA())
	var fb store.Fence
	require.Eventually(t, func() bool {
		var ok bool
		fb, ok = leaderOf(b)
		return ok
	}, waitFor, tick, "promotion has started")

	stopped := make(chan error, 1)
	go func() { stopped <- stopB() }()
	time.Sleep(200 * time.Millisecond)
	close(release)
	select {
	case err := <-stopped:
		require.NoError(t, err)
	case <-time.After(20 * time.Second):
		t.Fatal("B's Run did not return")
	}

	require.Empty(t, b.sched.Running())
	require.False(t, b.serving())
	q := `SELECT count(*) FROM outbox WHERE claim_epoch = $1`
	require.Never(t, func() bool { return countRows(t, st, q, fb.Epoch) > 0 }, 500*time.Millisecond, tick)
}

// gateSource is a Dir source whose Fetch blocks on gate once armed.
type gateSource struct {
	configsrc.Dir
	armed   atomic.Bool
	entered chan struct{}
	gate    chan struct{}
}

func (g *gateSource) Fetch(ctx context.Context) (string, string, error) {
	if g.armed.Load() {
		g.entered <- struct{}{}
		<-g.gate
	}
	return g.Dir.Fetch(ctx)
}

func TestDemotionDuringReloadAppliesNothing(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusOK)
	rc := newReceiver(t)
	dir := siteDir(t, tg, rc)
	src := &gateSource{Dir: configsrc.Dir{Path: dir}, entered: make(chan struct{}, 1), gate: make(chan struct{})}
	a := newHANode(t, st, src, "a")
	startRun(t, a)
	require.Eventually(t, a.serving, waitFor, tick)
	revs := `SELECT count(*) FROM config_revisions`
	before := countRows(t, st, revs)

	writeConfig(t, dir, configYAML([]string{checkYAML("site", tg.URL), checkYAML("other", tg.URL)}, rc.URL, catchAll))
	src.armed.Store(true)
	done := make(chan ReloadResult, 1)
	go func() { done <- a.Reload(context.Background(), false) }()
	select {
	case <-src.entered:
	case <-time.After(waitFor):
		t.Fatal("Reload did not reach Fetch")
	}

	intrude(t, st)
	require.Eventually(t, func() bool { return !a.serving() }, waitFor, tick)
	close(src.gate)
	var res ReloadResult
	select {
	case res = <-done:
	case <-time.After(waitFor):
		t.Fatal("Reload did not return")
	}
	require.False(t, res.Applied)
	require.Eventually(t, func() bool { return a.runtime() == nil && len(a.sched.Running()) == 0 }, waitFor, tick)
	time.Sleep(settle)
	require.Nil(t, a.runtime())
	require.Empty(t, a.sched.Running())
	require.Equal(t, before, countRows(t, st, revs))
}

func TestUIWriteNotLeaderIs503(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	s := New(serverConfig(), st, configsrc.Dir{Path: t.TempDir()})
	t.Cleanup(s.sched.Stop)
	s.elector.Store(ha.New(ha.Config{Store: st, Node: "x", TTL: haTTL, Renew: haRenew}))

	body, err := json.Marshal(map[string]string{"spec": uiCheckSpec("ui-site", "http://127.0.0.1:1/")})
	require.NoError(t, err)
	r := httptest.NewRequest(http.MethodPost, "/api/v1/config/checks", strings.NewReader(string(body)))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("kind", "checks")
	w := httptest.NewRecorder()
	s.handleConfigCreate(w, r)
	require.Equal(t, http.StatusServiceUnavailable, w.Code, w.Body.String())
	require.JSONEq(t, `{"error":"not leader"}`, w.Body.String())
	require.Zero(t, countRows(t, st, `SELECT count(*) FROM ui_objects`))
}

func TestSecondNodeIsFollowerAndRunsNothing(t *testing.T) {
	dbURL := testutil.NewDB(t)
	st := openStore(t, dbURL)
	dir := siteDir(t, newTarget(t, http.StatusInternalServerError), newReceiver(t))
	a := newHANode(t, st, configsrc.Dir{Path: dir}, "a")
	startRun(t, a)
	require.Eventually(t, a.serving, waitFor, tick)
	require.Eventually(t, func() bool { _, ok := openIncidentMessage(t, st, "site"); return ok }, waitFor, tick)
	revs := `SELECT count(*) FROM config_revisions`
	before := countRows(t, st, revs)

	b := newHANode(t, openStore(t, dbURL), configsrc.Dir{Path: dir}, "b")
	startRun(t, b)
	time.Sleep(time.Second)
	require.Nil(t, b.runtime())
	require.Empty(t, b.sched.Running())
	require.Empty(t, b.engine.SnapshotAll())
	require.False(t, b.serving())
	require.True(t, a.serving())
	require.Equal(t, before, countRows(t, st, revs))
}

func TestFailoverPromotesFollowerWithoutResend(t *testing.T) {
	dbURL := testutil.NewDB(t)
	st := openStore(t, dbURL)
	tg := newTarget(t, http.StatusInternalServerError)
	dir := siteDir(t, tg, newReceiver(t))
	a := newHANode(t, st, configsrc.Dir{Path: dir}, "a")
	stopA := startRun(t, a)
	require.Eventually(t, func() bool { return len(outboxEvents(t, st, "site", alert.EventOpened)) == 1 }, waitFor, tick)
	open, err := st.OpenIncidents(context.Background())
	require.NoError(t, err)
	incID := open["site"].ID
	require.NotZero(t, incID)

	b := newHANode(t, openStore(t, dbURL), configsrc.Dir{Path: dir}, "b")
	startRun(t, b)
	require.Eventually(t, func() bool { return b.elector.Load() != nil }, waitFor, tick)
	require.NoError(t, stopA())

	require.Eventually(t, b.serving, 2*time.Second, tick)
	require.Equal(t, []string{"site"}, b.sched.Running())
	_, openID, _ := b.engine.Snapshot("site")
	require.Equal(t, incID, openID)

	tg.code.Store(http.StatusOK)
	require.Eventually(t, func() bool { return len(outboxEvents(t, st, "site", alert.EventResolved)) == 1 }, waitFor, tick)
	time.Sleep(settle)
	require.Len(t, outboxEvents(t, st, "site", alert.EventResolved), 1)
	require.Len(t, outboxEvents(t, st, "site", alert.EventOpened), 1)
}

func TestHardStopFailoverWithinTTL(t *testing.T) {
	dbURL := testutil.NewDB(t)
	st := openStore(t, dbURL)
	dir := siteDir(t, newTarget(t, http.StatusOK), newReceiver(t))
	a := newHANode(t, st, configsrc.Dir{Path: dir}, "a")
	a.SkipLeaseRelease = true
	stopA := startRun(t, a)
	require.Eventually(t, a.serving, waitFor, tick)

	b := newHANode(t, openStore(t, dbURL), configsrc.Dir{Path: dir}, "b")
	startRun(t, b)
	require.Eventually(t, func() bool { return b.elector.Load() != nil }, waitFor, tick)
	require.NoError(t, stopA())
	require.Eventually(t, b.serving, haTTL+haRenew+time.Second, tick)
	require.Equal(t, int64(2), leaseRow(t, st).Epoch)
}

func TestDemotionStopsLeaderWork(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusOK)
	dir := siteDir(t, tg, newReceiver(t))
	a := newHANode(t, st, configsrc.Dir{Path: dir}, "a")
	startRun(t, a)
	require.Eventually(t, a.serving, waitFor, tick)
	require.Equal(t, []string{"site"}, a.sched.Running())

	intrude(t, st)
	require.Eventually(t, func() bool {
		return !a.serving() && len(a.sched.Running()) == 0 && a.runtime() == nil
	}, time.Second, tick)

	rows := `SELECT count(*) FROM outbox`
	before := countRows(t, st, rows)
	tg.code.Store(http.StatusInternalServerError)
	require.Never(t, func() bool { return countRows(t, st, rows) != before }, time.Second, tick)
}

func TestRunReleasesLeaseOnStop(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	dir := siteDir(t, newTarget(t, http.StatusOK), newReceiver(t))
	s := newHANode(t, st, configsrc.Dir{Path: dir}, "a")
	stop := startRun(t, s)
	require.Eventually(t, s.serving, waitFor, tick)
	require.True(t, leaseRow(t, st).Valid())
	require.NoError(t, stop())
	require.False(t, leaseRow(t, st).Valid())
}

func TestPromoteReloadsManagerGrace(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	ctx := context.Background()
	id := agentID(1)
	_, err := st.EnrollAgent(ctx, store.Agent{ID: id, Hostname: "web-1", KeyHash: "hash-" + id, Version: "1",
		TokenName: "default", EnrolledAt: time.Now().Add(-2 * time.Hour)})
	require.NoError(t, err)
	require.NoError(t, st.TouchAgent(ctx, id, time.Now().Add(-time.Hour), "1", "web-1", nil))

	dir := siteDir(t, newTarget(t, http.StatusOK), newReceiver(t))
	sc := serverConfig()
	sc.Agents.SilentAfter = config.Duration{Duration: time.Second}
	s := newHANodeConfig(t, st, configsrc.Dir{Path: dir}, "a", sc)
	startRun(t, s)
	require.Eventually(t, s.serving, waitFor, tick)

	time.Sleep(1200 * time.Millisecond)
	silent, err := s.manager.SilentAgents(ctx)
	require.NoError(t, err)
	require.True(t, silent[id], "silent once the grace after the first promote ends")

	f, ok := leaderOf(s)
	require.True(t, ok)
	s.demote()
	require.NoError(t, s.promote(ctx, f, "promotion"))
	silent, err = s.manager.SilentAgents(ctx)
	require.NoError(t, err)
	require.False(t, silent[id], "a new promotion starts a new grace")
	require.True(t, s.serving())
}

func TestSweepReloadsMutesEachTick(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	dir := siteDir(t, newTarget(t, http.StatusOK), newReceiver(t))
	s := newHANode(t, st, configsrc.Dir{Path: dir}, "a")
	startRun(t, s)
	require.Eventually(t, s.serving, waitFor, tick)

	now := time.Now()
	_, err := st.CreateMute(context.Background(), store.Mute{Kind: "check", Target: "site", Reason: "deploy",
		StartsAt: now.Add(-time.Minute), EndsAt: now.Add(time.Hour), CreatedBy: "alice", CreatedAt: now})
	require.NoError(t, err)
	c := s.runtime().Checks["site"]
	require.Eventually(t, func() bool { return s.mutes.Load().Muted("site", c, nil, time.Now()) }, 300*time.Millisecond, 10*time.Millisecond)
}

// A promotion that ends in errLeadershipLost while the elector still holds
// the lease (Leader() lapsed at TTL-Margin, but no other node took it) gives
// the lease up, so the node does not keep a lease it never serves.
func TestLostPromotionReleasesLease(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	dir := siteDir(t, newTarget(t, http.StatusOK), newReceiver(t))
	s := New(serverConfig(), st, configsrc.Dir{Path: dir})
	t.Cleanup(s.sched.Stop)
	var skew atomic.Int64
	now := func() time.Time { return time.Now().Add(time.Duration(skew.Load())) }
	ttl := 10 * time.Second
	e := ha.New(ha.Config{Store: st, Node: "a", TTL: ttl, Renew: 2 * time.Second, Now: now})
	s.elector.Store(e)
	ctx := context.Background()
	f, won, err := e.TryAcquire(ctx)
	require.NoError(t, err)
	require.True(t, won)
	require.True(t, leaseRow(t, st).Valid())

	// The renews stalled: Leader() lapses while the elector still holds the
	// lease and the row in the database is still this node's.
	skew.Store(int64(ttl))
	_, ok := e.Leader()
	require.False(t, ok)

	s.onElected(ctx, e, f)
	require.False(t, s.serving())
	require.Nil(t, s.runtime())
	require.False(t, leaseRow(t, st).Valid(), "the lease is released")
}

// countSource is a Dir source that counts its fetches.
type countSource struct {
	configsrc.Dir
	n atomic.Int32
}

func (c *countSource) Fetch(ctx context.Context) (string, string, error) {
	c.n.Add(1)
	return c.Dir.Fetch(ctx)
}

func TestReloadNotLeaderIs503(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	src := &countSource{Dir: configsrc.Dir{Path: siteDir(t, newTarget(t, http.StatusOK), newReceiver(t))}}
	s := New(serverConfig(), st, src)
	t.Cleanup(s.sched.Stop)
	s.elector.Store(ha.New(ha.Config{Store: st, Node: "x", TTL: haTTL, Renew: haRenew}))

	r := httptest.NewRequest(http.MethodPost, "/api/v1/config/reload", nil)
	w := httptest.NewRecorder()
	s.handleReload(w, r)
	require.Equal(t, http.StatusServiceUnavailable, w.Code, w.Body.String())
	require.JSONEq(t, `{"error":"not leader"}`, w.Body.String())
	require.Zero(t, src.n.Load(), "a follower does not fetch")
	require.Zero(t, countRows(t, st, `SELECT count(*) FROM config_revisions`))
}

// When the lease lapses between a UI write's fence check and its apply, the
// committed write is not reverted and the answer is 503, not 500.
func TestUIWriteLeadershipLapseKeepsWrite(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	dir := siteDir(t, newTarget(t, http.StatusOK), newReceiver(t))
	s := newHANode(t, st, configsrc.Dir{Path: dir}, "a")
	startRun(t, s)
	require.Eventually(t, s.serving, waitFor, tick)

	var reverts atomic.Int32
	var once atomic.Bool
	s.applyMu.Lock()
	s.applyHook = func() error {
		if once.CompareAndSwap(false, true) {
			intrude(t, st)
			require.Eventually(t, func() bool { _, ok := s.leaderFence(); return !ok }, waitFor, tick)
		}
		return nil
	}
	s.revertHook = func() error { reverts.Add(1); return nil }
	s.applyMu.Unlock()

	body, err := json.Marshal(map[string]string{"spec": uiCheckSpec("ui-site", "http://127.0.0.1:1/")})
	require.NoError(t, err)
	r := httptest.NewRequest(http.MethodPost, "/api/v1/config/checks", strings.NewReader(string(body)))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("kind", "checks")
	w := httptest.NewRecorder()
	s.handleConfigCreate(w, r)
	require.Equal(t, http.StatusServiceUnavailable, w.Code, w.Body.String())
	require.JSONEq(t, `{"error":"not leader"}`, w.Body.String())
	require.Zero(t, reverts.Load(), "no revert")
	require.Equal(t, 1, countRows(t, st, `SELECT count(*) FROM ui_objects WHERE name = 'ui-site' AND retired_at IS NULL`))
}

// A promotion lost for an older term must not give up the newer term the
// elector won while it ran.
func TestLostPromotionKeepsNewerTerm(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	dir := siteDir(t, newTarget(t, http.StatusOK), newReceiver(t))
	s := New(serverConfig(), st, configsrc.Dir{Path: dir})
	t.Cleanup(s.sched.Stop)
	e := ha.New(ha.Config{Store: st, Node: "a", TTL: 10 * time.Second, Renew: 2 * time.Second})
	s.elector.Store(e)
	ctx := context.Background()
	f, won, err := e.TryAcquire(ctx)
	require.NoError(t, err)
	require.True(t, won)

	s.promotionLost(ctx, e, "lost", store.Fence{Holder: f.Holder, Epoch: f.Epoch - 1})
	cur, ok := e.Leader()
	require.True(t, ok, "the newer term is kept")
	require.Equal(t, f, cur)
	require.True(t, leaseRow(t, st).Valid())
}

// A promotion that finds an earlier term's loops still running stops them
// first, so they never run twice.
func TestPromoteStopsEarlierTermLoops(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	dir := siteDir(t, newTarget(t, http.StatusOK), newReceiver(t))
	s := New(serverConfig(), st, configsrc.Dir{Path: dir})
	t.Cleanup(s.sched.Stop)
	e := ha.New(ha.Config{Store: st, Node: "a", TTL: 10 * time.Second, Renew: 2 * time.Second})
	s.elector.Store(e)
	ctx := context.Background()
	f, won, err := e.TryAcquire(ctx)
	require.NoError(t, err)
	require.True(t, won)

	require.NoError(t, s.promote(ctx, f, "promotion"))
	s.leadMu.Lock()
	wg1 := s.lwg
	s.leadMu.Unlock()
	require.NotNil(t, wg1)
	require.NoError(t, s.promote(ctx, f, "promotion"))
	t.Cleanup(s.demote)
	done := make(chan struct{})
	go func() {
		wg1.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(waitFor):
		t.Fatal("the earlier term's loops still run")
	}
	require.True(t, s.serving())
}

func TestLeaderEscalationPlan(t *testing.T) {
	editiontest.With(t, edition.Escalations)
	st := openStore(t, testutil.NewDB(t))
	dir := t.TempDir()
	writeConfig(t, dir, `channels:
  - name: hook
    type: webhook
    url: http://127.0.0.1:1
  - name: pager-a
    type: webhook
    url: http://127.0.0.1:2
alert_rules:
  - name: all
    channels: [hook]
    escalation: crit
escalations:
  - name: crit
    steps:
      - after: 0s
        notify: [hook, oncall:primary]
oncall:
  - name: primary
    start: 2026-11-16
    rotation: [pager-a, hook]
`)
	s := newTestServer(t, st, configsrc.Dir{Path: dir})
	res := s.Reload(context.Background(), false)
	require.True(t, res.Applied, "%+v", res)
	rt := s.runtime()
	require.NotNil(t, rt)
	plan := s.escalationPlan(rt)
	require.Contains(t, plan.Escalations, "crit")
	require.Contains(t, plan.OnCall, "primary")
	require.Equal(t, map[string]bool{"hook": true, "pager-a": true}, plan.Channels)
	require.Equal(t, "https://uptight.example.com/incidents/7", plan.Link(7))
	require.Equal(t, "https://uptight.example.com/incidents", plan.GroupLink)
	n, err := s.enqueueEscalations(context.Background(), time.Now(), nil)
	require.NoError(t, err)
	require.Zero(t, n)
}

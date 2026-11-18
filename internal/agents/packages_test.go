package agents

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/store"
)

// countPkgStore counts SetAgentPackages calls.
type countPkgStore struct {
	Store
	sets atomic.Int32
}

func (c *countPkgStore) SetAgentPackages(ctx context.Context, id string, r agentproto.PackageReport, hash string, at time.Time) error {
	c.sets.Add(1)
	return c.Store.SetAgentPackages(ctx, id, r, hash, at)
}

func pkgReport() agentproto.PackageReport {
	return agentproto.PackageReport{Format: "dpkg", OS: "ubuntu", Release: "22.04", Codename: "jammy", Kernel: "5.15.0-1050-aws",
		Packages: []agentproto.Package{{Name: "openssh-server", Version: "1:8.9p1-3ubuntu0.6", Arch: "amd64", Source: "openssh"}}}
}

// pkgEnv is a loaded Manager on a real store, with one enrolled agent and a
// recording packages hook.
type pkgEnv struct {
	m     *Manager
	st    *store.Store
	cs    *countPkgStore
	key   string
	id    string
	mu    sync.Mutex
	hooks []string
	// lockFree records, per hook call, whether the agent's lock was free.
	lockFree []bool
}

func newPkgEnv(t *testing.T) *pkgEnv {
	t.Helper()
	st := openTestStore(t)
	cs := &countPkgStore{Store: st}
	m, _ := loadTestManager(t, cs, time.Now)
	e := &pkgEnv{m: m, st: st, cs: cs, id: agentTestID(1)}
	m.SetPackagesHook(func(id string) {
		l := m.lockFor(id)
		free := l.TryLock()
		if free {
			l.Unlock()
		}
		e.mu.Lock()
		e.hooks = append(e.hooks, id)
		e.lockFree = append(e.lockFree, free)
		e.mu.Unlock()
	})
	resp, err := m.Enroll(context.Background(), agentproto.EnrollRequest{Token: managerTestToken, AgentID: e.id,
		Hostname: "h1", Version: "0.9.0"})
	require.NoError(t, err)
	e.key = resp.AgentKey
	return e
}

func (e *pkgEnv) push(t *testing.T, version, hash string, r *agentproto.PackageReport) agentproto.PushResponse {
	t.Helper()
	resp, err := e.m.Push(context.Background(), e.key, agentproto.PushRequest{AgentID: e.id, Hostname: "h1",
		Version: version, InventoryHash: agentproto.InventoryHash(nil), PackagesHash: hash, Packages: r, SentAt: time.Now()})
	require.NoError(t, err)
	return resp
}

func (e *pkgEnv) hookCalls() ([]string, []bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.hooks...), append([]bool(nil), e.lockFree...)
}

func TestPushStoresPackages(t *testing.T) {
	e := newPkgEnv(t)
	ctx := context.Background()
	r := pkgReport()
	h := agentproto.PackagesHash(r)

	resp := e.push(t, "0.9.0", h, &r)
	require.False(t, resp.NeedPackages)
	got, ok, err := e.st.AgentPackages(ctx, e.id)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, r, got.Report)
	require.Equal(t, h, got.Hash)
	a, err := e.st.AgentByID(ctx, e.id)
	require.NoError(t, err)
	require.Equal(t, h, a.PackagesHash)
	hooks, free := e.hookCalls()
	require.Equal(t, []string{e.id}, hooks)
	require.Equal(t, []bool{true}, free, "the hook runs after the agent's lock is released")
	require.EqualValues(t, 1, e.cs.sets.Load())

	// The same hash without packages: nothing stored, nothing asked.
	resp = e.push(t, "0.9.0", h, nil)
	require.False(t, resp.NeedPackages)
	require.EqualValues(t, 1, e.cs.sets.Load())

	// A resend with the same hash (an agent restart): no store, no hook.
	e.push(t, "0.9.0", h, &r)
	require.EqualValues(t, 1, e.cs.sets.Load())
	hooks, _ = e.hookCalls()
	require.Len(t, hooks, 1)

	// Another hash without packages: central asks for them.
	resp = e.push(t, "0.9.0", "otherhash", nil)
	require.True(t, resp.NeedPackages)
}

func TestPushPackagesDowngrade(t *testing.T) {
	e := newPkgEnv(t)
	ctx := context.Background()
	r := pkgReport()
	e.push(t, "0.9.0", agentproto.PackagesHash(r), &r)

	resp := e.push(t, "0.8.0", "", nil)
	require.False(t, resp.NeedPackages)
	_, ok, err := e.st.AgentPackages(ctx, e.id)
	require.NoError(t, err)
	require.False(t, ok)
	a, err := e.st.AgentByID(ctx, e.id)
	require.NoError(t, err)
	require.Empty(t, a.PackagesHash)
	hooks, _ := e.hookCalls()
	require.Equal(t, []string{e.id, e.id}, hooks)

	e.push(t, "0.8.0", "", nil)
	hooks, _ = e.hookCalls()
	require.Len(t, hooks, 2, "nothing left to delete")
}

func TestPushPackagesOldAgent(t *testing.T) {
	e := newPkgEnv(t)
	r := pkgReport()
	resp := e.push(t, "0.8.0", agentproto.PackagesHash(r), nil)
	require.False(t, resp.NeedPackages)
	resp = e.push(t, "0.8.0", agentproto.PackagesHash(r), &r)
	require.False(t, resp.NeedPackages)
	_, ok, err := e.st.AgentPackages(context.Background(), e.id)
	require.NoError(t, err)
	require.False(t, ok)
	require.EqualValues(t, 0, e.cs.sets.Load())
	hooks, _ := e.hookCalls()
	require.Empty(t, hooks)
}

func TestSupportsPackages(t *testing.T) {
	require.False(t, supportsPackages("0.8.9"))
	require.True(t, supportsPackages("0.9.0"))
	require.True(t, supportsPackages("1.0.0"))
	require.True(t, supportsPackages("dev"))
}

func TestSanitizePackages(t *testing.T) {
	long := strings.Repeat("x", agentproto.MaxPackageField+1)
	r := agentproto.PackageReport{Format: "dpkg", OS: "ubu\x00ntu", Kernel: strings.Repeat("k", 300), Packages: []agentproto.Package{
		{Name: "ok", Version: "1\x01"},
		{Name: long, Version: "1"},
		{Name: "v", Version: long},
		{Name: "s", Version: "1", Source: long},
		{Name: "sv", Version: "1", SourceVersion: long},
		{Name: "a", Version: "1", Arch: strings.Repeat("a", agentproto.MaxPackageArch+1)},
		{Name: "", Version: "1"},
	}}
	got, dropped := sanitizePackages(r)
	require.Equal(t, []agentproto.Package{{Name: "ok", Version: "1�"}}, got.Packages)
	require.Len(t, dropped, 6)
	require.Equal(t, "ubu�ntu", got.OS)
	require.Len(t, got.Kernel, maxPackageReportText)
	require.False(t, got.Truncated)

	many := agentproto.PackageReport{}
	for i := range agentproto.MaxPackages + 1 {
		many.Packages = append(many.Packages, agentproto.Package{Name: fmt.Sprintf("p%d", i), Version: "1"})
	}
	got, dropped = sanitizePackages(many)
	require.Len(t, got.Packages, agentproto.MaxPackages)
	require.True(t, got.Truncated)
	require.Len(t, dropped, 1)
}

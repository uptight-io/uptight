//go:build !windows

package agent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agent/discover"
	"github.com/brandonmc21/uptight/internal/agent/hostres"
	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/check"
)

// fakeClock is a settable clock. Now and Advance lock: the bounded read
// goroutine calls Now too.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

var hostT0 = time.Date(2026, 11, 10, 14, 0, 0, 0, time.UTC)

// copyTree copies hostres/testdata/<name> into a temp dir and returns it.
func copyTree(t *testing.T, name string) string {
	t.Helper()
	dst := t.TempDir()
	require.NoError(t, os.CopyFS(dst, os.DirFS(filepath.Join("hostres", "testdata", name))))
	return dst
}

func hostTree(t *testing.T) string { return copyTree(t, "host") }

// setStat writes a 4-CPU /proc/stat whose aggregate line has busy jiffies
// of user time and total-busy of idle.
func setStat(t *testing.T, root string, busy, total uint64) {
	t.Helper()
	var b strings.Builder
	fmt.Fprintf(&b, "cpu  %d 0 0 %d 0 0 0 0 0 0\n", busy, total-busy)
	for i := range 4 {
		fmt.Fprintf(&b, "cpu%d %d 0 0 %d 0 0 0 0 0 0\n", i, busy/4, (total-busy)/4)
	}
	b.WriteString("intr 12345 0 0\nctxt 999\n")
	require.NoError(t, os.WriteFile(filepath.Join(root, "proc", "stat"), []byte(b.String()), 0o644))
}

// setMem writes /proc/meminfo with 8 GiB total and availKB available.
func setMem(t *testing.T, root string, availKB uint64) {
	t.Helper()
	s := fmt.Sprintf("MemTotal:        8388608 kB\nMemFree:          300000 kB\nMemAvailable:    %d kB\n", availKB)
	require.NoError(t, os.WriteFile(filepath.Join(root, "proc", "meminfo"), []byte(s), 0o644))
}

// fifoTree is a host tree whose proc/stat is a FIFO, so opening it blocks
// until a writer comes. Cleanup opens it for writing to release the reader.
func fifoTree(t *testing.T) string {
	t.Helper()
	root := hostTree(t)
	makeFifo(t, filepath.Join(root, "proc", "stat"))
	return root
}

// makeFifo replaces path (if any) with a FIFO, so opening it blocks until a
// writer comes. Cleanup opens it for writing to release the reader.
func makeFifo(t *testing.T, fifo string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("no FIFOs on windows")
	}
	require.NoError(t, os.MkdirAll(filepath.Dir(fifo), 0o755))
	if err := os.Remove(fifo); err != nil && !os.IsNotExist(err) {
		require.NoError(t, err)
	}
	require.NoError(t, syscall.Mkfifo(fifo, 0o644))
	t.Cleanup(func() {
		done := make(chan struct{})
		go func() {
			if f, err := os.OpenFile(fifo, os.O_WRONLY, 0); err == nil {
				f.Close()
			}
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	})
}

// hostAgent is an agent over newFixture whose host measurements are read
// under root, on a fake clock.
func hostAgent(t *testing.T, root string) (*Agent, *fakeClock) {
	t.Helper()
	fx := newFixture(t, "https://127.0.0.1:1", "")
	clk := &fakeClock{t: hostT0}
	fx.deps.Now, fx.deps.HostClock, fx.deps.ResRoot = clk.Now, clk.Now, root
	a, err := New(fx.cfg, "1.0.0", fx.deps)
	require.NoError(t, err)
	return a, clk
}

func cpuSpec() agentproto.CheckSpec {
	return agentproto.CheckSpec{Name: "web-1:cpu", Kind: "cpu", Target: "cpu",
		Host: &agentproto.HostSpec{WarnPct: 90, CritPct: 98, WindowS: 300, PressureWarnPct: 40}}
}

func runSpec(t *testing.T, spec agentproto.CheckSpec, o *Observer) check.Result {
	t.Helper()
	c, err := BuildChecker(spec, o, nil, ProbeConfig{})
	require.NoError(t, err)
	return c.Run(context.Background())
}

// observeCPU runs n observe passes, 60s apart, busy growing 930 per 1000
// jiffies.
func observeCPU(t *testing.T, a *Agent, clk *fakeClock, root string, from, n int) {
	t.Helper()
	for i := from; i < from+n; i++ {
		if i > 0 {
			clk.Advance(60 * time.Second)
		}
		setStat(t, root, uint64(10000+930*i), uint64(20000+1000*i))
		a.observe(context.Background())
	}
}

func hostItems(inv []agentproto.InventoryItem) []agentproto.InventoryItem {
	var out []agentproto.InventoryItem
	for _, it := range inv {
		if agentproto.IsHostKind(it.Kind) {
			out = append(out, it)
		}
	}
	return out
}

func TestHostThresholdsFallBack(t *testing.T) {
	require.Equal(t, agentproto.DefaultHostSpec("cpu"), hostThresholds("cpu", nil))
	require.Equal(t, agentproto.DefaultHostSpec("memory"), hostThresholds("memory", nil))
	for _, tc := range []struct{ in, want agentproto.HostSpec }{
		{agentproto.HostSpec{WarnPct: 98, CritPct: 90, WindowS: 300, PressureWarnPct: 40},
			agentproto.HostSpec{WarnPct: 90, CritPct: 95, WindowS: 300, PressureWarnPct: 40}},
		{agentproto.HostSpec{WarnPct: 80, CritPct: 90, WindowS: 30, PressureWarnPct: 40},
			agentproto.HostSpec{WarnPct: 80, CritPct: 90, WindowS: 300, PressureWarnPct: 40}},
		{agentproto.HostSpec{WarnPct: 80, CritPct: 90, WindowS: 3600, PressureWarnPct: 40},
			agentproto.HostSpec{WarnPct: 80, CritPct: 90, WindowS: 300, PressureWarnPct: 40}},
		{agentproto.HostSpec{WarnPct: 80, CritPct: 90, WindowS: 300, PressureWarnPct: 101},
			agentproto.HostSpec{WarnPct: 80, CritPct: 90, WindowS: 300, PressureWarnPct: 40}},
		{agentproto.HostSpec{WarnPct: 80, CritPct: 90, WindowS: 120, PressureWarnPct: 0},
			agentproto.HostSpec{WarnPct: 80, CritPct: 90, WindowS: 120, PressureWarnPct: 0}},
	} {
		require.Equal(t, tc.want, hostThresholds("cpu", &tc.in), "%+v", tc.in)
	}
}

func TestObserveSamplesHost(t *testing.T) {
	root := hostTree(t)
	a, clk := hostAgent(t, root)
	a.obs.StaleAfter = 30 * time.Second
	observeCPU(t, a, clk, root, 0, 6)
	r := runSpec(t, cpuSpec(), a.obs)
	require.Equal(t, check.StatusWarning, r.Status, r.Message)
	require.Equal(t, "cpu 93% busy (5m avg, 4 CPUs)", r.Message)
	require.NotNil(t, r.Host)
	require.Equal(t, "host", r.Host.Source)
	require.False(t, r.At.IsZero())
}

func TestHostCheckerWarmUpThenFull(t *testing.T) {
	root := hostTree(t)
	a, clk := hostAgent(t, root)
	a.obs.StaleAfter = 30 * time.Second
	observeCPU(t, a, clk, root, 0, 3)
	r := runSpec(t, cpuSpec(), a.obs)
	require.Equal(t, check.StatusUnknown, r.Status, r.Message)
	require.True(t, strings.HasPrefix(r.Message, "collecting samples: 2m of the 5m window"), r.Message)
	require.NotNil(t, r.Host)
	require.True(t, r.Host.WarmingUp)

	observeCPU(t, a, clk, root, 3, 3)
	r = runSpec(t, cpuSpec(), a.obs)
	require.NotNil(t, r.Host)
	require.False(t, r.Host.WarmingUp, r.Message)
}

func TestHostCheckerStale(t *testing.T) {
	root := hostTree(t)
	a, clk := hostAgent(t, root)
	a.obs.StaleAfter = 30 * time.Second
	a.observe(context.Background())
	clk.Advance(31 * time.Second)
	r := runSpec(t, cpuSpec(), a.obs)
	require.Equal(t, check.StatusUnknown, r.Status, r.Message)
	require.True(t, strings.HasPrefix(r.Message, "samples stale since "), r.Message)
}

func TestHostCheckerNotConfigured(t *testing.T) {
	a, _ := hostAgent(t, "")
	a.observe(context.Background())
	require.Equal(t, 0, a.obs.hostRing.Len())
	r := runSpec(t, cpuSpec(), a.obs)
	require.Equal(t, check.StatusUnknown, r.Status)
	require.Equal(t, "host measurements not configured", r.Message)

	a.discover(context.Background())
	a.mu.Lock()
	inv := a.inventory
	a.mu.Unlock()
	require.NotEmpty(t, inv)
	require.Empty(t, hostItems(inv))
}

func TestSampleHostHungRead(t *testing.T) {
	captureLogs(t)
	old := hostReadTimeout
	hostReadTimeout = 50 * time.Millisecond
	t.Cleanup(func() { hostReadTimeout = old })
	root := fifoTree(t)
	a, _ := hostAgent(t, root)
	for range 2 {
		start := time.Now()
		a.observe(context.Background())
		require.Less(t, time.Since(start), time.Second)
	}
	require.Equal(t, 0, a.obs.hostRing.Len())
	a.obs.logMu.Lock()
	got := a.obs.lastErr["host measurements"]["read"]
	a.obs.logMu.Unlock()
	require.Equal(t, errStillBlocked.Error(), got)
}

func TestObserveSamplesHostOnProcfsError(t *testing.T) {
	captureLogs(t)
	root := hostTree(t)
	a, _ := hostAgent(t, root)
	a.deps.ProcFS = discover.ProcFS{Root: filepath.Join(t.TempDir(), "missing")}
	_, ok := a.observe(context.Background())
	require.False(t, ok)
	require.Equal(t, 1, a.obs.hostRing.Len())
}

func TestDiscoverReportsHostItems(t *testing.T) {
	for _, tc := range []struct{ tree, desc string }{
		{"host", "host"},
		{"cgroup2", "container (cgroup v2)"},
	} {
		t.Run(tc.tree, func(t *testing.T) {
			root := copyTree(t, tc.tree)
			a, _ := hostAgent(t, root)
			a.discover(context.Background())
			a.mu.Lock()
			inv := a.inventory
			a.mu.Unlock()
			require.GreaterOrEqual(t, len(inv), 3)
			for i, k := range []string{"cpu", "memory", "io"} {
				require.Equal(t, agentproto.InventoryItem{Kind: k, Identity: k, Display: k, State: "measured", Description: tc.desc}, inv[i])
			}
			require.Len(t, hostItems(inv), 3)

			fx := newFixture(t, "https://127.0.0.1:1", "")
			fx.deps.ResRoot = root
			res, err := Discover(context.Background(), fx.cfg, fx.deps)
			require.NoError(t, err)
			require.Equal(t, inv[:3], res.Inventory[:3])
			require.Len(t, hostItems(res.Inventory), 3)
		})
	}
}

func TestDiscoverHostInventoryHashStable(t *testing.T) {
	root := hostTree(t)
	a, clk := hostAgent(t, root)
	a.discover(context.Background())
	a.mu.Lock()
	h := a.invHash
	a.mu.Unlock()
	require.NotEmpty(t, h)

	clk.Advance(60 * time.Second)
	setStat(t, root, 50000, 90000)
	setMem(t, root, 100000)
	a.discover(context.Background())
	a.mu.Lock()
	defer a.mu.Unlock()
	require.Equal(t, h, a.invHash)
}

func TestHostModeChangeResetsRing(t *testing.T) {
	root := hostTree(t)
	a, clk := hostAgent(t, root)
	for i := range 3 {
		if i > 0 {
			clk.Advance(10 * time.Second)
		}
		a.observe(context.Background())
	}
	require.Equal(t, 3, a.obs.hostRing.Len())
	require.Equal(t, hostres.ModeHost, a.obs.hostMode.Kind)

	cg := filepath.Join(root, "sys", "fs", "cgroup")
	require.NoError(t, os.WriteFile(filepath.Join(cg, "memory.max"), []byte("536870912\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(cg, "memory.current"), []byte("268435456\n"), 0o644))
	a.discover(context.Background())
	a.obs.mu.RLock()
	kind := a.obs.hostMode.Kind
	a.obs.mu.RUnlock()
	require.Equal(t, hostres.ModeCgroup2, kind)
	require.Equal(t, 1, a.obs.hostRing.Len())
}

// A container starting on the box (a docker-*.scope under system.slice)
// flips HostsContainers only: the window is kept and the new wording used.
func TestHostContainerStartKeepsRing(t *testing.T) {
	root := hostTree(t)
	a, clk := hostAgent(t, root)
	a.obs.StaleAfter = 90 * time.Second
	observeCPU(t, a, clk, root, 0, 6)
	n := a.obs.hostRing.Len()
	require.Equal(t, 6, n)
	a.obs.mu.RLock()
	before := a.obs.hostMode
	a.obs.mu.RUnlock()
	require.False(t, before.HostsContainers)

	scope := filepath.Join(root, "sys", "fs", "cgroup", "system.slice", "docker-x.scope")
	require.NoError(t, os.MkdirAll(scope, 0o755))
	a.discover(context.Background())
	a.obs.mu.RLock()
	after := a.obs.hostMode
	a.obs.mu.RUnlock()
	require.True(t, after.HostsContainers)
	require.Equal(t, n, a.obs.hostRing.Len())
	r := runSpec(t, cpuSpec(), a.obs)
	require.NotNil(t, r.Host)
	require.False(t, r.Host.WarmingUp, r.Message)
	require.Equal(t, check.StatusWarning, r.Status, r.Message)

	// The container stopping flips it back, still keeping the window.
	require.NoError(t, os.Remove(scope))
	a.discover(context.Background())
	a.obs.mu.RLock()
	require.False(t, a.obs.hostMode.HostsContainers)
	a.obs.mu.RUnlock()
	require.Equal(t, n, a.obs.hostRing.Len())
}

// A sample read just before a HostsContainers-only flip is kept.
func TestSampleHostKeepsSampleAcrossContainerFlip(t *testing.T) {
	clk := &fakeClock{t: hostT0}
	o := &Observer{Now: clk.Now}
	m := hostres.Detect(hostTree(t), false)
	o.setHostMode(m)
	s := hostres.Read(m, hostT0)
	flipped := m
	flipped.HostsContainers = !m.HostsContainers
	o.setHostMode(flipped)
	o.addHostSample(m, s)
	require.Equal(t, 1, o.hostRing.Len())
	o.mu.RLock()
	defer o.mu.RUnlock()
	require.Equal(t, flipped, o.hostMode)
}

// Detection in the observe loop is bounded: a hung read on the first pass
// leaves no mode and no sample; a hung redetect keeps the previous mode,
// still samples, and asks again on the next pass.
func TestDetectHostHungRead(t *testing.T) {
	captureLogs(t)
	old := hostReadTimeout
	hostReadTimeout = 50 * time.Millisecond
	t.Cleanup(func() { hostReadTimeout = old })

	t.Run("first pass", func(t *testing.T) {
		root := hostTree(t)
		makeFifo(t, filepath.Join(root, "proc", "1", "environ"))
		a, _ := hostAgent(t, root)
		for range 2 {
			start := time.Now()
			a.observe(context.Background())
			require.Less(t, time.Since(start), time.Second)
		}
		require.False(t, a.obs.hostModeSet())
		require.Equal(t, 0, a.obs.hostRing.Len())
		a.obs.logMu.Lock()
		got := a.obs.lastErr["host detection"]["detect"]
		a.obs.logMu.Unlock()
		require.Equal(t, errStillBlocked.Error(), got)
	})

	t.Run("redetect", func(t *testing.T) {
		root := hostTree(t)
		a, clk := hostAgent(t, root)
		a.observe(context.Background())
		require.True(t, a.obs.hostModeSet())
		a.obs.mu.RLock()
		before := a.obs.hostMode
		a.obs.mu.RUnlock()

		makeFifo(t, filepath.Join(root, "proc", "1", "environ"))
		clk.Advance(10 * time.Second)
		a.redetectHost.Store(true)
		start := time.Now()
		a.observe(context.Background())
		require.Less(t, time.Since(start), time.Second)
		a.obs.mu.RLock()
		require.Equal(t, before, a.obs.hostMode)
		a.obs.mu.RUnlock()
		require.Equal(t, 2, a.obs.hostRing.Len())
		require.True(t, a.redetectHost.Load())
	})
}

func TestSampleHostDropsStaleMode(t *testing.T) {
	clk := &fakeClock{t: hostT0}
	o := &Observer{Now: clk.Now}
	o.setHostMode(hostres.Detect(hostTree(t), false))
	o.mu.RLock()
	m := o.hostMode
	o.mu.RUnlock()
	s := hostres.Read(m, hostT0)
	cg := hostres.Detect(copyTree(t, "cgroup2"), false)
	require.Equal(t, hostres.ModeCgroup2, cg.Kind)
	o.setHostMode(cg)
	o.addHostSample(m, s)
	require.Equal(t, 0, o.hostRing.Len())
}

func TestDiscoverOneShotHungRead(t *testing.T) {
	captureLogs(t)
	old := hostReadTimeout
	hostReadTimeout = 50 * time.Millisecond
	t.Cleanup(func() { hostReadTimeout = old })
	root := fifoTree(t)
	fx := newFixture(t, "https://127.0.0.1:1", "")
	fx.deps.ResRoot = root
	start := time.Now()
	res, err := Discover(context.Background(), fx.cfg, fx.deps)
	require.NoError(t, err)
	require.Less(t, time.Since(start), time.Second)
	require.Empty(t, hostItems(res.Inventory))
}

func TestHandleResultCarriesHost(t *testing.T) {
	a, _ := hostAgent(t, "")
	a.handleResult("web-1:memory", check.Result{Status: check.StatusWarning, Message: "memory 91% used",
		Host: &check.HostInfo{Kind: "memory", Pct: new(91)}})
	batch, _, err := a.buf.Peek(10, 1<<20)
	require.NoError(t, err)
	require.Len(t, batch, 1)
	require.NotNil(t, batch[0].Host)
	require.NotNil(t, batch[0].Host.Pct)
	require.Equal(t, 91, *batch[0].Host.Pct)
}

// failRunner fails the test if any command is run.
type failRunner struct{ t *testing.T }

func (r failRunner) Run(_ context.Context, cmd discover.Cmd) ([]byte, error) {
	r.t.Errorf("host check ran a command: %s %v", cmd.Name, cmd.Args)
	return nil, fmt.Errorf("no commands")
}

func TestHostCheckerRunsNoCommand(t *testing.T) {
	clk := &fakeClock{t: hostT0}
	o := &Observer{Runner: failRunner{t}, Now: clk.Now}
	o.setHostMode(hostres.Detect(hostTree(t), false))
	o.sampleHost(context.Background(), clk.Now())
	clk.Advance(10 * time.Second)
	o.sampleHost(context.Background(), clk.Now())
	require.Equal(t, 2, o.hostRing.Len())
	for _, k := range agentproto.HostKinds {
		spec := agentproto.CheckSpec{Name: "web-1:" + k, Kind: k, Target: k}
		r := runSpec(t, spec, o)
		require.Equal(t, check.StatusUnknown, r.Status, "%s: %s", k, r.Message)
		require.NotNil(t, r.Host, k)
	}
}

func TestBuildCheckerHostKinds(t *testing.T) {
	clk := &fakeClock{t: hostT0}
	o := &Observer{Now: clk.Now}
	o.setHostMode(hostres.Detect(hostTree(t), false))
	o.sampleHost(context.Background(), hostT0)
	for _, k := range agentproto.HostKinds {
		spec := agentproto.CheckSpec{Name: "web-1:" + k, Kind: k, Target: k}
		c, err := BuildChecker(spec, o, nil, ProbeConfig{})
		require.NoError(t, err, k)
		r := c.Run(context.Background())
		require.Equal(t, check.StatusUnknown, r.Status, k)
		require.True(t, strings.HasPrefix(r.Message, "collecting samples: 0s of the 5m window"), "%s: %s", k, r.Message)
	}
}

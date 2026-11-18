package scheduler

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/check"
)

type fakeChecker struct {
	calls   atomic.Int64
	cur     atomic.Int64
	maxCur  atomic.Int64
	sleep   time.Duration
	panicOn any
}

func (f *fakeChecker) Run(ctx context.Context) check.Result {
	f.calls.Add(1)
	n := f.cur.Add(1)
	defer f.cur.Add(-1)
	for {
		m := f.maxCur.Load()
		if n <= m || f.maxCur.CompareAndSwap(m, n) {
			break
		}
	}
	if f.panicOn != nil {
		panic(f.panicOn)
	}
	if f.sleep > 0 {
		time.Sleep(f.sleep)
	}
	return check.Result{Status: check.StatusUp}
}

type collector struct {
	mu  sync.Mutex
	got []check.Result
}

func (c *collector) handle(name string, r check.Result) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.got = append(c.got, r)
}

func job(name string, c check.Checker, version string) Job {
	return Job{Name: name, Interval: 50 * time.Millisecond, Timeout: time.Second, Checker: c, Version: version}
}

func TestSchedulerRunsAndStops(t *testing.T) {
	f := &fakeChecker{}
	col := &collector{}
	s := New(col.handle, 0)
	s.Update([]Job{job("a", f, "v1")})
	time.Sleep(500 * time.Millisecond)
	s.Stop()
	n := f.calls.Load()
	require.GreaterOrEqual(t, n, int64(5))
	require.LessOrEqual(t, n, int64(11))
	time.Sleep(200 * time.Millisecond)
	require.Equal(t, n, f.calls.Load())
	col.mu.Lock()
	defer col.mu.Unlock()
	require.False(t, col.got[0].At.IsZero())
}

func TestSchedulerUpdate(t *testing.T) {
	a1, b, c, a2 := &fakeChecker{}, &fakeChecker{}, &fakeChecker{}, &fakeChecker{}
	s := New(func(string, check.Result) {}, 0)
	defer s.Stop()
	s.Update([]Job{job("a", a1, "v1"), job("b", b, "v1")})
	time.Sleep(200 * time.Millisecond)
	require.Equal(t, []string{"a", "b"}, s.Running())
	require.Positive(t, a1.calls.Load())

	s.Update([]Job{job("a", a2, "v2"), job("c", c, "v1")})
	require.Equal(t, []string{"a", "c"}, s.Running())
	a1n, bn := a1.calls.Load(), b.calls.Load()
	time.Sleep(200 * time.Millisecond)
	require.Equal(t, a1n, a1.calls.Load(), "old a must be stopped")
	require.Equal(t, bn, b.calls.Load(), "b must be stopped")
	require.Positive(t, a2.calls.Load(), "restarted a runs")
	require.Positive(t, c.calls.Load(), "c runs")
}

func TestSchedulerUnchangedJobKeepsRunning(t *testing.T) {
	f := &fakeChecker{}
	s := New(func(string, check.Result) {}, 0)
	defer s.Stop()
	s.Update([]Job{job("a", f, "v1")})
	time.Sleep(120 * time.Millisecond)
	s.Update([]Job{job("a", &fakeChecker{}, "v1")})
	time.Sleep(120 * time.Millisecond)
	require.GreaterOrEqual(t, f.calls.Load(), int64(3))
}

func TestSchedulerUpdateWaitsForInFlight(t *testing.T) {
	f := &fakeChecker{sleep: 150 * time.Millisecond}
	s := New(func(string, check.Result) {}, 0)
	defer s.Stop()
	s.Update([]Job{job("a", f, "v1")})
	require.Eventually(t, func() bool { return f.cur.Load() == 1 }, time.Second, time.Millisecond)
	s.Update(nil)
	require.Equal(t, int64(0), f.cur.Load())
}

func TestSchedulerNoOverlap(t *testing.T) {
	f := &fakeChecker{sleep: 120 * time.Millisecond}
	s := New(func(string, check.Result) {}, 0)
	s.Update([]Job{job("a", f, "v1")})
	time.Sleep(500 * time.Millisecond)
	s.Stop()
	require.Positive(t, f.calls.Load())
	require.Equal(t, int64(1), f.maxCur.Load())
}

func TestSchedulerRecoversPanic(t *testing.T) {
	f := &fakeChecker{panicOn: "boom"}
	col := &collector{}
	s := New(col.handle, 0)
	s.Update([]Job{job("a", f, "v1")})
	require.Eventually(t, func() bool {
		col.mu.Lock()
		defer col.mu.Unlock()
		return len(col.got) > 0
	}, time.Second, 10*time.Millisecond)
	s.Stop()
	col.mu.Lock()
	defer col.mu.Unlock()
	require.Equal(t, check.StatusDown, col.got[0].Status)
	require.True(t, strings.HasPrefix(col.got[0].Message, "internal error: "), col.got[0].Message)
	require.Contains(t, col.got[0].Message, "boom")
}

// blockingChecker blocks each run until release is closed (or ctx is done).
type blockingChecker struct {
	calls   atomic.Int64
	cur     atomic.Int64
	release chan struct{}
}

func newBlockingChecker() *blockingChecker {
	return &blockingChecker{release: make(chan struct{})}
}

func (b *blockingChecker) Run(ctx context.Context) check.Result {
	b.calls.Add(1)
	b.cur.Add(1)
	defer b.cur.Add(-1)
	select {
	case <-b.release:
	case <-ctx.Done():
	}
	return check.Result{Status: check.StatusUp}
}

// slowJob has a 1h interval, so its first scheduled run is at the stagger
// delay fnv32a(name) % 1h (below ~4.3s).
func slowJob(name string, c check.Checker) Job {
	return Job{Name: name, Interval: time.Hour, Timeout: time.Second, Checker: c, Version: "v1"}
}

func (c *collector) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.got)
}

func TestSchedulerRunNowRunsAtOnce(t *testing.T) {
	start := time.Now()
	f := &fakeChecker{}
	col := &collector{}
	s := New(col.handle, 0)
	// "a" is first scheduled at 3.83s after start.
	s.Update([]Job{slowJob("a", f)})
	require.Equal(t, []string{"a"}, s.RunNow([]string{"a", "nope", "a"}))
	require.Eventually(t, func() bool { return col.len() == 1 && f.calls.Load() == 1 }, time.Second, 5*time.Millisecond)
	col.mu.Lock()
	require.False(t, col.got[0].At.IsZero())
	col.mu.Unlock()
	s.Stop()
	require.Less(t, time.Since(start), 3500*time.Millisecond, "the run must not be the scheduled one")
}

func TestSchedulerRunNowSkipsInFlight(t *testing.T) {
	start := time.Now()
	b := newBlockingChecker()
	col := &collector{}
	s := New(col.handle, 0)
	defer s.Stop()
	// "a" is first scheduled at 3.83s after start.
	s.Update([]Job{slowJob("a", b)})
	require.Equal(t, []string{"a"}, s.RunNow([]string{"a"}))
	require.Eventually(t, func() bool { return b.cur.Load() == 1 }, time.Second, time.Millisecond)
	require.Nil(t, s.RunNow([]string{"a"}), "a run in flight is skipped")

	close(b.release)
	require.Eventually(t, func() bool { return col.len() == 1 }, time.Second, time.Millisecond)
	// A request accepted just after the run ended is never dropped.
	deadline := time.Now().Add(time.Second)
	var got []string
	for got == nil && time.Now().Before(deadline) {
		got = s.RunNow([]string{"a"})
	}
	require.Equal(t, []string{"a"}, got)
	require.Eventually(t, func() bool { return b.calls.Load() == 2 }, time.Second, time.Millisecond)
	require.Eventually(t, func() bool { return col.len() == 2 }, time.Second, time.Millisecond)
	time.Sleep(200 * time.Millisecond)
	require.Equal(t, int64(2), b.calls.Load(), "the request skipped while in flight queued nothing")
	require.Less(t, time.Since(start), 3500*time.Millisecond)
}

func TestSchedulerRunNowNoOverlap(t *testing.T) {
	f := &fakeChecker{sleep: 30 * time.Millisecond}
	s := New(func(string, check.Result) {}, 0)
	s.Update([]Job{job("fast", f, "v1")})
	for range 100 {
		s.RunNow([]string{"fast"})
		time.Sleep(3 * time.Millisecond)
	}
	s.Stop()
	require.Positive(t, f.calls.Load())
	require.Equal(t, int64(1), f.maxCur.Load())
}

func TestSchedulerRunNowDuringInitialDelay(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the 3.83s stagger delay of job a")
	}
	f := &fakeChecker{}
	s := New(func(string, check.Result) {}, 0)
	defer s.Stop()
	s.Update([]Job{slowJob("a", f)})
	require.Equal(t, []string{"a"}, s.RunNow([]string{"a"}))
	require.Eventually(t, func() bool { return f.calls.Load() == 1 }, time.Second, 5*time.Millisecond)
	// The staggered first run at 3.83s still happens.
	require.Eventually(t, func() bool { return f.calls.Load() == 2 }, 6*time.Second, 10*time.Millisecond)
	time.Sleep(300 * time.Millisecond)
	require.Equal(t, int64(2), f.calls.Load())
}

func TestSchedulerRunNowDrainsDelayFiredDuringRun(t *testing.T) {
	b := newBlockingChecker()
	col := &collector{}
	s := New(col.handle, 0)
	defer s.Stop()
	// "fast" with a 1h interval is first scheduled at 43ms after start.
	s.Update([]Job{slowJob("fast", b)})
	require.Equal(t, []string{"fast"}, s.RunNow([]string{"fast"}))
	time.Sleep(300 * time.Millisecond) // the delay timer fires during the blocked run
	close(b.release)
	require.Eventually(t, func() bool { return col.len() == 1 }, time.Second, time.Millisecond)
	time.Sleep(500 * time.Millisecond)
	require.Equal(t, int64(1), b.calls.Load(), "the scheduled first run that fired during the triggered run is skipped")
}

func TestSchedulerRunNowAfterStop(t *testing.T) {
	f := &fakeChecker{}
	col := &collector{}
	s := New(col.handle, 0)
	s.Update([]Job{slowJob("a", f)})
	s.Stop()
	require.Nil(t, s.RunNow([]string{"a"}))
	time.Sleep(100 * time.Millisecond)
	require.Equal(t, 0, col.len())
}

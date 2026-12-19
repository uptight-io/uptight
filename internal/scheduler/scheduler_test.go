package scheduler

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/check"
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

type seqChecker struct {
	mu      sync.Mutex
	results []check.Result
	times   []time.Time
}

func (c *seqChecker) Run(context.Context) check.Result {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.times = append(c.times, time.Now())
	if len(c.results) == 0 {
		return check.Result{Status: check.StatusUp}
	}
	r := c.results[0]
	if len(c.results) > 1 {
		c.results = c.results[1:]
	}
	return r
}

func TestSchedulerRetryInterval(t *testing.T) {
	t.Run("down retries faster and recovers to interval", func(t *testing.T) {
		// "fast" has fnv32a("fast") % 240ms == ~43ms or <= 240ms; use short interval + retry.
		c := &seqChecker{results: []check.Result{
			{Status: check.StatusDown, Message: "down 1"},
			{Status: check.StatusDown, Message: "down 2"},
			{Status: check.StatusDown, Message: "down 3"},
			{Status: check.StatusUp},
		}}
		s := New(func(string, check.Result) {}, 0)
		defer s.Stop()
		s.Update([]Job{{
			Name:          "fast",
			Interval:      250 * time.Millisecond,
			RetryInterval: 40 * time.Millisecond,
			Timeout:       time.Second,
			Checker:       c,
			Version:       "v1",
		}})

		require.Eventually(t, func() bool {
			c.mu.Lock()
			defer c.mu.Unlock()
			return len(c.times) >= 5
		}, 3*time.Second, 5*time.Millisecond)

		c.mu.Lock()
		ts := append([]time.Time(nil), c.times...)
		c.mu.Unlock()

		// Runs 0->1, 1->2, 2->3 followed StatusDown -> ~40ms retry gaps (well under 250ms).
		for i := 1; i <= 3; i++ {
			require.Less(t, ts[i].Sub(ts[i-1]), 140*time.Millisecond, "down retry gap %d", i)
		}
		// Run 3 returned StatusUp -> run 3->4 waited normal ~250ms interval.
		require.GreaterOrEqual(t, ts[4].Sub(ts[3]), 180*time.Millisecond, "recovered interval gap")
	})

	t.Run("warning and unknown never trigger retry_interval", func(t *testing.T) {
		c := &seqChecker{results: []check.Result{
			{Status: check.StatusWarning, Message: "slow"},
			{Status: check.StatusUnknown, Message: "no data"},
			{Status: check.StatusUp},
		}}
		s := New(func(string, check.Result) {}, 0)
		defer s.Stop()
		s.Update([]Job{{
			Name:          "fast",
			Interval:      180 * time.Millisecond,
			RetryInterval: 30 * time.Millisecond,
			Timeout:       time.Second,
			Checker:       c,
			Version:       "v1",
		}})

		require.Eventually(t, func() bool {
			c.mu.Lock()
			defer c.mu.Unlock()
			return len(c.times) >= 3
		}, 3*time.Second, 5*time.Millisecond)

		c.mu.Lock()
		ts := append([]time.Time(nil), c.times...)
		c.mu.Unlock()
		require.GreaterOrEqual(t, ts[1].Sub(ts[0]), 130*time.Millisecond, "warning keeps interval")
		require.GreaterOrEqual(t, ts[2].Sub(ts[1]), 130*time.Millisecond, "unknown keeps interval")
	})

	t.Run("update restarts job when retry_interval changes", func(t *testing.T) {
		f1, f2 := &fakeChecker{}, &fakeChecker{}
		s := New(func(string, check.Result) {}, 0)
		defer s.Stop()
		s.Update([]Job{{Name: "a", Interval: 50 * time.Millisecond, RetryInterval: 20 * time.Millisecond, Timeout: time.Second, Checker: f1, Version: "v1"}})
		require.Eventually(t, func() bool { return f1.calls.Load() >= 1 }, time.Second, 5*time.Millisecond)

		s.Update([]Job{{Name: "a", Interval: 50 * time.Millisecond, RetryInterval: 10 * time.Millisecond, Timeout: time.Second, Checker: f2, Version: "v1"}})
		oldCalls := f1.calls.Load()
		require.Eventually(t, func() bool { return f2.calls.Load() >= 1 }, time.Second, 5*time.Millisecond)
		require.Equal(t, oldCalls, f1.calls.Load(), "old job stopped on RetryInterval change")
	})
}

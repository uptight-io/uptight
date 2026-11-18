package ha

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/store"
)

// fakeClock is a manually advanced clock.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{t: time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)} }

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// fakeStore answers each lease call with a scripted function and records the
// calls it saw. A nil function answers "not ours" without error.
type fakeStore struct {
	mu    sync.Mutex
	calls []string

	acquire func(ctx context.Context) (int64, bool, error)
	renew   func(ctx context.Context, holder string, epoch int64) (bool, error)
	release func(ctx context.Context, holder string, epoch int64) error
	info    func(ctx context.Context) (store.Lease, bool, error)

	renewArgs   []store.Fence
	releaseArgs []store.Fence
}

func (f *fakeStore) record(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, name)
}

func (f *fakeStore) AcquireLease(ctx context.Context, _, _, _ string, _ time.Duration) (int64, bool, error) {
	f.record("acquire")
	if f.acquire == nil {
		return 0, false, nil
	}
	return f.acquire(ctx)
}

func (f *fakeStore) RenewLease(ctx context.Context, holder string, epoch int64, _ time.Duration) (bool, error) {
	f.record("renew")
	f.mu.Lock()
	f.renewArgs = append(f.renewArgs, store.Fence{Holder: holder, Epoch: epoch})
	f.mu.Unlock()
	if f.renew == nil {
		return true, nil
	}
	return f.renew(ctx, holder, epoch)
}

func (f *fakeStore) ReleaseLease(ctx context.Context, holder string, epoch int64) error {
	f.record("release")
	f.mu.Lock()
	f.releaseArgs = append(f.releaseArgs, store.Fence{Holder: holder, Epoch: epoch})
	f.mu.Unlock()
	if f.release == nil {
		return nil
	}
	return f.release(ctx, holder, epoch)
}

func (f *fakeStore) LeaseInfo(ctx context.Context) (store.Lease, bool, error) {
	f.record("info")
	if f.info == nil {
		return store.Lease{}, false, nil
	}
	return f.info(ctx)
}

func (f *fakeStore) snapshot() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func (f *fakeStore) count(names ...string) int {
	n := 0
	for _, c := range f.snapshot() {
		for _, name := range names {
			if c == name {
				n++
			}
		}
	}
	return n
}

func electedAt(epoch int64) func(context.Context) (int64, bool, error) {
	return func(context.Context) (int64, bool, error) { return epoch, true, nil }
}

func newTestElector(fs *fakeStore, clk *fakeClock, ttl, renew time.Duration) *Elector {
	c := Config{Store: fs, Node: "n1", Addr: "http://n1:8080", TTL: ttl, Renew: renew}
	if clk != nil {
		c.Now = clk.now
	}
	return New(c)
}

func TestMargin(t *testing.T) {
	require.Equal(t, 3*time.Second, Margin(10*time.Second))
	require.Equal(t, 300*time.Millisecond, Margin(900*time.Millisecond))
}

func TestHolderFormat(t *testing.T) {
	e := newTestElector(&fakeStore{}, nil, 10*time.Second, 2*time.Second)
	require.Regexp(t, `^n1/[0-9a-f]{16}$`, e.Holder())
	require.NotEqual(t, e.Holder(), newTestElector(&fakeStore{}, nil, 10*time.Second, 2*time.Second).Holder())
}

func TestStepAcquiresWhenFree(t *testing.T) {
	fs := &fakeStore{acquire: electedAt(1)}
	e := newTestElector(fs, newFakeClock(), 10*time.Second, 2*time.Second)

	require.Equal(t, edgeElected, e.step(context.Background()))
	f, ok := e.Leader()
	require.True(t, ok)
	require.Equal(t, store.Fence{Holder: e.Holder(), Epoch: 1}, f)
	l, ok := e.Known()
	require.True(t, ok)
	require.Equal(t, e.Holder(), l.Holder)
	require.Equal(t, "http://n1:8080", l.Addr)
}

func TestStepFollowerWhenHeld(t *testing.T) {
	clk := newFakeClock()
	t0 := clk.now()
	fs := &fakeStore{
		info: func(context.Context) (store.Lease, bool, error) {
			return store.Lease{Holder: "x/1", Addr: "http://x:8080", ExpiresAt: t0.Add(5 * time.Second), DBNow: t0}, true, nil
		},
	}
	e := newTestElector(fs, clk, 10*time.Second, 2*time.Second)

	require.Equal(t, edgeNone, e.step(context.Background()))
	_, ok := e.Leader()
	require.False(t, ok)
	l, ok := e.Known()
	require.True(t, ok)
	require.Equal(t, "http://x:8080", l.Addr)

	clk.advance(10 * time.Second)
	_, ok = e.Known()
	require.False(t, ok)
}

func TestStepFollowerIgnoresExpiredLease(t *testing.T) {
	clk := newFakeClock()
	t0 := clk.now()
	fs := &fakeStore{
		acquire: func(context.Context) (int64, bool, error) { return 0, false, errors.New("db down") },
		info: func(context.Context) (store.Lease, bool, error) {
			return store.Lease{Holder: "x/1", Addr: "http://x:8080", ExpiresAt: t0, DBNow: t0.Add(time.Second)}, true, nil
		},
	}
	e := newTestElector(fs, clk, 10*time.Second, 2*time.Second)
	require.Equal(t, edgeNone, e.step(context.Background()))
	_, ok := e.Known()
	require.False(t, ok)
}

func TestStepRenewErrorWithinGrace(t *testing.T) {
	clk := newFakeClock()
	fs := &fakeStore{acquire: electedAt(1)}
	e := newTestElector(fs, clk, 10*time.Second, 2*time.Second)
	require.Equal(t, edgeElected, e.step(context.Background()))

	fs.renew = func(context.Context, string, int64) (bool, error) { return false, errors.New("db down") }
	clk.advance(6900 * time.Millisecond)
	require.Equal(t, edgeNone, e.step(context.Background()))
	_, ok := e.Leader()
	require.True(t, ok)

	clk.advance(100 * time.Millisecond)
	require.Equal(t, edgeDemoted, e.step(context.Background()))
	_, ok = e.Leader()
	require.False(t, ok)
}

func TestStepRenewRefusedDemotes(t *testing.T) {
	clk := newFakeClock()
	fs := &fakeStore{acquire: electedAt(1)}
	e := newTestElector(fs, clk, 10*time.Second, 2*time.Second)
	require.Equal(t, edgeElected, e.step(context.Background()))

	fs.renew = func(context.Context, string, int64) (bool, error) { return false, nil }
	require.Equal(t, edgeDemoted, e.step(context.Background()))
	_, ok := e.Leader()
	require.False(t, ok)
}

func TestLeaderLapsesWithoutSteps(t *testing.T) {
	clk := newFakeClock()
	fs := &fakeStore{acquire: electedAt(1)}
	e := newTestElector(fs, clk, 10*time.Second, 2*time.Second)
	require.Equal(t, edgeElected, e.step(context.Background()))

	clk.advance(6999 * time.Millisecond)
	_, ok := e.Leader()
	require.True(t, ok)
	clk.advance(time.Millisecond)
	_, ok = e.Leader()
	require.False(t, ok)
	_, ok = e.Known()
	require.False(t, ok)
}

func TestRenewedAtIsSendTime(t *testing.T) {
	clk := newFakeClock()
	fs := &fakeStore{acquire: electedAt(1)}
	e := newTestElector(fs, clk, 10*time.Second, 2*time.Second)
	require.Equal(t, edgeElected, e.step(context.Background()))

	clk.advance(5 * time.Second)
	sent := clk.now()
	fs.renew = func(context.Context, string, int64) (bool, error) {
		clk.advance(2 * time.Second)
		return true, nil
	}
	require.Equal(t, edgeNone, e.step(context.Background()))

	// The answer came at sent+2s; the lease is counted from sent.
	clk.advance(sent.Add(7*time.Second - time.Millisecond).Sub(clk.now()))
	_, ok := e.Leader()
	require.True(t, ok)
	clk.advance(time.Millisecond)
	_, ok = e.Leader()
	require.False(t, ok, "Leader must lapse at sent+7s, not answered+7s")
}

func TestReleaseCooldown(t *testing.T) {
	clk := newFakeClock()
	fs := &fakeStore{acquire: electedAt(1)}
	e := newTestElector(fs, clk, 10*time.Second, 2*time.Second)
	require.Equal(t, edgeElected, e.step(context.Background()))

	require.NoError(t, e.Release(context.Background()))
	require.Equal(t, []store.Fence{{Holder: e.Holder(), Epoch: 1}}, fs.releaseArgs)
	_, ok := e.Leader()
	require.False(t, ok)

	before := fs.count("acquire")
	clk.advance(9 * time.Second)
	require.Equal(t, edgeNone, e.step(context.Background()))
	require.Equal(t, before, fs.count("acquire"), "no acquire during the cooldown")

	clk.advance(time.Second)
	require.Equal(t, edgeElected, e.step(context.Background()))
	require.Equal(t, before+1, fs.count("acquire"))
}

func TestReleaseWhenFollowerMakesNoCall(t *testing.T) {
	fs := &fakeStore{}
	e := newTestElector(fs, newFakeClock(), 10*time.Second, 2*time.Second)
	require.NoError(t, e.Release(context.Background()))
	require.Zero(t, fs.count("release"))
}

func TestTryAcquireRecordsLeader(t *testing.T) {
	var elected atomic.Int32
	fs := &fakeStore{acquire: electedAt(3)}
	e := New(Config{
		Store: fs, Node: "n1", Addr: "http://n1:8080", TTL: 10 * time.Second, Renew: 2 * time.Second,
		Now:       newFakeClock().now,
		OnElected: func(store.Fence) { elected.Add(1) },
	})

	f, ok, err := e.TryAcquire(context.Background())
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, store.Fence{Holder: e.Holder(), Epoch: 3}, f)
	lf, ok := e.Leader()
	require.True(t, ok)
	require.Equal(t, f, lf)

	before := fs.count("acquire")
	require.Equal(t, edgeNone, e.step(context.Background()))
	require.Equal(t, []store.Fence{{Holder: e.Holder(), Epoch: 3}}, fs.renewArgs)
	require.Equal(t, before, fs.count("acquire"))
	require.Zero(t, elected.Load(), "TryAcquire queues no OnElected")
}

func TestTryAcquireNotFree(t *testing.T) {
	fs := &fakeStore{}
	e := newTestElector(fs, newFakeClock(), 10*time.Second, 2*time.Second)
	_, ok, err := e.TryAcquire(context.Background())
	require.NoError(t, err)
	require.False(t, ok)
	_, ok = e.Leader()
	require.False(t, ok)

	fs.acquire = func(context.Context) (int64, bool, error) { return 0, false, errors.New("boom") }
	_, ok, err = e.TryAcquire(context.Background())
	require.Error(t, err)
	require.False(t, ok)
}

func TestReleaseDuringRenew(t *testing.T) {
	unblock := make(chan struct{})
	renewing := make(chan struct{})
	fs := &fakeStore{acquire: electedAt(1)}
	e := newTestElector(fs, nil, 10*time.Second, 200*time.Millisecond)
	ctx := context.Background()
	require.Equal(t, edgeElected, e.step(ctx))

	fs.renew = func(ctx context.Context, _ string, _ int64) (bool, error) {
		close(renewing)
		select {
		case <-unblock:
			return true, nil
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}
	stepDone := make(chan edge, 1)
	go func() { stepDone <- e.step(ctx) }()
	<-renewing

	releaseDone := make(chan error, 1)
	go func() { releaseDone <- e.Release(ctx) }()
	time.Sleep(50 * time.Millisecond)
	select {
	case <-releaseDone:
		t.Fatal("Release returned while a step was in flight")
	default:
	}
	close(unblock)

	require.Equal(t, edgeNone, <-stepDone)
	require.NoError(t, <-releaseDone)
	_, ok := e.Leader()
	require.False(t, ok)

	calls := fs.snapshot()
	require.Equal(t, []string{"acquire", "renew", "release"}, calls)

	fs.renew = nil
	require.Equal(t, edgeNone, e.step(ctx))
	require.Equal(t, edgeNone, e.step(ctx))
	require.Equal(t, 1, fs.count("renew"), "no renew during the cooldown")
	require.Equal(t, 1, fs.count("acquire"), "no acquire during the cooldown")
	require.Equal(t, 1, fs.count("release"))
}

func TestOnTickDoesNotDelayStep(t *testing.T) {
	fs := &fakeStore{acquire: electedAt(1)}
	var running, maxRunning atomic.Int32
	e := New(Config{
		Store: fs, Node: "n1", Addr: "http://n1:8080", TTL: 900 * time.Millisecond, Renew: 50 * time.Millisecond,
		OnTick: func(context.Context, bool) {
			n := running.Add(1)
			for {
				m := maxRunning.Load()
				if n <= m || maxRunning.CompareAndSwap(m, n) {
					break
				}
			}
			time.Sleep(300 * time.Millisecond)
			running.Add(-1)
		},
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.Run(ctx); close(done) }()

	time.Sleep(400 * time.Millisecond)
	require.GreaterOrEqual(t, fs.count("renew", "acquire"), 5)
	cancel()
	<-done
	require.Equal(t, int32(1), maxRunning.Load(), "OnTick never runs twice at once")
}

func TestOnTickSeesLeadership(t *testing.T) {
	fs := &fakeStore{acquire: electedAt(1)}
	seen := make(chan bool, 1)
	e := New(Config{
		Store: fs, Node: "n1", Addr: "http://n1:8080", TTL: 900 * time.Millisecond, Renew: 50 * time.Millisecond,
		OnTick: func(ctx context.Context, leader bool) {
			_, hasDeadline := ctx.Deadline()
			if hasDeadline {
				select {
				case seen <- leader:
				default:
				}
			}
		},
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.Run(ctx)
	select {
	case leader := <-seen:
		require.True(t, leader)
	case <-time.After(time.Second):
		t.Fatal("OnTick not called with a bounded context")
	}
}

func TestStepTimesOutHungStore(t *testing.T) {
	fs := &fakeStore{
		acquire: func(ctx context.Context) (int64, bool, error) {
			<-ctx.Done()
			return 0, false, ctx.Err()
		},
	}
	e := newTestElector(fs, nil, 900*time.Millisecond, 50*time.Millisecond)
	start := time.Now()
	require.Equal(t, edgeNone, e.step(context.Background()))
	require.Less(t, time.Since(start), 500*time.Millisecond)
}

func TestCallbacksRunInOrderOffLoop(t *testing.T) {
	var acquires atomic.Int32
	fs := &fakeStore{}
	fs.acquire = func(context.Context) (int64, bool, error) {
		n := acquires.Add(1)
		return int64(n), true, nil
	}
	var refused atomic.Bool
	fs.renew = func(context.Context, string, int64) (bool, error) {
		// The first renew is refused; later ones succeed.
		return !refused.CompareAndSwap(false, true), nil
	}

	var mu sync.Mutex
	var order []string
	var during int
	record := func(s string) {
		mu.Lock()
		defer mu.Unlock()
		order = append(order, s)
	}
	var first atomic.Bool
	e := New(Config{
		Store: fs, Node: "n1", Addr: "http://n1:8080", TTL: 900 * time.Millisecond, Renew: 50 * time.Millisecond,
		OnElected: func(store.Fence) {
			record("elected")
			if first.CompareAndSwap(false, true) {
				before := fs.count("renew", "acquire")
				time.Sleep(300 * time.Millisecond)
				mu.Lock()
				during = fs.count("renew", "acquire") - before
				mu.Unlock()
			}
		},
		OnDemoted: func() { record("demoted") },
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.Run(ctx); close(done) }()

	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(order) >= 3
	}, 2*time.Second, 10*time.Millisecond)
	cancel()
	<-done

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []string{"elected", "demoted", "elected"}, order)
	require.GreaterOrEqual(t, during, 2)
}

func TestRunReturnsAfterCallbackInProgress(t *testing.T) {
	fs := &fakeStore{acquire: electedAt(1)}
	started := make(chan struct{})
	var finished atomic.Bool
	e := New(Config{
		Store: fs, Node: "n1", Addr: "http://n1:8080", TTL: 900 * time.Millisecond, Renew: 50 * time.Millisecond,
		OnElected: func(store.Fence) {
			close(started)
			time.Sleep(200 * time.Millisecond)
			finished.Store(true)
		},
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.Run(ctx); close(done) }()
	<-started
	cancel()
	<-done
	require.True(t, finished.Load())
}

func TestReleaseCooldownStillReadsLease(t *testing.T) {
	clk := newFakeClock()
	fs := &fakeStore{acquire: electedAt(1)}
	e := newTestElector(fs, clk, 10*time.Second, 2*time.Second)
	require.Equal(t, edgeElected, e.step(context.Background()))
	require.NoError(t, e.Release(context.Background()))

	t0 := clk.now()
	fs.info = func(context.Context) (store.Lease, bool, error) {
		return store.Lease{Holder: "x/1", Addr: "http://x:8080", ExpiresAt: t0.Add(10 * time.Second), DBNow: t0}, true, nil
	}
	before := fs.count("acquire")
	require.Equal(t, edgeNone, e.step(context.Background()))
	require.Equal(t, before, fs.count("acquire"), "no acquire during the cooldown")
	l, ok := e.Known()
	require.True(t, ok, "the lease is read during the cooldown")
	require.Equal(t, "http://x:8080", l.Addr)
}

func TestReleaseFenceOnlyReleasesThatTerm(t *testing.T) {
	clk := newFakeClock()
	fs := &fakeStore{acquire: electedAt(2)}
	e := newTestElector(fs, clk, 10*time.Second, 2*time.Second)
	require.Equal(t, edgeElected, e.step(context.Background()))

	// The failed promotion was for epoch 1; the elector now leads epoch 2.
	require.NoError(t, e.ReleaseFence(context.Background(), store.Fence{Holder: e.Holder(), Epoch: 1}))
	require.Zero(t, fs.count("release"))
	f, ok := e.Leader()
	require.True(t, ok, "a newer term is kept")
	require.Equal(t, int64(2), f.Epoch)

	require.NoError(t, e.ReleaseFence(context.Background(), f))
	require.Equal(t, []store.Fence{f}, fs.releaseArgs)
	_, ok = e.Leader()
	require.False(t, ok)
	// A follower (or a released term) makes no call and sets no cooldown.
	require.NoError(t, e.ReleaseFence(context.Background(), f))
	require.Equal(t, 1, fs.count("release"))
}

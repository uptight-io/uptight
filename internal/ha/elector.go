// Package ha elects one leader among the uptight server nodes that share a
// database. The leader holds the leader_lease row; its epoch is the fencing
// token that every notification write checks.
package ha

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"sync"
	"sync/atomic"
	"time"

	"github.com/brandonmc21/uptight/internal/store"
)

// LeaseStore is the part of the store the elector uses.
type LeaseStore interface {
	AcquireLease(ctx context.Context, holder, node, addr string, ttl time.Duration) (int64, bool, error)
	RenewLease(ctx context.Context, holder string, epoch int64, ttl time.Duration) (bool, error)
	ReleaseLease(ctx context.Context, holder string, epoch int64) error
	LeaseInfo(ctx context.Context) (store.Lease, bool, error)
}

// Config configures an Elector.
type Config struct {
	Store      LeaseStore
	Node, Addr string
	TTL, Renew time.Duration
	// OnElected and OnDemoted run in order on one callback goroutine, never
	// on the renew loop.
	OnElected func(f store.Fence)
	OnDemoted func()
	// OnTick runs after every step on its own goroutine, with ctx bounded by
	// Renew. A tick is skipped while the previous OnTick is still running.
	OnTick func(ctx context.Context, leader bool)
	// Now is the clock; nil means time.Now (monotonic).
	Now func() time.Time
}

type edge int

const (
	edgeNone edge = iota
	edgeElected
	edgeDemoted
)

// Elector runs the acquire/renew loop for one node.
type Elector struct {
	c      Config
	holder string
	now    func() time.Time

	// stepMu serialises step, TryAcquire and Release, each across its query
	// and its state update.
	stepMu sync.Mutex

	mu            sync.Mutex // guards the fields below
	leader        bool
	fence         store.Fence
	electedAt     time.Time
	renewedAt     time.Time // when the last successful acquire or renew was sent
	known         store.Lease
	knownOK       bool
	knownAt       time.Time
	cooldownUntil time.Time
}

// New returns an Elector whose holder is Node + "/" + 16 random hex chars.
// It panics when TTL or Renew is not positive.
func New(c Config) *Elector {
	if c.TTL <= 0 || c.Renew <= 0 {
		panic("ha: TTL and Renew must be positive")
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("ha: random holder: " + err.Error())
	}
	now := c.Now
	if now == nil {
		now = time.Now
	}
	return &Elector{c: c, holder: c.Node + "/" + hex.EncodeToString(b[:]), now: now}
}

// Margin is how much of its lease a leader keeps in hand: it stops acting as
// leader once only this much remains. It is min(3s, ttl/3).
func Margin(ttl time.Duration) time.Duration {
	return min(3*time.Second, ttl/3)
}

// Holder is this node's lease holder name.
func (e *Elector) Holder() string { return e.holder }

// TryAcquire makes one acquisition attempt and records the outcome as step
// would, without queuing OnElected.
func (e *Elector) TryAcquire(ctx context.Context) (store.Fence, bool, error) {
	e.stepMu.Lock()
	defer e.stepMu.Unlock()
	f, ok, err := e.acquire(ctx)
	return f, ok, err
}

// acquire runs AcquireLease and records leadership on success. The caller
// holds stepMu.
func (e *Elector) acquire(ctx context.Context) (store.Fence, bool, error) {
	qctx, cancel := context.WithTimeout(ctx, e.c.Renew)
	defer cancel()
	sent := e.now()
	epoch, ok, err := e.c.Store.AcquireLease(qctx, e.holder, e.c.Node, e.c.Addr, e.c.TTL)
	if err != nil || !ok {
		return store.Fence{}, false, err
	}
	f := store.Fence{Holder: e.holder, Epoch: epoch}
	e.mu.Lock()
	e.leader, e.fence, e.electedAt, e.renewedAt = true, f, sent, sent
	e.mu.Unlock()
	return f, true, nil
}

// step is one turn of the loop: a leader renews, a follower tries to acquire
// and otherwise caches the current lease.
func (e *Elector) step(ctx context.Context) edge {
	e.stepMu.Lock()
	defer e.stepMu.Unlock()

	e.mu.Lock()
	leader, f, cooldown := e.leader, e.fence, e.cooldownUntil
	e.mu.Unlock()

	if leader {
		qctx, cancel := context.WithTimeout(ctx, e.c.Renew)
		sent := e.now()
		ok, err := e.c.Store.RenewLease(qctx, f.Holder, f.Epoch, e.c.TTL)
		cancel()
		e.mu.Lock()
		defer e.mu.Unlock()
		switch {
		case err == nil && ok:
			e.renewedAt = sent
			return edgeNone
		case err == nil:
			e.leader = false
			return edgeDemoted
		case e.now().Sub(e.renewedAt) >= e.c.TTL-Margin(e.c.TTL):
			e.leader = false
			return edgeDemoted
		default:
			return edgeNone
		}
	}

	// During the cooldown after Release only the acquire is skipped: the
	// lease is still read, so Known (and forwarding) follows the node that
	// took over.
	if !e.now().Before(cooldown) {
		if _, ok, _ := e.acquire(ctx); ok {
			return edgeElected
		}
	}
	qctx, cancel := context.WithTimeout(ctx, e.c.Renew)
	defer cancel()
	sent := e.now()
	l, found, err := e.c.Store.LeaseInfo(qctx)
	if err != nil {
		return edgeNone
	}
	e.mu.Lock()
	e.known, e.knownOK, e.knownAt = l, found, sent
	e.mu.Unlock()
	return edgeNone
}

// leading reports whether this node leads and its lease is not yet within
// Margin of expiry. The caller holds mu.
func (e *Elector) leading() bool {
	return e.leader && e.now().Sub(e.renewedAt) < e.c.TTL-Margin(e.c.TTL)
}

// Leader returns this node's fence while it leads. It turns false once the
// lease is within Margin of expiry even if the loop is stuck.
func (e *Elector) Leader() (store.Fence, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.leading() {
		return store.Fence{}, false
	}
	return e.fence, true
}

// Known returns the current lease as this node last saw it: its own while it
// leads, otherwise the last lease read, while it is younger than TTL and was
// live when read. Times in this node's own lease are on the local clock.
func (e *Elector) Known() (store.Lease, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.leading() {
		now := e.now()
		return store.Lease{
			Holder: e.holder, Node: e.c.Node, Addr: e.c.Addr, Epoch: e.fence.Epoch,
			AcquiredAt: e.electedAt, RenewedAt: e.renewedAt, ExpiresAt: e.renewedAt.Add(e.c.TTL), DBNow: now,
		}, true
	}
	if e.knownOK && e.now().Sub(e.knownAt) < e.c.TTL && e.known.Valid() {
		return e.known, true
	}
	return store.Lease{}, false
}

// Release gives up the lease if this node holds it, without calling
// OnDemoted, and stops this node acquiring again for one TTL. It waits for a
// step in flight, so no renew lands after it.
func (e *Elector) Release(ctx context.Context) error {
	e.stepMu.Lock()
	defer e.stepMu.Unlock()
	return e.releaseLocked(ctx, nil)
}

// ReleaseFence is Release limited to the term of f: it does nothing unless
// this node still leads under f. A promotion that failed for f uses it, so it
// never gives up a newer term the elector won while the promotion ran.
func (e *Elector) ReleaseFence(ctx context.Context, f store.Fence) error {
	e.stepMu.Lock()
	defer e.stepMu.Unlock()
	return e.releaseLocked(ctx, &f)
}

// releaseLocked is the body of Release (only nil) and ReleaseFence. The
// caller holds stepMu.
func (e *Elector) releaseLocked(ctx context.Context, only *store.Fence) error {
	e.mu.Lock()
	leader, f := e.leader, e.fence
	if only != nil && (!leader || f != *only) {
		e.mu.Unlock()
		return nil
	}
	e.leader = false
	e.cooldownUntil = e.now().Add(e.c.TTL)
	e.mu.Unlock()

	if !leader {
		return nil
	}
	rctx, cancel := context.WithTimeout(ctx, e.c.Renew)
	defer cancel()
	return e.c.Store.ReleaseLease(rctx, f.Holder, f.Epoch)
}

// Run steps at once and then every Renew until ctx is done. It returns once
// the callback and OnTick in progress have finished; queued callbacks not yet
// started are dropped.
func (e *Elector) Run(ctx context.Context) {
	var (
		qmu   sync.Mutex
		queue []func()
		wake  = make(chan struct{}, 1)
		cbEnd = make(chan struct{})
	)
	go func() {
		defer close(cbEnd)
		for {
			select {
			case <-ctx.Done():
				return
			case <-wake:
			}
			for ctx.Err() == nil {
				qmu.Lock()
				if len(queue) == 0 {
					qmu.Unlock()
					break
				}
				cb := queue[0]
				queue = queue[1:]
				qmu.Unlock()
				cb()
			}
		}
	}()
	push := func(cb func()) {
		qmu.Lock()
		queue = append(queue, cb)
		qmu.Unlock()
		select {
		case wake <- struct{}{}:
		default:
		}
	}

	var (
		ticks    sync.WaitGroup
		tickBusy atomic.Bool
	)
	defer func() {
		ticks.Wait()
		<-cbEnd
	}()

	t := time.NewTicker(e.c.Renew)
	defer t.Stop()
	for {
		switch e.step(ctx) {
		case edgeElected:
			if e.c.OnElected != nil {
				e.mu.Lock()
				f := e.fence
				e.mu.Unlock()
				push(func() { e.c.OnElected(f) })
			}
		case edgeDemoted:
			if e.c.OnDemoted != nil {
				push(e.c.OnDemoted)
			}
		}
		if e.c.OnTick != nil && ctx.Err() == nil && tickBusy.CompareAndSwap(false, true) {
			_, leader := e.Leader()
			ticks.Add(1)
			go func() {
				defer ticks.Done()
				defer tickBusy.Store(false)
				tctx, cancel := context.WithTimeout(ctx, e.c.Renew)
				defer cancel()
				e.c.OnTick(tctx, leader)
			}()
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

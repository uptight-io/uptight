package auth

import (
	"sync"
	"time"
)

// DefaultLimiterKeys caps the keys one Limiter tracks.
const DefaultLimiterKeys = 100_000

// Limiter is an in-memory rate limit per key (a client IP, a username, or a
// principal and route): at most limit events per window, as a token bucket
// that refills evenly over the window. It is safe for concurrent use.
//
// The state lives in one process: it resets on restart and on an HA failover,
// which the docs state. Login lockout per account lives in the DB instead.
type Limiter struct {
	limit   float64
	perTok  time.Duration // time to refill one token
	maxKeys int

	mu      sync.Mutex
	buckets map[string]*bucket
}

type bucket struct {
	tokens float64
	at     time.Time // when tokens was last brought up to date
}

// NewLimiter returns a Limiter allowing limit events per window for each key.
// For example NewLimiter(30, 10*time.Minute) is the login limit per client IP,
// and NewLimiter(1, time.Minute) allows one event per minute (the authz.denied
// audit row per principal and route). It panics when limit or window is not
// positive.
func NewLimiter(limit int, window time.Duration) *Limiter {
	if limit <= 0 || window <= 0 {
		panic("auth: NewLimiter needs a positive limit and window")
	}
	return &Limiter{
		limit:   float64(limit),
		perTok:  max(window/time.Duration(limit), 1),
		maxKeys: DefaultLimiterKeys,
		buckets: map[string]*bucket{},
	}
}

// Allow records one event for key. It returns false, and how long until the
// next event would be allowed, when the key is over its limit. A refused
// event is not counted.
func (l *Limiter) Allow(key string) (ok bool, retryAfter time.Duration) {
	return l.AllowAt(key, time.Now())
}

// AllowAt is Allow at the given time, for tests and callers with their own
// clock.
func (l *Limiter) AllowAt(key string, now time.Time) (ok bool, retryAfter time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, found := l.buckets[key]
	if !found {
		if len(l.buckets) >= l.maxKeys {
			l.evictLocked(now)
		}
		b = &bucket{tokens: l.limit, at: now}
		l.buckets[key] = b
	} else {
		l.refill(b, now)
	}
	if b.tokens < 1 {
		missing := 1 - b.tokens
		return false, time.Duration(missing * float64(l.perTok))
	}
	b.tokens--
	return true, 0
}

// Reset forgets key, giving it its full allowance again.
func (l *Limiter) Reset(key string) {
	l.mu.Lock()
	delete(l.buckets, key)
	l.mu.Unlock()
}

// Len is the number of keys tracked.
func (l *Limiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}

// refill brings b up to date at now. A clock that went backwards adds nothing.
func (l *Limiter) refill(b *bucket, now time.Time) {
	if d := now.Sub(b.at); d > 0 {
		b.tokens += float64(d) / float64(l.perTok)
		if b.tokens > l.limit {
			b.tokens = l.limit
		}
		b.at = now
	}
}

// evictLocked makes room for a new key and leaves a tenth of the cap free, so
// the full scan runs at most once per maxKeys/10 new keys. Keys whose bucket
// is full again are the same as absent ones, so they go first. If that frees
// too little, keys picked by map order are dropped: memory stays bounded, at
// the cost of forgetting some counts under a flood of distinct keys.
func (l *Limiter) evictLocked(now time.Time) {
	l.sweepLocked(now)
	target := l.maxKeys - max(l.maxKeys/10, 1)
	for k := range l.buckets {
		if len(l.buckets) <= target {
			break
		}
		delete(l.buckets, k)
	}
}

// Sweep drops keys whose allowance is full again. Callers with many keys may
// run it now and then; Allow also sweeps when the key cap is reached.
func (l *Limiter) Sweep() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sweepLocked(time.Now())
}

func (l *Limiter) sweepLocked(now time.Time) {
	for k, b := range l.buckets {
		l.refill(b, now)
		if b.tokens >= l.limit {
			delete(l.buckets, k)
		}
	}
}

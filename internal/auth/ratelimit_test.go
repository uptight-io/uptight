package auth

import (
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

var t0 = time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)

func TestLimiterLoginPerIP(t *testing.T) {
	// 30 attempts per 10 minutes per client IP.
	l := NewLimiter(30, 10*time.Minute)
	for i := range 30 {
		ok, _ := l.AllowAt("192.0.2.1", t0)
		require.True(t, ok, "attempt %d", i+1)
	}
	ok, retry := l.AllowAt("192.0.2.1", t0)
	require.False(t, ok)
	require.Equal(t, 20*time.Second, retry)

	// Other keys are unaffected.
	ok, _ = l.AllowAt("192.0.2.2", t0)
	require.True(t, ok)

	// A refused attempt is not counted: one slot returns after 20s.
	ok, _ = l.AllowAt("192.0.2.1", t0.Add(19*time.Second))
	require.False(t, ok)
	ok, _ = l.AllowAt("192.0.2.1", t0.Add(20*time.Second))
	require.True(t, ok)
	ok, _ = l.AllowAt("192.0.2.1", t0.Add(20*time.Second))
	require.False(t, ok)

	// After a full window the whole allowance is back, and no more.
	later := t0.Add(time.Hour)
	for i := range 30 {
		ok, _ := l.AllowAt("192.0.2.1", later)
		require.True(t, ok, "attempt %d", i+1)
	}
	ok, _ = l.AllowAt("192.0.2.1", later)
	require.False(t, ok)
}

func TestLimiterOncePerMinute(t *testing.T) {
	// The authz.denied audit row: one per principal and route per minute.
	l := NewLimiter(1, time.Minute)
	ok, _ := l.AllowAt("user:7 GET /api/v1/audit", t0)
	require.True(t, ok)
	ok, retry := l.AllowAt("user:7 GET /api/v1/audit", t0.Add(30*time.Second))
	require.False(t, ok)
	require.Equal(t, 30*time.Second, retry)
	ok, _ = l.AllowAt("user:7 GET /api/v1/audit", t0.Add(time.Minute))
	require.True(t, ok)
}

func TestLimiterClockBackwards(t *testing.T) {
	l := NewLimiter(1, time.Minute)
	ok, _ := l.AllowAt("k", t0)
	require.True(t, ok)
	ok, _ = l.AllowAt("k", t0.Add(-time.Hour))
	require.False(t, ok, "going back in time adds nothing")
}

func TestLimiterReset(t *testing.T) {
	l := NewLimiter(1, time.Hour)
	ok, _ := l.Allow("k")
	require.True(t, ok)
	ok, _ = l.Allow("k")
	require.False(t, ok)
	l.Reset("k")
	ok, _ = l.Allow("k")
	require.True(t, ok)
}

func TestLimiterBoundsKeys(t *testing.T) {
	l := NewLimiter(5, time.Minute)
	l.maxKeys = 100
	for i := range 1000 {
		l.AllowAt(strconv.Itoa(i), t0)
		require.LessOrEqual(t, l.Len(), 100)
	}

	// Keys whose allowance is full again go first, and a tracked key that is
	// still limited survives the sweep.
	l = NewLimiter(1, time.Minute)
	l.maxKeys = 3
	l.AllowAt("busy", t0.Add(time.Minute))
	l.AllowAt("a", t0)
	l.AllowAt("b", t0)
	ok, _ := l.AllowAt("c", t0.Add(time.Minute))
	require.True(t, ok)
	require.Equal(t, 2, l.Len())
	ok, _ = l.AllowAt("busy", t0.Add(time.Minute))
	require.False(t, ok)
}

func TestLimiterSweep(t *testing.T) {
	l := NewLimiter(1, time.Millisecond)
	l.Allow("a")
	l.Allow("b")
	require.Equal(t, 2, l.Len())
	time.Sleep(5 * time.Millisecond)
	l.Sweep()
	require.Equal(t, 0, l.Len())
}

func TestLimiterConcurrent(t *testing.T) {
	l := NewLimiter(50, time.Hour)
	var wg sync.WaitGroup
	var mu sync.Mutex
	allowed := 0
	for range 20 {
		wg.Go(func() {
			for range 10 {
				if ok, _ := l.Allow("k"); ok {
					mu.Lock()
					allowed++
					mu.Unlock()
				}
			}
		})
	}
	wg.Wait()
	require.Equal(t, 50, allowed)
}

func TestNewLimiterPanics(t *testing.T) {
	require.Panics(t, func() { NewLimiter(0, time.Minute) })
	require.Panics(t, func() { NewLimiter(1, 0) })
}

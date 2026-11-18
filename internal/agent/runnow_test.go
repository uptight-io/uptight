package agent

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/config"
)

const (
	rnWorker = "web-1:pm2:worker"              // first scheduled run at 376ms
	rnAPI    = "web-1:systemd:app-api.service" // first scheduled run at 3.98s
)

// runNowSetup is a fake central handing out a pm2 and a systemd check that
// run once (at their stagger) and then not again for 1h.
func runNowSetup(t *testing.T) (*fakeCentral, fixture) {
	t.Helper()
	fc := newFakeCentral(t)
	fc.intervalMS = 3000
	fc.assignment = &agentproto.Assignment{Version: "v1", Checks: []agentproto.CheckSpec{
		{Name: rnWorker, Kind: "pm2", Target: "worker", IntervalMS: 3600000, TimeoutMS: 1000},
		{Name: rnAPI, Kind: "systemd", Target: "app-api.service", IntervalMS: 3600000, TimeoutMS: 1000},
	}}
	return fc, newFixture(t, fc.srv.URL, fc.caFile)
}

// deliver asks the agent, in the next push response, to run names now.
func deliver(fc *fakeCentral, names ...string) {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	fc.runNow = names
}

func waitResults(t *testing.T, fc *fakeCentral, name string, n int, within time.Duration) {
	t.Helper()
	require.Eventually(t, func() bool { return len(fc.results()[name]) >= n }, within, 20*time.Millisecond)
}

func TestAgentRunNowPushesEarly(t *testing.T) {
	logs := captureLogs(t)
	fc, fx := runNowSetup(t)
	startAgent(t, fx)
	waitResults(t, fc, rnWorker, 1, 5*time.Second) // the staggered first run

	deliver(fc, rnWorker, "web-1:pm2:nope")
	waitResults(t, fc, rnWorker, 2, 6*time.Second)

	fc.mu.Lock()
	p, seen := -1, 0
	for i, push := range fc.pushes {
		for _, r := range push.Results {
			if r.Check == rnWorker {
				seen++
			}
		}
		if seen >= 2 {
			p = i
			break
		}
	}
	require.GreaterOrEqual(t, p, 0)
	pushedAt, deliveredAt := fc.pushTimes[p], fc.deliveredAt
	fc.mu.Unlock()
	// With the early push this is about runNowMinPushGap; without it, about
	// the 3s push interval.
	require.Less(t, pushedAt.Sub(deliveredAt), 2*time.Second)

	second := fc.results()[rnWorker][1]
	require.True(t, second.At.After(deliveredAt.Add(-100*time.Millisecond)), "the second result is the run-now run")
	require.Empty(t, fc.results()["web-1:pm2:nope"])
	out := logs.String()
	require.Contains(t, out, "running checks now at central's request")
	require.Contains(t, out, `"skipped":["web-1:pm2:nope"]`)
}

func TestAgentRunNowObservesFirst(t *testing.T) {
	captureLogs(t)
	fc, fx := runNowSetup(t)
	// Only Run's first passes observe; the run-now pass must refresh the view.
	fx.cfg.ObserveInterval = config.Duration{Duration: time.Hour}
	fx.cfg.DiscoveryInterval = config.Duration{Duration: time.Hour}
	startAgent(t, fx)
	waitResults(t, fc, rnWorker, 1, 5*time.Second)
	require.Equal(t, check.StatusUp, fc.results()[rnWorker][0].Status)

	fx.runner.setJlist(`[{"name":"worker","pm2_env":{"status":"errored","restart_time":3}}]`)
	deliver(fc, rnWorker)
	waitResults(t, fc, rnWorker, 2, 6*time.Second)
	second := fc.results()[rnWorker][1]
	require.Equal(t, check.StatusDown, second.Status)
	require.Contains(t, second.Message, "errored")
}

func TestAgentRunNowSkipsObserveForSystemd(t *testing.T) {
	captureLogs(t)
	fc, fx := runNowSetup(t)
	fc.intervalMS = 1000
	fx.cfg.ObserveInterval = config.Duration{Duration: time.Hour}
	fx.cfg.DiscoveryInterval = config.Duration{Duration: time.Hour}
	t0 := time.Now()
	startAgent(t, fx)
	waitResults(t, fc, rnWorker, 1, 5*time.Second)

	n := fx.runner.jlists()
	deliver(fc, rnAPI)
	// app-api's scheduled run is 3.98s after its job started (after t0), so
	// a result before t0+3.5s is the run-now run.
	require.Eventually(t, func() bool {
		for _, r := range fc.results()[rnAPI] {
			if r.At.Before(t0.Add(3500 * time.Millisecond)) {
				return true
			}
		}
		return false
	}, 5*time.Second, 20*time.Millisecond)
	require.Equal(t, n, fx.runner.jlists(), "no observe pass for a systemd run-now")

	deliver(fc, rnWorker)
	require.Eventually(t, func() bool { return fx.runner.jlists() > n }, 5*time.Second, 20*time.Millisecond)
}

func TestAgentRunNowEarlyPushFloor(t *testing.T) {
	captureLogs(t)
	fc, fx := runNowSetup(t)
	startAgent(t, fx)
	waitResults(t, fc, rnWorker, 1, 5*time.Second)

	fc.mu.Lock()
	fc.runNow, fc.runNowSticky = []string{rnWorker}, true // every response asks again
	fc.mu.Unlock()
	// Let the first sticky response go out, then count.
	waitResults(t, fc, rnWorker, 2, 6*time.Second)
	start := len(fc.received())
	time.Sleep(3 * time.Second)
	got := len(fc.received()) - start
	// About one push per runNowMinPushGap; without the floor, dozens.
	require.LessOrEqual(t, got, 5)
	require.GreaterOrEqual(t, got, 1)
}

func TestAgentRunNowSkipsInFlight(t *testing.T) {
	logs := captureLogs(t)
	var hits atomic.Int64
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		<-release
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(unblock) // runs before srv.Close

	const name = "web-1:http:blocked" // first scheduled run at 3.72s
	fc := newFakeCentral(t)
	fc.intervalMS = 1000
	fc.assignment = &agentproto.Assignment{Version: "v1", Checks: []agentproto.CheckSpec{
		{Name: name, Kind: "http", Target: srv.URL + "/", IntervalMS: 3600000, TimeoutMS: 10000},
	}}
	fc.runNow = []string{name} // delivered with the assignment
	fx := newFixture(t, fc.srv.URL, fc.caFile)
	startAgent(t, fx)

	// 1. The triggered run is in flight, blocked. Its job (and its 3.72s
	// delay timer) started before t1.
	require.Eventually(t, func() bool { return hits.Load() == 1 }, 5*time.Second, 10*time.Millisecond)
	t1 := time.Now()

	// 2. A second request while it is in flight is skipped.
	deliver(fc, name)
	require.Eventually(t, func() bool {
		fc.mu.Lock()
		defer fc.mu.Unlock()
		return fc.runNow == nil && strings.Count(logs.String(), "running checks now at central's request") >= 2
	}, 5*time.Second, 20*time.Millisecond)
	require.Contains(t, logs.String(), `"skipped":["web-1:http:blocked"]`)

	// 3. The delay timer certainly fired during the blocked run.
	for time.Since(t1) <= 4*time.Second {
		time.Sleep(50 * time.Millisecond)
	}
	unblock()

	// 4. Neither the skipped request nor the delay timer caused a second run.
	waitResults(t, fc, name, 1, 5*time.Second)
	time.Sleep(1500 * time.Millisecond)
	require.EqualValues(t, 1, hits.Load())
	require.Len(t, fc.results()[name], 1)

	// 5. A request once the run is over runs it again.
	deliver(fc, name)
	require.Eventually(t, func() bool { return hits.Load() == 2 }, 5*time.Second, 20*time.Millisecond)
	waitResults(t, fc, name, 2, 5*time.Second)
}

func TestAgentRunNowIgnoredWithoutAssignment(t *testing.T) {
	captureLogs(t)
	fc := newFakeCentral(t)
	fc.intervalMS = 1000
	fc.runNow = []string{rnWorker}
	fx := newFixture(t, fc.srv.URL, fc.caFile)
	startAgent(t, fx)
	require.Eventually(t, func() bool { return len(fc.received()) >= 2 }, 5*time.Second, 20*time.Millisecond)
	require.Empty(t, fc.results())
}

func TestRunNowWaitExpires(t *testing.T) {
	a := newPushAgent(t, func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	var mu sync.Mutex
	now := time.Unix(1700000000, 0)
	a.deps.Now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		defer mu.Unlock()
		now = now.Add(d)
	}

	a.markRunNow([]string{"x"})
	advance(runNowWaitTTL + time.Second)
	require.False(t, a.takeRunNowWait("x"), "an expired mark does not count")

	a.markRunNow([]string{"x"})
	require.True(t, a.takeRunNowWait("x"))
	require.False(t, a.takeRunNowWait("x"), "a mark is taken once")
}

// A skipped request (the check is in flight) keeps the mark an earlier,
// started request left, so that run's result still goes out early.
func TestRunNowSkipKeepsEarlierMark(t *testing.T) {
	a := newPushAgent(t, func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	fresh := a.markRunNow([]string{"x"})
	require.Equal(t, []string{"x"}, fresh)
	fresh = a.markRunNow([]string{"x", "y"})
	require.Equal(t, []string{"y"}, fresh, "x was already waiting")
	a.unmarkRunNow(fresh)
	require.True(t, a.takeRunNowWait("x"))
	require.False(t, a.takeRunNowWait("y"))
}

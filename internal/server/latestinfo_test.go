package server

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/store"
)

// fakeInfo stands in for a kind's detail (a container's ContainerInfo); the
// tests carry it in a result's Disk.
type fakeInfo struct {
	Mount  string
	Status check.Status
}

func fakeInfoOf(r check.Result) any {
	if r.Disk == nil {
		return nil
	}
	return fakeInfo{Mount: r.Disk.Mount, Status: r.Status}
}

func TestEngineLatestInfo(t *testing.T) {
	e, _, name, _ := hostEngine(t, "disk")
	e.infoOf = fakeInfoOf
	ctx := context.Background()
	t0 := time.Now()
	res := func(status check.Status, at time.Time, mount string) check.Result {
		r := check.Result{Status: status, Message: "m", At: at}
		if mount != "" {
			r.Disk = &check.DiskInfo{Mount: mount}
		}
		return r
	}

	_, ok := e.LatestInfo(name)
	require.False(t, ok, "nothing before the first result")

	// An up result is kept, after storeResult cleaned it.
	e.HandleResult(ctx, name, res(check.StatusUp, t0, "/var\x00"))
	v, ok := e.LatestInfo(name)
	require.True(t, ok)
	require.Equal(t, fakeInfo{Mount: "/var�", Status: check.StatusUp}, v)
	fi, ok := LatestInfoOf[fakeInfo](e, name)
	require.True(t, ok)
	require.Equal(t, "/var�", fi.Mount)
	_, ok = LatestInfoOf[check.DiskInfo](e, name)
	require.False(t, ok, "another type is not ok")

	e.HandleResult(ctx, name, res(check.StatusDown, t0.Add(time.Second), "/var"))
	fi, ok = LatestInfoOf[fakeInfo](e, name)
	require.True(t, ok)
	require.Equal(t, check.StatusDown, fi.Status)

	// A result without a detail forgets the last one.
	e.HandleResult(ctx, name, res(check.StatusUnknown, t0.Add(2*time.Second), ""))
	_, ok = e.LatestInfo(name)
	require.False(t, ok)

	// A failover (Load at the start of a term) blanks it until the next
	// result.
	e.HandleResult(ctx, name, res(check.StatusUp, t0.Add(3*time.Second), "/var"))
	_, ok = e.LatestInfo(name)
	require.True(t, ok)
	require.NoError(t, e.Load(ctx))
	_, ok = e.LatestInfo(name)
	require.False(t, ok, "blank after a failover")
	e.HandleResult(ctx, name, res(check.StatusUp, t0.Add(4*time.Second), "/var"))
	_, ok = e.LatestInfo(name)
	require.True(t, ok)

	// Resolving the check (removed) forgets it.
	require.NoError(t, e.Resolve(ctx, name, "gone", t0.Add(5*time.Second), nil))
	_, ok = e.LatestInfo(name)
	require.False(t, ok)

	// Off the leader nothing is kept.
	e.fence = func() (*store.Fence, bool) { return nil, false }
	e.HandleResult(ctx, name, res(check.StatusUp, t0.Add(6*time.Second), "/var"))
	_, ok = e.LatestInfo(name)
	require.False(t, ok, "a follower keeps no detail")
}

func TestLatestInfoRegistry(t *testing.T) {
	latestInfoMu.Lock()
	saved := latestInfoKinds
	latestInfoKinds = nil
	latestInfoMu.Unlock()
	t.Cleanup(func() {
		latestInfoMu.Lock()
		latestInfoKinds = saved
		latestInfoMu.Unlock()
	})

	require.Nil(t, latestInfo(check.Result{Disk: &check.DiskInfo{Mount: "/"}}), "no kind registered")
	registerLatestInfo(func(check.Result) any { return nil })
	registerLatestInfo(fakeInfoOf)
	require.Nil(t, latestInfo(check.Result{}))
	require.Equal(t, fakeInfo{Mount: "/", Status: check.StatusUp},
		latestInfo(check.Result{Status: check.StatusUp, Disk: &check.DiskInfo{Mount: "/"}}))
}

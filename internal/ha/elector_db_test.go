package ha

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/store"
	"github.com/brandonmc21/uptight/internal/testutil"
)

func TestTwoElectorsOneLeader(t *testing.T) {
	url := testutil.NewDB(t)
	ctx := context.Background()

	open := func() *store.Store {
		s, err := store.Open(ctx, url)
		require.NoError(t, err)
		t.Cleanup(s.Close)
		return s
	}
	s1, s2 := open(), open()
	require.NoError(t, s1.Migrate(ctx))

	electors := []*Elector{
		New(Config{Store: s1, Node: "a", Addr: "http://a:8080", TTL: 900 * time.Millisecond, Renew: 300 * time.Millisecond}),
		New(Config{Store: s2, Node: "b", Addr: "http://b:8080", TTL: 900 * time.Millisecond, Renew: 300 * time.Millisecond}),
	}
	cancels := make([]context.CancelFunc, len(electors))
	dones := make([]chan struct{}, len(electors))
	for i, e := range electors {
		rctx, cancel := context.WithCancel(ctx)
		cancels[i] = cancel
		dones[i] = make(chan struct{})
		go func() { e.Run(rctx); close(dones[i]) }()
	}
	t.Cleanup(func() {
		for i := range electors {
			cancels[i]()
			<-dones[i]
		}
	})

	leaders := func() []int {
		var out []int
		for i, e := range electors {
			if _, ok := e.Leader(); ok {
				out = append(out, i)
			}
		}
		return out
	}

	require.Eventually(t, func() bool { return len(leaders()) == 1 }, 2*time.Second, 20*time.Millisecond)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		require.LessOrEqual(t, len(leaders()), 1, "two leaders at once")
		time.Sleep(50 * time.Millisecond)
	}
	ls := leaders()
	require.Len(t, ls, 1)

	leader, other := ls[0], 1-ls[0]
	oldFence, ok := electors[leader].Leader()
	require.True(t, ok)

	cancels[leader]()
	<-dones[leader]
	require.NoError(t, electors[leader].Release(ctx))
	_, ok = electors[leader].Leader()
	require.False(t, ok)

	var newFence store.Fence
	require.Eventually(t, func() bool {
		f, ok := electors[other].Leader()
		newFence = f
		return ok
	}, time.Second, 20*time.Millisecond)
	require.Greater(t, newFence.Epoch, oldFence.Epoch)
	require.Equal(t, electors[other].Holder(), newFence.Holder)
}

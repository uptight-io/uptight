package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/store"
	"github.com/brandonmc21/uptight/internal/testutil"
)

func TestLeaseAcquireRenewRelease(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)

	epoch, ok, err := s.AcquireLease(ctx, "a/1", "a", "http://a:8080", 10*time.Second)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, int64(1), epoch)

	_, ok, err = s.AcquireLease(ctx, "b/1", "b", "http://b:8080", 10*time.Second)
	require.NoError(t, err)
	require.False(t, ok)

	ok, err = s.RenewLease(ctx, "a/1", 1, 10*time.Second)
	require.NoError(t, err)
	require.True(t, ok)
	ok, err = s.RenewLease(ctx, "b/1", 1, 10*time.Second)
	require.NoError(t, err)
	require.False(t, ok)

	l, found, err := s.LeaseInfo(ctx)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, "a/1", l.Holder)
	require.Equal(t, "a", l.Node)
	require.Equal(t, "http://a:8080", l.Addr)
	require.Equal(t, int64(1), l.Epoch)
	require.True(t, l.Valid())

	require.NoError(t, s.ReleaseLease(ctx, "a/1", 1))
	ok, err = s.RenewLease(ctx, "a/1", 1, 10*time.Second)
	require.NoError(t, err)
	require.False(t, ok, "the release cleared holder")

	epoch, ok, err = s.AcquireLease(ctx, "b/1", "b", "http://b:8080", 10*time.Second)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, int64(2), epoch)
}

func TestLeaseInfoNoRow(t *testing.T) {
	s := newStore(t)
	_, found, err := s.LeaseInfo(context.Background())
	require.NoError(t, err)
	require.False(t, found)
}

func TestOpenSetsIdleInTransactionTimeout(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	var v string
	require.NoError(t, s.Pool().QueryRow(ctx, `SHOW idle_in_transaction_session_timeout`).Scan(&v))
	require.Equal(t, "5s", v)
}

func TestLeaseTakeoverAfterExpiry(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)

	epoch, ok, err := s.AcquireLease(ctx, "a/1", "a", "http://a:8080", 200*time.Millisecond)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, int64(1), epoch)

	time.Sleep(300 * time.Millisecond)

	epoch, ok, err = s.AcquireLease(ctx, "b/1", "b", "http://b:8080", 10*time.Second)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, int64(2), epoch)

	ok, err = s.RenewLease(ctx, "a/1", 1, 10*time.Second)
	require.NoError(t, err)
	require.False(t, ok)

	l, found, err := s.LeaseInfo(ctx)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, "b/1", l.Holder)
}

func TestClusterNodesUpsert(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)

	require.NoError(t, s.TouchClusterNode(ctx, store.ClusterNode{Node: "a", Holder: "a/1", Addr: "http://a:8080", Version: "0.4.0", Role: "leader", ConfigOK: true}))
	require.NoError(t, s.TouchClusterNode(ctx, store.ClusterNode{Node: "b", Holder: "b/1", Addr: "http://b:8080", Version: "0.4.0", Role: "follower", ConfigOK: false, ConfigError: "x"}))
	require.NoError(t, s.TouchClusterNode(ctx, store.ClusterNode{Node: "a", Holder: "a/2", Addr: "http://a:8080", Version: "0.4.0", Role: "follower", ConfigOK: true}))

	nodes, err := s.ClusterNodes(ctx, time.Minute)
	require.NoError(t, err)
	require.Len(t, nodes, 2)
	require.Equal(t, "a", nodes[0].Node)
	require.Equal(t, "b", nodes[1].Node)
	require.Equal(t, "follower", nodes[0].Role)
	require.Equal(t, "a/2", nodes[0].Holder)
	require.False(t, nodes[0].LastSeenAt.IsZero())
	require.False(t, nodes[1].ConfigOK)
	require.Equal(t, "x", nodes[1].ConfigError)

	nodes, err = s.ClusterNodes(ctx, 0)
	require.NoError(t, err)
	require.Empty(t, nodes)
}

func TestTerminateBackends(t *testing.T) {
	ctx := context.Background()
	url := testutil.NewDB(t)
	s := openStore(t, url)
	require.NoError(t, s.Ping(ctx))

	require.GreaterOrEqual(t, testutil.TerminateBackends(t, url), 1)
	require.Eventually(t, func() bool { return s.Ping(ctx) == nil }, 5*time.Second, 50*time.Millisecond)
}

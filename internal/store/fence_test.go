package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/eval"
	"github.com/brandonmc21/uptight/internal/store"
	"github.com/brandonmc21/uptight/internal/testutil"
)

// lead acquires the free leader lease for holder with a 10s TTL.
func lead(t *testing.T, s *store.Store, holder string) store.Fence {
	t.Helper()
	epoch, ok, err := s.AcquireLease(context.Background(), holder, holder, "http://"+holder, 10*time.Second)
	require.NoError(t, err)
	require.True(t, ok, "lease not free for %s", holder)
	return store.Fence{Holder: holder, Epoch: epoch}
}

// staleAndCurrent makes "a/1" lead, release, and "b/1" take over, returning
// A's now-stale fence and B's current one.
func staleAndCurrent(t *testing.T, s *store.Store) (stale, cur store.Fence) {
	t.Helper()
	stale = lead(t, s, "a/1")
	require.NoError(t, s.ReleaseLease(context.Background(), stale.Holder, stale.Epoch))
	cur = lead(t, s, "b/1")
	require.Equal(t, stale.Epoch+1, cur.Epoch)
	return stale, cur
}

func TestApplyEvaluationFencedOpen(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	t0 := time.Now().UTC().Truncate(time.Second)
	syncOne(t, s, "api", t0)
	syncOne(t, s, "api2", t0)

	fa := lead(t, s, "a/1")
	ev := openEv("api", t0, check.StatusDown, "c")
	ev.Fence = &fa
	_, err := s.ApplyEvaluation(ctx, ev)
	require.NoError(t, err)

	require.NoError(t, s.ReleaseLease(ctx, fa.Holder, fa.Epoch))
	fb := lead(t, s, "b/1")
	require.Equal(t, int64(2), fb.Epoch)

	ev2 := openEv("api2", t0, check.StatusDown, "c")
	ev2.Fence = &fa
	_, err = s.ApplyEvaluation(ctx, ev2)
	require.True(t, errors.Is(err, store.ErrNotLeader), "err = %v", err)
	open, err := s.OpenIncidents(ctx)
	require.NoError(t, err)
	require.NotContains(t, open, "api2")

	none := store.Evaluation{Subject: subject("api2"), At: t0, Fence: &fa,
		State: eval.State{Status: check.StatusUp, Candidate: check.StatusDown, Streak: 1, Since: t0, LastResultAt: t0}}
	_, err = s.ApplyEvaluation(ctx, none)
	require.NoError(t, err)
	states, err := s.LoadStates(ctx)
	require.NoError(t, err)
	require.Contains(t, states, "api2")

	ev2.Fence = nil
	_, err = s.ApplyEvaluation(ctx, ev2)
	require.NoError(t, err)
}

func TestReleaseAndRemindersFenced(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	t0 := time.Now().UTC().Truncate(time.Second)
	syncOne(t, s, "api", t0)
	ev := openEv("api", t0, check.StatusDown, "c")
	ev.Muted = true
	inc, err := s.ApplyEvaluation(ctx, ev)
	require.NoError(t, err)
	stale, cur := staleAndCurrent(t, s)

	_, err = s.ReleaseIncident(ctx, inc.ID, t0.Add(time.Minute), "", "", &stale)
	require.True(t, errors.Is(err, store.ErrNotLeader), "err = %v", err)
	_, err = s.EnqueueReminders(ctx, t0.Add(time.Hour), nil, &stale)
	require.True(t, errors.Is(err, store.ErrNotLeader), "err = %v", err)

	ok, err := s.ReleaseIncident(ctx, inc.ID, t0.Add(time.Minute), "", "", &cur)
	require.NoError(t, err)
	require.True(t, ok)
	n, err := s.EnqueueReminders(ctx, t0.Add(time.Hour), nil, &cur)
	require.NoError(t, err)
	require.Equal(t, 1, n)
}

func TestUIWritesFenced(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	t0 := time.Now().UTC().Truncate(time.Second)
	stale, cur := staleAndCurrent(t, s)

	o := store.UIObject{Kind: "check", Name: "portal", Spec: "type: http", CreatedBy: "alice", CreatedAt: t0}
	_, err := s.CreateUIObject(ctx, o, &stale)
	require.True(t, errors.Is(err, store.ErrNotLeader), "err = %v", err)
	_, err = s.UIObject(ctx, "check", "portal")
	require.ErrorIs(t, err, store.ErrUIObjectNotFound)

	created, err := s.CreateUIObject(ctx, o, &cur)
	require.NoError(t, err)
	require.Equal(t, 1, created.Version)

	_, err = s.UpdateUIObject(ctx, store.UIObject{Kind: "check", Name: "portal", Spec: "type: tcp", Version: 1,
		UpdatedBy: "bob", UpdatedAt: t0.Add(time.Minute)}, &stale)
	require.True(t, errors.Is(err, store.ErrNotLeader), "err = %v", err)
	got, err := s.UIObject(ctx, "check", "portal")
	require.NoError(t, err)
	require.Equal(t, created, got)

	err = s.DeleteUIObject(ctx, "check", "portal", "bob", t0.Add(time.Minute), &stale)
	require.True(t, errors.Is(err, store.ErrNotLeader), "err = %v", err)
	got, err = s.UIObject(ctx, "check", "portal")
	require.NoError(t, err)
	require.Equal(t, created, got)

	_, err = s.RetireUIObjectsForGit(ctx, []store.Supersede{{Kind: "check", Name: "portal", File: "checks/x.yaml"}},
		"abc", t0.Add(time.Minute), &stale)
	require.True(t, errors.Is(err, store.ErrNotLeader), "err = %v", err)
	got, err = s.UIObject(ctx, "check", "portal")
	require.NoError(t, err)
	require.Equal(t, created, got)

	_, err = s.UpdateUIObject(ctx, store.UIObject{Kind: "check", Name: "portal", Spec: "type: tcp", Version: 1,
		UpdatedBy: "bob", UpdatedAt: t0.Add(time.Minute)}, &cur)
	require.NoError(t, err)
	require.NoError(t, s.DeleteUIObject(ctx, "check", "portal", "bob", t0.Add(2*time.Minute), &cur))
}

func TestRenewNotBlockedByFencedTx(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	fa := lead(t, s, "a/1")

	tx, err := s.Pool().Begin(ctx)
	require.NoError(t, err)
	defer tx.Rollback(ctx) //nolint:errcheck
	require.NoError(t, store.CheckFence(ctx, tx, &fa))

	rctx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	ok, err := s.RenewLease(rctx, "a/1", fa.Epoch, 10*time.Second)
	require.NoError(t, err)
	require.True(t, ok)
	require.NoError(t, tx.Rollback(ctx))
}

func TestDeadFencedTxDoesNotBlockTakeover(t *testing.T) {
	ctx := context.Background()
	url := testutil.NewDB(t)
	a := openStore(t, url)
	require.NoError(t, a.Migrate(ctx))
	b := openStore(t, url)

	epoch, ok, err := a.AcquireLease(ctx, "a/1", "a", "http://a", time.Second)
	require.NoError(t, err)
	require.True(t, ok)
	fa := store.Fence{Holder: "a/1", Epoch: epoch}

	tx, err := a.Pool().Begin(ctx)
	require.NoError(t, err)
	defer tx.Rollback(ctx) //nolint:errcheck
	// Left idle and never committed: the session is ended by the server.
	require.NoError(t, store.CheckFence(ctx, tx, &fa))

	deadline := time.Now().Add(7 * time.Second)
	for {
		actx, cancel := context.WithTimeout(ctx, 2*time.Second)
		got, ok, err := b.AcquireLease(actx, "b/1", "b", "http://b", 10*time.Second)
		cancel()
		if err == nil && ok {
			require.Equal(t, fa.Epoch+1, got)
			return
		}
		require.True(t, time.Now().Before(deadline), "B never took over: ok=%v err=%v", ok, err)
		time.Sleep(100 * time.Millisecond)
	}
}

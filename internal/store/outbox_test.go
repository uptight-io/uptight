package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/alert"
	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/eval"
	"github.com/brandonmc21/uptight/internal/store"
)

func TestOutboxMarks(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	t0 := time.Now().UTC().Truncate(time.Second)
	syncOne(t, s, "api", t0)
	_, err := s.ApplyEvaluation(ctx, openEv("api", t0, check.StatusDown, "a", "b", "c"))
	require.NoError(t, err)
	items, err := s.ClaimOutbox(ctx, t0, 10, nil)
	require.NoError(t, err)
	require.Len(t, items, 3)

	next := t0.Add(time.Minute)
	require.NoError(t, s.MarkSent(ctx, items[0].ID, items[0].ClaimEpoch, t0))
	require.NoError(t, s.MarkRetry(ctx, items[1].ID, items[1].ClaimEpoch, "slack 500", next))
	require.NoError(t, s.MarkFailed(ctx, items[2].ID, items[2].ClaimEpoch, "gave up"))

	type state struct {
		Status, Err string
		Attempts    int
		Next        time.Time
		Sent        *time.Time
	}
	get := func(id int64) state {
		var st state
		var e *string
		require.NoError(t, s.Pool().QueryRow(ctx, `SELECT status, attempts, last_error, next_attempt_at, sent_at FROM outbox WHERE id=$1`, id).
			Scan(&st.Status, &st.Attempts, &e, &st.Next, &st.Sent))
		if e != nil {
			st.Err = *e
		}
		return st
	}
	sent, retry, failed := get(items[0].ID), get(items[1].ID), get(items[2].ID)
	require.Equal(t, "sent", sent.Status)
	require.NotNil(t, sent.Sent)
	require.Equal(t, "pending", retry.Status)
	require.Equal(t, 1, retry.Attempts)
	require.Equal(t, "slack 500", retry.Err)
	require.True(t, next.Equal(retry.Next))
	require.Equal(t, "failed", failed.Status)
	require.Equal(t, 1, failed.Attempts)

	// only the retried row is claimable, once due
	got, err := s.ClaimOutbox(ctx, next, 10, nil)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, items[1].ID, got[0].ID)
	require.Equal(t, 1, got[0].Attempts)
}

func TestClaimOutboxKeepsIncidentOrderPerChannel(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	t0 := time.Now().UTC().Truncate(time.Second)
	syncOne(t, s, "api", t0)
	_, err := s.ApplyEvaluation(ctx, openEv("api", t0, check.StatusDown, "a"))
	require.NoError(t, err)
	opened, err := s.ClaimOutbox(ctx, t0, 10, nil)
	require.NoError(t, err)
	require.Len(t, opened, 1)
	require.NoError(t, s.MarkRetry(ctx, opened[0].ID, opened[0].ClaimEpoch, "slack 500", t0.Add(time.Minute)))

	_, err = s.ApplyEvaluation(ctx, store.Evaluation{Subject: subject("api"), At: t0.Add(time.Second),
		Action: eval.Action{Kind: eval.ActResolve}})
	require.NoError(t, err)

	// "opened" is in backoff, so "resolved" must wait behind it.
	got, err := s.ClaimOutbox(ctx, t0.Add(10*time.Second), 10, nil)
	require.NoError(t, err)
	require.Empty(t, got)

	got, err = s.ClaimOutbox(ctx, t0.Add(time.Minute), 10, nil)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, alert.EventOpened, got[0].Notification.Event)
	require.NoError(t, s.MarkSent(ctx, got[0].ID, got[0].ClaimEpoch, t0.Add(time.Minute)))

	got, err = s.ClaimOutbox(ctx, t0.Add(time.Minute), 10, nil)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, alert.EventResolved, got[0].Notification.Event)
}

// claimEpochs returns each outbox row's claim_epoch by id (nil = NULL).
func claimEpochs(t *testing.T, s *store.Store) map[int64]*int64 {
	t.Helper()
	rs, err := s.Pool().Query(context.Background(), `SELECT id, claim_epoch FROM outbox ORDER BY id`)
	require.NoError(t, err)
	defer rs.Close()
	out := map[int64]*int64{}
	for rs.Next() {
		var id int64
		var e *int64
		require.NoError(t, rs.Scan(&id, &e))
		out[id] = e
	}
	require.NoError(t, rs.Err())
	return out
}

func outboxStatus(t *testing.T, s *store.Store, id int64) (status string, attempts int) {
	t.Helper()
	require.NoError(t, s.Pool().QueryRow(context.Background(), `SELECT status, attempts FROM outbox WHERE id = $1`, id).
		Scan(&status, &attempts))
	return status, attempts
}

func TestOutboxLeaseIs60sAndFenced(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	t0 := time.Now().UTC().Truncate(time.Second)
	syncOne(t, s, "api", t0)
	_, err := s.ApplyEvaluation(ctx, openEv("api", t0, check.StatusDown, "a", "b", "c", "d", "e", "f", "g", "h"))
	require.NoError(t, err)
	fa := lead(t, s, "a/1")

	items, err := s.ClaimOutbox(ctx, t0, 10, &fa)
	require.NoError(t, err)
	require.Len(t, items, 8)
	for _, it := range items {
		require.Equal(t, fa.Epoch, it.ClaimEpoch)
	}
	still, err := s.ClaimOutbox(ctx, t0.Add(59*time.Second), 10, &fa)
	require.NoError(t, err)
	require.Empty(t, still)
	later, err := s.ClaimOutbox(ctx, t0.Add(60*time.Second), 10, &fa)
	require.NoError(t, err)
	require.Len(t, later, 8)
}

func TestClaimRejectsStaleFence(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	t0 := time.Now().UTC().Truncate(time.Second)
	syncOne(t, s, "api", t0)
	_, err := s.ApplyEvaluation(ctx, openEv("api", t0, check.StatusDown, "a", "b"))
	require.NoError(t, err)
	fa, _ := staleAndCurrent(t, s)

	_, err = s.ClaimOutbox(ctx, t0, 10, &fa)
	require.True(t, errors.Is(err, store.ErrNotLeader), "err = %v", err)
	epochs := claimEpochs(t, s)
	require.Len(t, epochs, 2)
	for id, e := range epochs {
		require.Nil(t, e, "row %d was claimed", id)
	}
}

func TestMarkStaleClaim(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	t0 := time.Now().UTC().Truncate(time.Second)
	syncOne(t, s, "api", t0)
	_, err := s.ApplyEvaluation(ctx, openEv("api", t0, check.StatusDown, "a"))
	require.NoError(t, err)
	fa := lead(t, s, "a/1")
	items, err := s.ClaimOutbox(ctx, t0, 10, &fa)
	require.NoError(t, err)
	require.Len(t, items, 1)
	id := items[0].ID

	require.ErrorIs(t, s.MarkSent(ctx, id, fa.Epoch+1, t0), store.ErrStaleClaim)
	st, _ := outboxStatus(t, s, id)
	require.Equal(t, "pending", st)
	require.NoError(t, s.MarkSent(ctx, id, fa.Epoch, t0))
	st, _ = outboxStatus(t, s, id)
	require.Equal(t, "sent", st)
	require.ErrorIs(t, s.MarkSent(ctx, id, fa.Epoch, t0), store.ErrStaleClaim)
}

func TestMarkRetryClearsClaimEpoch(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	t0 := time.Now().UTC().Truncate(time.Second)
	syncOne(t, s, "api", t0)
	_, err := s.ApplyEvaluation(ctx, openEv("api", t0, check.StatusDown, "a"))
	require.NoError(t, err)
	fa := lead(t, s, "a/1")
	items, err := s.ClaimOutbox(ctx, t0, 10, &fa)
	require.NoError(t, err)
	require.Len(t, items, 1)

	require.NoError(t, s.MarkRetry(ctx, items[0].ID, items[0].ClaimEpoch, "x", t0.Add(30*time.Second)))
	require.Nil(t, claimEpochs(t, s)[items[0].ID])
	_, attempts := outboxStatus(t, s, items[0].ID)
	require.Equal(t, 1, attempts)
}

func TestResetStaleClaims(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	t0 := time.Now().UTC().Truncate(time.Second)
	syncOne(t, s, "api", t0)
	_, err := s.ApplyEvaluation(ctx, openEv("api", t0, check.StatusDown, "a", "b"))
	require.NoError(t, err)
	fa := lead(t, s, "a/1")
	require.Equal(t, int64(1), fa.Epoch)
	items, err := s.ClaimOutbox(ctx, t0, 10, &fa) // leased to t0+60s at epoch 1
	require.NoError(t, err)
	require.Len(t, items, 2)
	require.NoError(t, s.MarkRetry(ctx, items[1].ID, items[1].ClaimEpoch, "x", t0.Add(30*time.Second)))

	n, err := s.ResetStaleClaims(ctx, 2, t0.Add(time.Second))
	require.NoError(t, err)
	require.Equal(t, 1, n)
	got, err := s.ClaimOutbox(ctx, t0.Add(time.Second), 10, nil)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, items[0].ID, got[0].ID)
}

func TestClaimOutboxOrdersWindowAnnouncements(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	syncOne(t, s, "api", t0)
	w, err := s.CreateMaintenanceWindow(ctx, w0(), 50, ann("deploys", "ops"), nil)
	require.NoError(t, err)
	inc := apply(t, s, openEv("api", t0.Add(time.Minute), check.StatusDown, "deploys"))
	e := &endAnn{chs: []string{"deploys"}}
	_, ended, err := s.EndMaintenanceWindow(ctx, w.ID, "jenkins", t0.Add(10*time.Minute), e.hooks(), nil)
	require.NoError(t, err)
	require.True(t, ended)

	rows := windowOutbox(t, s)
	require.Len(t, rows, 3)
	var started, ops, endedRow int64
	for _, r := range rows {
		switch {
		case r.Channel == "ops":
			ops = r.ID
		case r.Payload.Maintenance.Phase == "started":
			started = r.ID
		default:
			endedRow = r.ID
		}
	}
	var incRow int64
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT id FROM outbox WHERE incident_id = $1`, inc.ID).Scan(&incRow))

	ids := func(items []store.OutboxItem) []int64 {
		out := []int64{}
		for _, it := range items {
			out = append(out, it.ID)
		}
		return out
	}
	now := t0.Add(20 * time.Minute)
	got, err := s.ClaimOutbox(ctx, now, 10, nil)
	require.NoError(t, err)
	require.ElementsMatch(t, []int64{started, incRow, ops}, ids(got))
	var claimed store.OutboxItem
	for _, it := range got {
		if it.ID == started {
			claimed = it
		}
	}
	require.Equal(t, alert.EventMaintenance, claimed.Notification.Event)

	next := now.Add(5 * time.Minute)
	require.NoError(t, s.MarkRetry(ctx, started, claimed.ClaimEpoch, "slack 500", next))
	got, err = s.ClaimOutbox(ctx, next, 10, nil)
	require.NoError(t, err)
	require.Contains(t, ids(got), started)
	require.NotContains(t, ids(got), endedRow)
	for _, it := range got {
		if it.ID == started {
			claimed = it
		}
	}
	require.NoError(t, s.MarkSent(ctx, started, claimed.ClaimEpoch, next))
	got, err = s.ClaimOutbox(ctx, next.Add(2*time.Minute), 10, nil)
	require.NoError(t, err)
	require.Contains(t, ids(got), endedRow)
}

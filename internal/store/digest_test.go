package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/store"
)

func TestRecordAndEnqueueDigestDeduplicatesAndFences(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)

	latest, err := s.LatestDailyDigest(ctx)
	require.NoError(t, err)
	require.Nil(t, latest)

	f1 := lead(t, s, "a/1")
	t1 := time.Date(2026, 12, 19, 17, 0, 0, 0, time.UTC)
	n := alert.Notification{
		Event:    alert.EventDigest,
		Type:     "internal",
		Severity: "info",
		Level:    check.StatusDown,
		At:       t1,
		Digest: &alert.DigestInfo{
			Date: "2026-12-19", At: "09:00", Timezone: "America/Los_Angeles",
			ScheduledAt: t1, IncidentsTotal: 2,
		},
	}

	// Empty digest records the date and queues zero outbox rows.
	created, id, err := s.RecordAndEnqueueDigest(ctx, store.DailyDigestRecord{
		Date: "2026-12-18", Timezone: "America/Los_Angeles",
		ScheduledAt: t1.Add(-24 * time.Hour), CreatedAt: t1.Add(-24 * time.Hour),
		Incidents: 0, SourceErrors: 0,
	}, n, []string{"slack", "email"}, &f1)
	require.NoError(t, err)
	require.True(t, created)
	require.Positive(t, id)
	items, err := s.ClaimOutbox(ctx, t1, 10, &f1)
	require.NoError(t, err)
	require.Empty(t, items)

	// Non-empty digest deduplicates channel names and queues outbox rows.
	created, id, err = s.RecordAndEnqueueDigest(ctx, store.DailyDigestRecord{
		Date: "2026-12-19", Timezone: "America/Los_Angeles",
		ScheduledAt: t1, CreatedAt: t1, Incidents: 2, SourceErrors: 1,
	}, n, []string{"slack", "email", "slack"}, &f1)
	require.NoError(t, err)
	require.True(t, created)
	require.Positive(t, id)

	// Second attempt on the same local date is ignored even after leader change.
	require.NoError(t, s.ReleaseLease(ctx, f1.Holder, f1.Epoch))
	f2 := lead(t, s, "b/1")
	created, id2, err := s.RecordAndEnqueueDigest(ctx, store.DailyDigestRecord{
		Date: "2026-12-19", Timezone: "America/Los_Angeles",
		ScheduledAt: t1, CreatedAt: t1.Add(time.Minute), Incidents: 3, SourceErrors: 0,
	}, n, []string{"slack"}, &f2)
	require.NoError(t, err)
	require.False(t, created)
	require.Zero(t, id2)

	// Stale fence f1 is rejected on a new date.
	_, _, err = s.RecordAndEnqueueDigest(ctx, store.DailyDigestRecord{
		Date: "2026-12-20", Timezone: "America/Los_Angeles",
		ScheduledAt: t1.Add(24 * time.Hour), CreatedAt: t1.Add(24 * time.Hour), Incidents: 1,
	}, n, []string{"slack"}, &f1)
	require.ErrorIs(t, err, store.ErrNotLeader)

	// Outbox rows claim cleanly under f2 and preserve order per channel.
	items, err = s.ClaimOutbox(ctx, t1, 10, &f2)
	require.NoError(t, err)
	require.Len(t, items, 2)
	require.Equal(t, "slack", items[0].Channel)
	require.Equal(t, "email", items[1].Channel)
	require.Equal(t, alert.EventDigest, items[0].Notification.Event)
	require.Equal(t, 2, items[0].Notification.Digest.IncidentsTotal)

	// A digest row in backoff for an earlier date does not block a later date's digest.
	require.NoError(t, s.MarkRetry(ctx, items[0].ID, items[0].ClaimEpoch, "slack 500", t1.Add(time.Minute)))
	require.NoError(t, s.MarkSent(ctx, items[1].ID, items[1].ClaimEpoch, t1))
	t2 := t1.Add(24 * time.Hour)
	n2 := n
	n2.At = t2
	created, _, err = s.RecordAndEnqueueDigest(ctx, store.DailyDigestRecord{
		Date: "2026-12-20", Timezone: "America/Los_Angeles",
		ScheduledAt: t2, CreatedAt: t1.Add(10 * time.Second), Incidents: 1,
	}, n2, []string{"slack"}, &f2)
	require.NoError(t, err)
	require.True(t, created)
	nextDay, err := s.ClaimOutbox(ctx, t1.Add(20*time.Second), 10, &f2)
	require.NoError(t, err)
	require.Len(t, nextDay, 1)
	require.Equal(t, "slack", nextDay[0].Channel)
	require.Equal(t, alert.EventDigest, nextDay[0].Notification.Event)
	require.Equal(t, t2, nextDay[0].Notification.At)

	latest, err = s.LatestDailyDigest(ctx)
	require.NoError(t, err)
	require.NotNil(t, latest)
	require.Equal(t, "2026-12-20", latest.Date)
	require.Equal(t, 1, latest.Incidents)
	require.Equal(t, 0, latest.SourceErrors)
	require.Equal(t, []string{"slack"}, latest.Channels)
}

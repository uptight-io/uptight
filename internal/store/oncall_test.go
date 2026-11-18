package store_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/config"
	"github.com/brandonmc21/uptight/internal/store"
)

func override(channel string, start, end, created time.Time) config.OnCallOverride {
	return config.OnCallOverride{Rotation: "sre-primary", Channel: channel, StartsAt: start, EndsAt: end,
		Reason: "swap", CreatedBy: "alice", CreatedAt: created}
}

func TestOnCallOverridesCRUD(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	now := t0
	a, err := s.CreateOnCallOverride(ctx, override("pushover-bob", now.Add(time.Hour), now.Add(5*time.Hour), now))
	require.NoError(t, err)
	require.NotZero(t, a.ID)
	b, err := s.CreateOnCallOverride(ctx, override("pushover-carol", now, now.Add(2*time.Hour), now.Add(time.Minute)))
	require.NoError(t, err)
	require.Greater(t, b.ID, a.ID)

	got, err := s.OnCallOverrides(ctx, now)
	require.NoError(t, err)
	require.Len(t, got, 2)
	require.Equal(t, a.ID, got[0].ID)
	require.Equal(t, b.ID, got[1].ID)
	require.Equal(t, "sre-primary", got[0].Rotation)
	require.Equal(t, "pushover-bob", got[0].Channel)
	require.True(t, now.Add(time.Hour).Equal(got[0].StartsAt))
	require.True(t, now.Add(5*time.Hour).Equal(got[0].EndsAt))
	require.Equal(t, "swap", got[0].Reason)
	require.Equal(t, "alice", got[0].CreatedBy)
	require.True(t, now.Equal(got[0].CreatedAt))

	require.NoError(t, s.DeleteOnCallOverride(ctx, "sre-primary", a.ID, "bob", now.Add(2*time.Minute)))
	got, err = s.OnCallOverrides(ctx, now)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, b.ID, got[0].ID)
	require.ErrorIs(t, s.DeleteOnCallOverride(ctx, "sre-primary", a.ID, "bob", now), store.ErrOverrideNotFound)
	require.ErrorIs(t, s.DeleteOnCallOverride(ctx, "other", b.ID, "bob", now), store.ErrOverrideNotFound)

	es, err := s.ListAudit(ctx, store.AuditFilter{TargetKind: "oncall", Limit: 10})
	require.NoError(t, err)
	require.Len(t, es, 3)
	wantIDs := []int64{a.ID, b.ID, a.ID} // oldest first
	wantActions := []string{"oncall.override.create", "oncall.override.create", "oncall.override.delete"}
	wantActors := []string{"alice", "alice", "bob"}
	for i := range es {
		e := es[len(es)-1-i]
		require.Equal(t, wantActions[i], e.Action)
		require.Equal(t, "sre-primary", e.Target)
		require.Equal(t, wantActors[i], e.Actor)
		var detail struct {
			ID      int64  `json:"id"`
			Channel string `json:"channel"`
		}
		require.NoError(t, json.Unmarshal(e.Detail, &detail))
		require.Equal(t, wantIDs[i], detail.ID)
		require.NotEmpty(t, detail.Channel)
	}
}

func TestOnCallOverridesEndsAfter(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	now := t0
	_, err := s.CreateOnCallOverride(ctx, override("pushover-bob", now.Add(-5*time.Hour), now.Add(-time.Hour), now.Add(-6*time.Hour)))
	require.NoError(t, err)
	live, err := s.CreateOnCallOverride(ctx, override("pushover-carol", now.Add(-time.Hour), now.Add(time.Hour), now.Add(-2*time.Hour)))
	require.NoError(t, err)
	got, err := s.OnCallOverrides(ctx, now)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, live.ID, got[0].ID)
}

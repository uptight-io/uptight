package store_test

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/store"
)

func TestMutesLifecycle(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)

	_, err := s.CreateMute(ctx, store.Mute{Kind: "check", Target: "api", StartsAt: t0, EndsAt: t0, CreatedBy: "alice", CreatedAt: t0})
	require.Error(t, err)

	m, err := s.CreateMute(ctx, store.Mute{Kind: "tag", Tags: map[string][]string{"env": {"prod", "staging"}, "role": {"web"}},
		Reason: "deploy", StartsAt: t0, EndsAt: t0.Add(time.Hour), CreatedBy: "alice", CreatedAt: t0})
	require.NoError(t, err)
	require.Greater(t, m.ID, int64(0))
	require.Equal(t, map[string][]string{"env": {"prod", "staging"}, "role": {"web"}}, m.Tags)
	require.Equal(t, "deploy", m.Reason)
	require.Nil(t, m.EndedAt)

	active, err := s.ActiveMutes(ctx, t0.Add(time.Minute))
	require.NoError(t, err)
	require.Len(t, active, 1)
	require.Equal(t, m.ID, active[0].ID)
	require.Equal(t, "tag", active[0].Kind)
	require.Equal(t, m.Tags, active[0].Tags)
	require.True(t, t0.Add(time.Hour).Equal(active[0].EndsAt))
	require.Equal(t, "alice", active[0].CreatedBy)

	ended, err := s.EndMute(ctx, m.ID, "bob", t0.Add(2*time.Minute))
	require.NoError(t, err)
	require.Equal(t, "bob", ended.EndedBy)
	require.NotNil(t, ended.EndedAt)
	require.True(t, t0.Add(2*time.Minute).Equal(*ended.EndedAt))
	active, err = s.ActiveMutes(ctx, t0.Add(3*time.Minute))
	require.NoError(t, err)
	require.Empty(t, active)
	_, err = s.EndMute(ctx, m.ID, "bob", t0.Add(3*time.Minute))
	require.ErrorIs(t, err, store.ErrMuteNotFound)
	_, err = s.EndMute(ctx, 999, "bob", t0.Add(3*time.Minute))
	require.ErrorIs(t, err, store.ErrMuteNotFound)

	audit, err := s.ListAudit(ctx, store.AuditFilter{Limit: 10})
	require.NoError(t, err)
	var actions []string
	for _, a := range audit {
		actions = append(actions, a.Action)
		require.Equal(t, "mute", a.TargetKind)
		require.Equal(t, strconv.FormatInt(m.ID, 10), a.Target)
	}
	require.Equal(t, []string{"mute.end", "mute.create"}, actions)
	require.Equal(t, "bob", audit[0].Actor)
	require.Equal(t, "alice", audit[1].Actor)

	list, err := s.ListMutes(ctx, t0)
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.Equal(t, "bob", list[0].EndedBy)
}

func TestMutesActiveWindowAndList(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	mk := func(start, end time.Time) store.Mute {
		t.Helper()
		m, err := s.CreateMute(ctx, store.Mute{Kind: "check", Target: "api", StartsAt: start, EndsAt: end, CreatedBy: "alice", CreatedAt: t0})
		require.NoError(t, err)
		return m
	}
	expired := mk(t0.Add(-2*time.Hour), t0.Add(-time.Hour))
	current := mk(t0.Add(-time.Minute), t0.Add(time.Hour))
	future := mk(t0.Add(time.Hour), t0.Add(2*time.Hour))
	require.Equal(t, map[string][]string{}, current.Tags)

	active, err := s.ActiveMutes(ctx, t0)
	require.NoError(t, err)
	require.Len(t, active, 1)
	require.Equal(t, current.ID, active[0].ID)

	// An expired mute cannot be ended.
	_, err = s.EndMute(ctx, expired.ID, "bob", t0)
	require.ErrorIs(t, err, store.ErrMuteNotFound)

	list, err := s.ListMutes(ctx, t0.Add(-30*time.Minute))
	require.NoError(t, err)
	require.Len(t, list, 2)
	require.Equal(t, []int64{future.ID, current.ID}, []int64{list[0].ID, list[1].ID})
	list, err = s.ListMutes(ctx, t0.Add(-3*time.Hour))
	require.NoError(t, err)
	require.Len(t, list, 3)
	require.Equal(t, expired.ID, list[2].ID)
}

package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/store"
)

func TestPlanUsage(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)

	u, err := s.LoadPlanUsage(ctx)
	require.NoError(t, err)
	require.Nil(t, u, "no row until the leader counts")

	// Within the limit.
	got, err := s.RecordPlanUsage(ctx, 2, 50, t0)
	require.NoError(t, err)
	require.Equal(t, 2, got.Hosts)
	require.Equal(t, 50, got.MaxHosts)
	require.Nil(t, got.OverSince)
	require.True(t, got.CheckedAt.Equal(t0))

	// Over it: over_since is the first count over, and stays.
	got, err = s.RecordPlanUsage(ctx, 9, 8, t0.Add(time.Hour))
	require.NoError(t, err)
	require.NotNil(t, got.OverSince)
	require.True(t, got.OverSince.Equal(t0.Add(time.Hour)))
	_, err = s.RecordPlanUsage(ctx, 9, 8, t0.Add(2*time.Hour))
	require.NoError(t, err)
	_, err = s.RecordPlanUsage(ctx, 12, 8, t0.Add(3*time.Hour))
	require.NoError(t, err)
	u, err = s.LoadPlanUsage(ctx)
	require.NoError(t, err)
	require.Equal(t, 12, u.Hosts)
	require.True(t, u.OverSince.Equal(t0.Add(time.Hour)), "kept while over")
	require.True(t, u.CheckedAt.Equal(t0.Add(3*time.Hour)))

	// A new limit starts afresh, even when still over it.
	got, err = s.RecordPlanUsage(ctx, 12, 10, t0.Add(4*time.Hour))
	require.NoError(t, err)
	require.True(t, got.OverSince.Equal(t0.Add(4*time.Hour)))

	// Back within it: cleared; over again later starts a new grace.
	got, err = s.RecordPlanUsage(ctx, 10, 10, t0.Add(5*time.Hour))
	require.NoError(t, err)
	require.Nil(t, got.OverSince, "exactly at the limit is within it")
	got, err = s.RecordPlanUsage(ctx, 11, 10, t0.Add(6*time.Hour))
	require.NoError(t, err)
	require.True(t, got.OverSince.Equal(t0.Add(6*time.Hour)))

	require.NoError(t, s.ClearPlanUsage(ctx))
	u, err = s.LoadPlanUsage(ctx)
	require.NoError(t, err)
	require.Nil(t, u)
	require.NoError(t, s.ClearPlanUsage(ctx), "clearing nothing is fine")
}

func TestMigration00015DownUp(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	tables := []string{"plan_usage"}
	require.Equal(t, tables, existingTables(t, s, tables))
	_, err := s.RecordPlanUsage(ctx, 3, 2, t0)
	require.NoError(t, err)

	require.NoError(t, store.MigrateDownTo(ctx, s, 14))
	require.EqualValues(t, 14, appliedVersion(t, s))
	require.Empty(t, existingTables(t, s, tables))
	require.NoError(t, s.Migrate(ctx))
	require.EqualValues(t, latestMigration, appliedVersion(t, s))
	require.Equal(t, tables, existingTables(t, s, tables))
	u, err := s.LoadPlanUsage(ctx)
	require.NoError(t, err)
	require.Nil(t, u, "the down step dropped the row with the table")

	// The table holds one row at most.
	_, err = s.Pool().Exec(ctx, `INSERT INTO plan_usage (singleton, hosts, max_hosts, checked_at) VALUES (false, 1, 1, now())`)
	require.Error(t, err)
}

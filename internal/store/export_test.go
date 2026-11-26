package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// ChannelHealthSQL is exported for the query plan test.
const ChannelHealthSQL = channelHealthSQL

// CheckFence is exported for the lock tests.
var CheckFence = checkFence

// SetEscalationBeforeLock makes EnqueueEscalations run f after its unlocked
// decisions and before it locks; it returns a func restoring the default.
func SetEscalationBeforeLock(f func()) (restore func()) {
	escalationBeforeLock = f
	return func() { escalationBeforeLock = nil }
}

// MigrateTo applies the migrations up to and including version.
func MigrateTo(ctx context.Context, s *Store, version int64) error {
	provider, closeDB, err := s.newProvider()
	if err != nil {
		return err
	}
	defer closeDB()
	_, err = provider.UpTo(ctx, version)
	return err
}

// MigrateDownTo rolls the migrations back to version.
func MigrateDownTo(ctx context.Context, s *Store, version int64) error {
	provider, closeDB, err := s.newProvider()
	if err != nil {
		return err
	}
	defer closeDB()
	_, err = provider.DownTo(ctx, version)
	return err
}

// EnsurePartitions creates exactly the partitions Maintain creates at now,
// with no drop and no roll-up, so tests can make partitions on a schema
// below the roll-up's columns.
func EnsurePartitions(ctx context.Context, s *Store, now time.Time) error {
	now = now.UTC()
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		day := utcDay(now)
		for d := -1; d <= 2; d++ {
			if err := s.ensureDay(ctx, tx, day.AddDate(0, 0, d)); err != nil {
				return err
			}
		}
		month := utcMonth(now)
		for m := 0; m <= 1; m++ {
			if err := s.ensureMonth(ctx, tx, month.AddDate(0, m, 0)); err != nil {
				return err
			}
		}
		return s.ensureMonth(ctx, tx, now.Truncate(time.Hour).Add(-3*time.Hour))
	})
}

// SetSmallPackageScope sets the largest scope a package search aggregates
// directly (0 makes every search walk the names); it returns a func
// restoring the default.
func SetSmallPackageScope(n int) (restore func()) {
	old := smallPackageScope
	smallPackageScope = n
	return func() { smallPackageScope = old }
}

package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// PlanUsage is the plan_usage row: the leader's last count of monitored
// hosts against the licence's host limit.
type PlanUsage struct {
	Hosts    int
	MaxHosts int
	// OverSince is when Hosts first went over MaxHosts; nil within it.
	OverSince *time.Time
	CheckedAt time.Time
}

// RecordPlanUsage stores a count of hosts against maxHosts (above 0) taken
// at now, and returns the row. OverSince is kept while the count stays over
// the same limit, set to now when it first goes over, and cleared when it
// is back within the limit; a different limit (a new licence) starts afresh.
func (s *Store) RecordPlanUsage(ctx context.Context, hosts, maxHosts int, now time.Time) (PlanUsage, error) {
	var u PlanUsage
	err := s.pool.QueryRow(ctx, `
		INSERT INTO plan_usage (singleton, hosts, max_hosts, over_since, checked_at)
		VALUES (true, $1::int, $2::int, CASE WHEN $1::int > $2::int THEN $3::timestamptz END, $3)
		ON CONFLICT (singleton) DO UPDATE SET hosts = EXCLUDED.hosts, max_hosts = EXCLUDED.max_hosts,
		  over_since = CASE WHEN EXCLUDED.hosts > EXCLUDED.max_hosts THEN COALESCE(
		      CASE WHEN plan_usage.max_hosts = EXCLUDED.max_hosts THEN plan_usage.over_since END,
		      EXCLUDED.checked_at) END,
		  checked_at = EXCLUDED.checked_at
		RETURNING hosts, max_hosts, over_since, checked_at`,
		hosts, maxHosts, now).Scan(&u.Hosts, &u.MaxHosts, &u.OverSince, &u.CheckedAt)
	return u, err
}

// LoadPlanUsage returns the plan_usage row, or nil when there is none (no
// host limit, or not counted yet).
func (s *Store) LoadPlanUsage(ctx context.Context) (*PlanUsage, error) {
	var u PlanUsage
	err := s.pool.QueryRow(ctx, `SELECT hosts, max_hosts, over_since, checked_at FROM plan_usage`).
		Scan(&u.Hosts, &u.MaxHosts, &u.OverSince, &u.CheckedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

// ClearPlanUsage removes the plan_usage row: the edition has no host limit.
func (s *Store) ClearPlanUsage(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM plan_usage`)
	return err
}

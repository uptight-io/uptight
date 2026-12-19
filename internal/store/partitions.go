package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// Retention is how long raw and hourly rows are kept.
type Retention struct{ Raw, Hourly time.Duration }

const tsLayout = "2006-01-02 15:04:05"

func utcDay(t time.Time) time.Time {
	y, m, d := t.UTC().Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}

func utcMonth(t time.Time) time.Time {
	y, m, _ := t.UTC().Date()
	return time.Date(y, m, 1, 0, 0, 0, 0, time.UTC)
}

// ensureDay creates the daily results partition containing t (UTC).
func (s *Store) ensureDay(ctx context.Context, db dbtx, t time.Time) error {
	from := utcDay(t)
	to := from.AddDate(0, 0, 1)
	_, err := db.Exec(ctx, fmt.Sprintf(
		`CREATE TABLE IF NOT EXISTS results_p%s PARTITION OF results FOR VALUES FROM ('%s+00') TO ('%s+00')`,
		from.Format("20060102"), from.Format(tsLayout), to.Format(tsLayout)))
	if err != nil {
		return fmt.Errorf("create results partition: %w", err)
	}
	return nil
}

// ensureMonth creates the monthly results_hourly partition containing t (UTC).
func (s *Store) ensureMonth(ctx context.Context, db dbtx, t time.Time) error {
	from := utcMonth(t)
	to := from.AddDate(0, 1, 0)
	_, err := db.Exec(ctx, fmt.Sprintf(
		`CREATE TABLE IF NOT EXISTS results_hourly_p%s PARTITION OF results_hourly FOR VALUES FROM ('%s+00') TO ('%s+00')`,
		from.Format("200601"), from.Format(tsLayout), to.Format(tsLayout)))
	if err != nil {
		return fmt.Errorf("create results_hourly partition: %w", err)
	}
	return nil
}

// maintainLock serialises Maintain across nodes sharing one database.
const maintainLock = `SELECT pg_advisory_xact_lock(hashtext('uptight-maintain'))`

// Maintain creates upcoming partitions, drops expired ones and rolls recent
// hours up into results_hourly, keeping each check-hour's max(value) and
// max(value2) (a disk's peak used % and inode %). It is idempotent and safe to run from several
// nodes at once: it runs as two transactions, each under one advisory lock,
// so partition DDL locks are not held across the roll-up. It then sweeps
// expired auth state (PurgeAuth).
func (s *Store) Maintain(ctx context.Context, now time.Time, ret Retention) error {
	now = now.UTC()
	hour := now.Truncate(time.Hour)
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, maintainLock); err != nil {
			return fmt.Errorf("maintain lock: %w", err)
		}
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
		// Hours rolled up just after a month boundary belong to the previous month.
		if err := s.ensureMonth(ctx, tx, hour.Add(-3*time.Hour)); err != nil {
			return err
		}
		if err := s.dropExpired(ctx, tx, "results", "results_p", "20060102", func(from time.Time) time.Time { return from.AddDate(0, 0, 1) }, now.Add(-ret.Raw)); err != nil {
			return err
		}
		return s.dropExpired(ctx, tx, "results_hourly", "results_hourly_p", "200601", func(from time.Time) time.Time { return from.AddDate(0, 1, 0) }, now.Add(-ret.Hourly))
	})
	if err != nil {
		return err
	}

	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, maintainLock); err != nil {
			return fmt.Errorf("maintain lock: %w", err)
		}
		var httpCols int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM pg_attribute
			WHERE NOT attisdropped AND (
				(attrelid = 'results'::regclass AND attname = 'dns_ms') OR
				(attrelid = 'results_hourly'::regclass AND attname = 'avg_dns_ms')
			)`).Scan(&httpCols); err != nil {
			return fmt.Errorf("roll up results: %w", err)
		}
		q := `
		INSERT INTO results_hourly (bucket, check_id, total, up, warning, down, avg_ms, min_ms, max_ms, max_value, max_value2)
		SELECT date_trunc('hour', time), check_id, count(*),
			count(*) FILTER (WHERE status = 1), count(*) FILTER (WHERE status = 2), count(*) FILTER (WHERE status = 3),
			round(avg(latency_ms))::int, min(latency_ms), max(latency_ms), max(value), max(value2)
		FROM results WHERE time >= $1 AND time < $2
		GROUP BY date_trunc('hour', time), check_id
		ON CONFLICT (check_id, bucket) DO UPDATE SET total = EXCLUDED.total, up = EXCLUDED.up,
			warning = EXCLUDED.warning, down = EXCLUDED.down, avg_ms = EXCLUDED.avg_ms,
			min_ms = EXCLUDED.min_ms, max_ms = EXCLUDED.max_ms,
			max_value = EXCLUDED.max_value, max_value2 = EXCLUDED.max_value2`
		if httpCols == 2 {
			q = `
		INSERT INTO results_hourly (bucket, check_id, total, up, warning, down, avg_ms, min_ms, max_ms, max_value, max_value2,
			avg_dns_ms, avg_connect_ms, avg_tls_ms, avg_wait_ms, avg_download_ms, avg_body_bytes)
		SELECT date_trunc('hour', time), check_id, count(*),
			count(*) FILTER (WHERE status = 1), count(*) FILTER (WHERE status = 2), count(*) FILTER (WHERE status = 3),
			round(avg(latency_ms))::int, min(latency_ms), max(latency_ms), max(value), max(value2),
			round(avg(dns_ms))::int, round(avg(connect_ms))::int, round(avg(tls_ms))::int,
			round(avg(wait_ms))::int, round(avg(download_ms))::int, round(avg(body_bytes))::bigint
		FROM results WHERE time >= $1 AND time < $2
		GROUP BY date_trunc('hour', time), check_id
		ON CONFLICT (check_id, bucket) DO UPDATE SET total = EXCLUDED.total, up = EXCLUDED.up,
			warning = EXCLUDED.warning, down = EXCLUDED.down, avg_ms = EXCLUDED.avg_ms,
			min_ms = EXCLUDED.min_ms, max_ms = EXCLUDED.max_ms,
			max_value = EXCLUDED.max_value, max_value2 = EXCLUDED.max_value2,
			avg_dns_ms = EXCLUDED.avg_dns_ms, avg_connect_ms = EXCLUDED.avg_connect_ms,
			avg_tls_ms = EXCLUDED.avg_tls_ms, avg_wait_ms = EXCLUDED.avg_wait_ms,
			avg_download_ms = EXCLUDED.avg_download_ms, avg_body_bytes = EXCLUDED.avg_body_bytes`
		}
		if _, err := tx.Exec(ctx, q, hour.Add(-3*time.Hour), hour); err != nil {
			return fmt.Errorf("roll up results: %w", err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	_, err = s.PurgeAuth(ctx)
	return err
}

// dropExpired drops child partitions of parent whose upper bound is <= cutoff.
func (s *Store) dropExpired(ctx context.Context, db dbtx, parent, prefix, layout string, next func(time.Time) time.Time, cutoff time.Time) error {
	rows, err := db.Query(ctx, `
		SELECT c.relname FROM pg_inherits i
		JOIN pg_class c ON c.oid = i.inhrelid
		JOIN pg_class p ON p.oid = i.inhparent
		WHERE p.relname = $1 AND p.relnamespace = 'public'::regnamespace`, parent)
	if err != nil {
		return fmt.Errorf("list %s partitions: %w", parent, err)
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("list %s partitions: %w", parent, err)
	}
	for _, name := range names {
		if len(name) <= len(prefix) || name[:len(prefix)] != prefix {
			continue
		}
		from, err := time.Parse(layout, name[len(prefix):])
		if err != nil {
			continue
		}
		if !next(from).After(cutoff) {
			if _, err := db.Exec(ctx, fmt.Sprintf("DROP TABLE IF EXISTS %s", name)); err != nil {
				return fmt.Errorf("drop %s: %w", name, err)
			}
		}
	}
	return nil
}

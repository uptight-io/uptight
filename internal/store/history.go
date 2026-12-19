package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"

	"uptight.io/uptight/internal/check"
)

// Bucket is one hour of results for a check.
type Bucket struct {
	Start                                         time.Time
	Total, Up, Warning, Down, AvgMS, MinMS, MaxMS int
	// MaxValue and MaxValue2 are the hour's highest result Value and
	// Value2 (a disk's used % and inode %); nil when no result had one.
	MaxValue, MaxValue2 *int
	// AvgDNSMS..AvgDownloadMS and AvgBytes are the hour's mean HTTP phase
	// timings and download size; nil when no result had HTTP timings.
	AvgDNSMS, AvgConnectMS, AvgTLSMS, AvgWaitMS, AvgDownloadMS *int
	AvgBytes                                                   *int64
}

// Worst is the worst status seen in the bucket.
func (b Bucket) Worst() check.Status {
	switch {
	case b.Down > 0:
		return check.StatusDown
	case b.Warning > 0:
		return check.StatusWarning
	case b.Up > 0:
		return check.StatusUp
	}
	return check.StatusUnknown
}

// CheckRecord is a check row, retired or not.
type CheckRecord struct {
	ID                                        int64
	Name, Type, Env, Severity, Owner, AgentID string
	CreatedAt, UpdatedAt                      time.Time
	RetiredAt                                 *time.Time
}

// ErrCheckNotFound means no check has the requested name.
var ErrCheckNotFound = errors.New("check not found")

// CheckByName returns a check by name, including retired ones.
func (s *Store) CheckByName(ctx context.Context, name string) (CheckRecord, error) {
	var c CheckRecord
	err := s.pool.QueryRow(ctx, `
		SELECT id, name, type, env, severity, owner, COALESCE(agent_id, ''), created_at, updated_at, retired_at
		FROM checks WHERE name = $1`, name).Scan(&c.ID, &c.Name, &c.Type, &c.Env, &c.Severity, &c.Owner, &c.AgentID,
		&c.CreatedAt, &c.UpdatedAt, &c.RetiredAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return CheckRecord{}, ErrCheckNotFound
	}
	return c, err
}

// MaxHistoryIDs caps the ids accepted by HistoryBars.
const MaxHistoryIDs = 500

// HistoryBars returns up to 24 hourly buckets per check id, oldest first.
// Completed hours older than the last hour come from results_hourly; the last
// hour and the current one are read from raw results. Hours with no rows are
// absent.
func (s *Store) HistoryBars(ctx context.Context, ids []int64, now time.Time) (map[int64][]Bucket, error) {
	if len(ids) > MaxHistoryIDs {
		return nil, fmt.Errorf("history: too many ids (%d > %d)", len(ids), MaxHistoryIDs)
	}
	out := make(map[int64][]Bucket, len(ids))
	if err := s.hourBuckets(ctx, out, ids, now.UTC().Truncate(time.Hour).Add(-23*time.Hour), now); err != nil {
		return nil, fmt.Errorf("history bars: %w", err)
	}
	return out, nil
}

// ServiceHours returns the hourly buckets in [from, now] per check id, oldest
// first, built like HistoryBars: results_hourly before the last hour, raw
// results from the start of the last hour on. Hours with no rows are absent.
// Repeated ids are read once; the ids are queried in chunks of at most
// MaxHistoryIDs, so any number of ids is accepted.
func (s *Store) ServiceHours(ctx context.Context, ids []int64, from, now time.Time) (map[int64][]Bucket, error) {
	ids = slices.Compact(slices.Sorted(slices.Values(ids)))
	out := make(map[int64][]Bucket, len(ids))
	for chunk := range slices.Chunk(ids, MaxHistoryIDs) {
		if err := s.hourBuckets(ctx, out, chunk, from, now); err != nil {
			return nil, fmt.Errorf("service hours: %w", err)
		}
	}
	return out, nil
}

// hourBuckets adds the hourly buckets of ids in [from, now] to out, sorted
// oldest first: results_hourly for bucket in [from, hour-1h), raw results
// grouped by hour for time in [hour-1h, now], where hour is now truncated to
// the hour (UTC). MaxValue and MaxValue2 come from the same source as the
// counts: max_value/max_value2 of results_hourly, max(value)/max(value2) of
// the raw rows.
func (s *Store) hourBuckets(ctx context.Context, out map[int64][]Bucket, ids []int64, from, now time.Time) error {
	if len(ids) == 0 {
		return nil
	}
	now = now.UTC()
	last := now.Truncate(time.Hour).Add(-time.Hour)
	rs, err := s.pool.Query(ctx, `
		SELECT check_id, bucket, total, up, warning, down, avg_ms, min_ms, max_ms, max_value, max_value2,
			avg_dns_ms, avg_connect_ms, avg_tls_ms, avg_wait_ms, avg_download_ms, avg_body_bytes
		FROM results_hourly
		WHERE check_id = ANY($1) AND bucket >= $2 AND bucket < $3
		UNION ALL
		SELECT check_id, date_trunc('hour', time), count(*),
			count(*) FILTER (WHERE status = 1), count(*) FILTER (WHERE status = 2), count(*) FILTER (WHERE status = 3),
			round(avg(latency_ms))::int, min(latency_ms), max(latency_ms), max(value), max(value2),
			round(avg(dns_ms))::int, round(avg(connect_ms))::int, round(avg(tls_ms))::int,
			round(avg(wait_ms))::int, round(avg(download_ms))::int, round(avg(body_bytes))::bigint
		FROM results WHERE check_id = ANY($1) AND time >= $3 AND time <= $4
		GROUP BY check_id, date_trunc('hour', time)`,
		ids, from.UTC(), last, now)
	if err != nil {
		return err
	}
	defer rs.Close()
	touched := map[int64]bool{}
	for rs.Next() {
		var id int64
		b, err := scanBucketID(rs, &id)
		if err != nil {
			return err
		}
		out[id] = append(out[id], b)
		touched[id] = true
	}
	if err := rs.Err(); err != nil {
		return err
	}
	for id := range touched {
		bs := out[id]
		sort.Slice(bs, func(i, j int) bool { return bs[i].Start.Before(bs[j].Start) })
	}
	return nil
}

func scanBucketID(rs pgx.Rows, id *int64) (Bucket, error) {
	var b Bucket
	dest := []any{}
	if id != nil {
		dest = append(dest, id)
	}
	dest = append(dest, &b.Start, &b.Total, &b.Up, &b.Warning, &b.Down, &b.AvgMS, &b.MinMS, &b.MaxMS,
		&b.MaxValue, &b.MaxValue2, &b.AvgDNSMS, &b.AvgConnectMS, &b.AvgTLSMS, &b.AvgWaitMS, &b.AvgDownloadMS, &b.AvgBytes)
	if err := rs.Scan(dest...); err != nil {
		return Bucket{}, err
	}
	b.Start = b.Start.UTC()
	return b, nil
}

// HourlyHistory returns the rolled-up hours of one check in [from, to), ascending.
func (s *Store) HourlyHistory(ctx context.Context, id int64, from, to time.Time) ([]Bucket, error) {
	rs, err := s.pool.Query(ctx, `
		SELECT bucket, total, up, warning, down, avg_ms, min_ms, max_ms, max_value, max_value2,
			avg_dns_ms, avg_connect_ms, avg_tls_ms, avg_wait_ms, avg_download_ms, avg_body_bytes
		FROM results_hourly
		WHERE check_id = $1 AND bucket >= $2 AND bucket < $3 ORDER BY bucket`, id, from, to)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	out := []Bucket{}
	for rs.Next() {
		b, err := scanBucketID(rs, nil)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rs.Err()
}

// ResultRecord is one stored result.
type ResultRecord struct {
	Time      time.Time
	Status    check.Status
	LatencyMS int
	Message   string
	Detail    json.RawMessage
	Timing    *check.HTTPTiming
}

// RecentResults returns results newest first with time < before (a zero
// before means no upper bound). onlyProblems drops up results.
func (s *Store) RecentResults(ctx context.Context, id int64, before time.Time, limit int, onlyProblems bool) ([]ResultRecord, error) {
	return s.QueryResults(ctx, id, ResultQuery{Before: before, Limit: limit, OnlyProblems: onlyProblems})
}

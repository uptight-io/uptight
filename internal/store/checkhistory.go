package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"uptight.io/uptight/internal/check"
)

// ResultQuery selects a check's stored results, newest first. A zero time
// is unbounded.
type ResultQuery struct {
	Before       time.Time // time < Before: the paging cursor
	From         time.Time // time >= From
	To           time.Time // time < To
	Limit        int
	OnlyProblems bool // drop up results
}

// QueryResults returns a check's results newest first. The upper bound is
// the earlier non-zero of Before and To (exclusive), the lower bound is From
// (inclusive); with no From but an upper bound, it is upper - 31 days so
// Postgres can prune partitions.
func (s *Store) QueryResults(ctx context.Context, id int64, q ResultQuery) ([]ResultRecord, error) {
	sql := `SELECT time, status, latency_ms, COALESCE(message, ''), detail, dns_ms, connect_ms, tls_ms, wait_ms, download_ms, body_bytes FROM results WHERE check_id = $1`
	args := []any{id}
	arg := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}
	upper := q.Before
	if !q.To.IsZero() && (upper.IsZero() || q.To.Before(upper)) {
		upper = q.To
	}
	if !upper.IsZero() {
		sql += ` AND time < ` + arg(upper)
	}
	lower := q.From
	if lower.IsZero() && !upper.IsZero() {
		// The lower bound lets Postgres prune partitions.
		lower = upper.Add(-31 * 24 * time.Hour)
	}
	if !lower.IsZero() {
		sql += ` AND time >= ` + arg(lower)
	}
	if q.OnlyProblems {
		sql += ` AND status <> 1`
	}
	sql += fmt.Sprintf(` ORDER BY time DESC LIMIT %d`, q.Limit)
	rs, err := s.pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	out := []ResultRecord{}
	for rs.Next() {
		var r ResultRecord
		var st int16
		var detail []byte
		var dns, conn, tls, wait, dl *int
		var bodyBytes *int64
		if err := rs.Scan(&r.Time, &st, &r.LatencyMS, &r.Message, &detail, &dns, &conn, &tls, &wait, &dl, &bodyBytes); err != nil {
			return nil, err
		}
		r.Time = r.Time.UTC()
		r.Status = check.Status(st)
		if len(detail) > 0 {
			r.Detail = json.RawMessage(detail)
		}
		r.Timing = timingFromCols(dns, conn, tls, wait, dl, bodyBytes)
		out = append(out, r)
	}
	return out, rs.Err()
}

func timingFromCols(dns, conn, tls, wait, dl *int, bodyBytes *int64) *check.HTTPTiming {
	if dns == nil && conn == nil && tls == nil && wait == nil && dl == nil && bodyBytes == nil {
		return nil
	}
	val := func(p *int) int {
		if p == nil {
			return 0
		}
		return max(0, *p)
	}
	var bytes int64
	if bodyBytes != nil {
		bytes = max(0, *bodyBytes)
	}
	return &check.HTTPTiming{
		DNSMS: val(dns), ConnectMS: val(conn), TLSMS: val(tls),
		WaitMS: val(wait), DownloadMS: val(dl), Bytes: bytes,
	}
}

// LatencyP95 is the 95th percentile (percentile_disc, so an observed value)
// of a check's raw result latencies with from <= time <= to, every status
// included. It runs in its own transaction with statement_timeout set to
// timeout: a timeout gives ok false and no error, so a slow query never fails
// a page. No rows also gives ok false. A cancelled ctx is an error.
func (s *Store) LatencyP95(ctx context.Context, id int64, from, to time.Time, timeout time.Duration) (p95 int, ok bool, err error) {
	ms := max(timeout.Milliseconds(), 1)
	var v *int
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('statement_timeout', $1, true)`, strconv.FormatInt(ms, 10)); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT percentile_disc(0.95) WITHIN GROUP (ORDER BY latency_ms) FROM results
			WHERE check_id = $1 AND time >= $2 AND time <= $3`, id, from, to).Scan(&v)
	})
	var pgErr *pgconn.PgError
	if err != nil && errors.As(err, &pgErr) && pgErr.Code == "57014" && ctx.Err() == nil {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	if v == nil {
		return 0, false, nil
	}
	return *v, true, nil
}

// RangeIncident is an incident of one check that overlaps a time range.
type RangeIncident struct {
	ID         int64
	Level      check.Status // current level
	PeakLevel  check.Status // highest level it reached (escalations and de-escalations included)
	OpenedAt   time.Time    // UTC
	ResolvedAt *time.Time   // UTC; nil while open
	AckedBy    string       // "" when not acked
}

// rangeIncidentsWhere selects a check's incidents that overlap [$2, $3].
//
// Incidents are never pruned, so the naive "opened_at <= to AND (resolved_at
// IS NULL OR resolved_at >= from)" would read the check's whole incident
// history. It is not needed: a check's incidents never overlap
// (incidents_one_open allows one open incident per check, so each is
// resolved before the next opens), so the only incident opened before from
// that can reach into the range is the one opened last before it. Both parts
// use the incidents_check_opened index, and the predicate is exact.
const rangeIncidentsWhere = `i.check_name = $1 AND ((i.opened_at >= $2 AND i.opened_at <= $3) OR
	(i.id = (SELECT p.id FROM incidents p WHERE p.check_name = $1 AND p.opened_at < $2 ORDER BY p.opened_at DESC, p.id DESC LIMIT 1)
	 AND (i.resolved_at IS NULL OR i.resolved_at >= $2)))`

// CheckIncidentsInRange returns the incidents of check name that overlap
// [from, to], newest opened first and at most limit of them (never nil; none
// for limit <= 0), plus how many overlap the range and how many were opened
// inside it. PeakLevel is the highest of the current level and every event's
// level, so a de-escalated incident keeps its worst level.
func (s *Store) CheckIncidentsInRange(ctx context.Context, name string, from, to time.Time, limit int) (incs []RangeIncident, overlapping, opened int, err error) {
	incs = []RangeIncident{}
	if err = s.pool.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE i.opened_at >= $2) FROM incidents i WHERE `+rangeIncidentsWhere,
		name, from, to).Scan(&overlapping, &opened); err != nil {
		return incs, 0, 0, err
	}
	if limit <= 0 {
		return incs, overlapping, opened, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT i.id, i.level,
		GREATEST(i.level, COALESCE((SELECT max(e.level) FROM incident_events e WHERE e.incident_id = i.id), 0)) AS peak_level,
		i.opened_at, i.resolved_at, COALESCE(i.acked_by, '')
		FROM incidents i WHERE `+rangeIncidentsWhere+` ORDER BY i.opened_at DESC, i.id DESC LIMIT $4`,
		name, from, to, limit)
	if err != nil {
		return incs, 0, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var inc RangeIncident
		var level, peak int16
		if err := rows.Scan(&inc.ID, &level, &peak, &inc.OpenedAt, &inc.ResolvedAt, &inc.AckedBy); err != nil {
			return []RangeIncident{}, 0, 0, err
		}
		inc.Level, inc.PeakLevel = check.Status(level), check.Status(peak)
		inc.OpenedAt = inc.OpenedAt.UTC()
		if inc.ResolvedAt != nil {
			inc.ResolvedAt = new(inc.ResolvedAt.UTC())
		}
		incs = append(incs, inc)
	}
	if err := rows.Err(); err != nil {
		return []RangeIncident{}, 0, 0, err
	}
	return incs, overlapping, opened, nil
}

package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/store"
	"github.com/brandonmc21/uptight/internal/testutil"
)

// newHistStore opens a migrated store plus a raw connection to the same
// database, and creates the daily partitions around now before any insert.
func newHistStore(t *testing.T, names ...string) (*store.Store, *pgx.Conn, map[string]int64, time.Time) {
	t.Helper()
	ctx := context.Background()
	url := testutil.NewDB(t)
	s := openStore(t, url)
	require.NoError(t, s.Migrate(ctx))
	require.NoError(t, s.Maintain(ctx, time.Now(), store.Retention{Raw: 720 * time.Hour, Hourly: 9600 * time.Hour}))
	rows := make([]store.CheckRow, 0, len(names))
	for _, n := range names {
		rows = append(rows, row(n))
	}
	res, err := s.SyncChecks(ctx, rows, time.Now())
	require.NoError(t, err)
	conn, err := pgx.Connect(ctx, url)
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close(ctx) })
	t0 := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Hour)
	return s, conn, res.IDs, t0
}

func resultTimes(recs []store.ResultRecord) []time.Time {
	out := []time.Time{}
	for _, r := range recs {
		out = append(out, r.Time)
	}
	return out
}

func TestQueryResultsWindow(t *testing.T) {
	ctx := context.Background()
	s, _, ids, t0 := newHistStore(t, "w", "old")
	id, oldID := ids["w"], ids["old"]
	sec := func(i int) time.Time { return t0.Add(time.Duration(i) * time.Second) }
	for i := 1; i <= 10; i++ {
		r := store.ResultRow{Time: sec(i), CheckID: id, Status: check.StatusUp, LatencyMS: i}
		if i == 4 || i == 7 {
			r.Status = check.StatusDown
			r.Message = "boom"
		}
		require.NoError(t, s.InsertResult(ctx, r))
	}

	q := func(rq store.ResultQuery) []time.Time {
		t.Helper()
		got, err := s.QueryResults(ctx, id, rq)
		require.NoError(t, err)
		return resultTimes(got)
	}

	// From is inclusive, To exclusive.
	require.Equal(t, []time.Time{sec(6), sec(5), sec(4), sec(3)}, q(store.ResultQuery{From: sec(3), To: sec(7), Limit: 50}))

	// Paging with Before stays inside the window and repeats nothing.
	require.Equal(t, []time.Time{sec(6), sec(5)}, q(store.ResultQuery{From: sec(3), To: sec(7), Limit: 2}))
	require.Equal(t, []time.Time{sec(4), sec(3)}, q(store.ResultQuery{Before: sec(5), From: sec(3), To: sec(7), Limit: 2}))
	require.Equal(t, []time.Time{}, q(store.ResultQuery{Before: sec(3), From: sec(3), To: sec(7), Limit: 2}))

	// OnlyProblems inside the window.
	require.Equal(t, []time.Time{sec(4)}, q(store.ResultQuery{From: sec(3), To: sec(7), Limit: 50, OnlyProblems: true}))

	// To alone.
	require.Equal(t, []time.Time{sec(4), sec(3), sec(2), sec(1)}, q(store.ResultQuery{To: sec(5), Limit: 50}))

	// Before earlier than To wins.
	require.Equal(t, []time.Time{sec(3), sec(2), sec(1)}, q(store.ResultQuery{Before: sec(4), To: sec(9), Limit: 50}))

	// With no From, the lower bound is upper - 31 days (partition pruning).
	tooOld := t0.Add(-32*24*time.Hour + time.Hour)
	kept := t0.Add(-30 * 24 * time.Hour)
	for _, at := range []time.Time{tooOld, kept} {
		require.NoError(t, s.InsertResult(ctx, store.ResultRow{Time: at, CheckID: oldID, Status: check.StatusUp, LatencyMS: 1}))
	}
	got, err := s.QueryResults(ctx, oldID, store.ResultQuery{To: sec(5), Limit: 50})
	require.NoError(t, err)
	require.Equal(t, []time.Time{kept}, resultTimes(got))

	// RecentResults is a wrapper around QueryResults.
	recent, err := s.RecentResults(ctx, id, sec(5), 50, false)
	require.NoError(t, err)
	viaQuery, err := s.QueryResults(ctx, id, store.ResultQuery{Before: sec(5), Limit: 50})
	require.NoError(t, err)
	require.Equal(t, viaQuery, recent)
	require.Len(t, recent, 4)
	require.Equal(t, time.UTC, recent[0].Time.Location())
	require.Equal(t, check.StatusDown, recent[0].Status)
	require.Equal(t, "boom", recent[0].Message)
}

func TestLatencyP95(t *testing.T) {
	ctx := context.Background()
	s, _, ids, t0 := newHistStore(t, "p", "ends", "from")
	id := ids["p"]
	for i := 1; i <= 100; i++ {
		st := check.StatusUp
		if i%2 == 0 {
			st = check.StatusDown
		}
		require.NoError(t, s.InsertResult(ctx, store.ResultRow{Time: t0.Add(time.Duration(i-1) * time.Second), CheckID: id, Status: st, LatencyMS: i, Message: "m"}))
	}
	for _, at := range []time.Time{t0.Add(-time.Minute), t0.Add(time.Hour)} {
		require.NoError(t, s.InsertResult(ctx, store.ResultRow{Time: at, CheckID: id, Status: check.StatusUp, LatencyMS: 100000}))
	}

	p95, ok, err := s.LatencyP95(ctx, id, t0, t0.Add(99*time.Second), 3*time.Second)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, 95, p95)

	// Both ends are inclusive.
	from, to := t0, t0.Add(time.Minute)
	require.NoError(t, s.InsertResult(ctx, store.ResultRow{Time: from, CheckID: ids["ends"], Status: check.StatusUp, LatencyMS: 7}))
	require.NoError(t, s.InsertResult(ctx, store.ResultRow{Time: to, CheckID: ids["ends"], Status: check.StatusUp, LatencyMS: 9}))
	p95, ok, err = s.LatencyP95(ctx, ids["ends"], from, to, 3*time.Second)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, 9, p95)

	require.NoError(t, s.InsertResult(ctx, store.ResultRow{Time: from, CheckID: ids["from"], Status: check.StatusUp, LatencyMS: 7}))
	p95, ok, err = s.LatencyP95(ctx, ids["from"], from, from.Add(time.Minute), 3*time.Second)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, 7, p95)

	// No rows in range.
	p95, ok, err = s.LatencyP95(ctx, id, t0.Add(2*time.Hour), t0.Add(3*time.Hour), 3*time.Second)
	require.NoError(t, err)
	require.False(t, ok)
	require.Equal(t, 0, p95)
}

func TestLatencyP95Timeout(t *testing.T) {
	ctx := context.Background()
	s, conn, ids, t0 := newHistStore(t, "big")
	id := ids["big"]
	_, err := conn.Exec(ctx, `INSERT INTO results (time, check_id, status, latency_ms)
		SELECT $1::timestamptz + (g * interval '1 millisecond'), $2, 1, g % 5000 FROM generate_series(1, 300000) g`, t0, id)
	require.NoError(t, err)

	// With a generous timeout the same range has a p95, so the 1ms result
	// below is the timeout and not an empty range.
	p95, ok, err := s.LatencyP95(ctx, id, t0, t0.Add(time.Hour), 30*time.Second)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, 4749, p95) // 0..4999, 60 each: rank 285000 is 4749

	p95, ok, err = s.LatencyP95(ctx, id, t0, t0.Add(time.Hour), time.Millisecond)
	require.NoError(t, err, "a statement timeout is no p95, not an error")
	require.False(t, ok)
	require.Equal(t, 0, p95)

	ctx2, cancel := context.WithCancel(ctx)
	cancel()
	_, ok, err = s.LatencyP95(ctx2, id, t0, t0.Add(time.Hour), 3*time.Second)
	require.Error(t, err)
	require.False(t, ok)
}

func rangeIDs(incs []store.RangeIncident) []int64 {
	out := []int64{}
	for _, i := range incs {
		out = append(out, i.ID)
	}
	return out
}

func TestCheckIncidentsInRange(t *testing.T) {
	ctx := context.Background()
	s, conn, _, t0 := newHistStore(t, "a", "b", "c")
	from, to := t0, t0.Add(24*time.Hour)
	insert := func(name string, level check.Status, opened time.Time, resolved *time.Time, ackedBy *string) int64 {
		t.Helper()
		var ackedAt *time.Time
		if ackedBy != nil {
			ackedAt = &opened
		}
		var id int64
		require.NoError(t, conn.QueryRow(ctx, `INSERT INTO incidents (check_name, level, opened_at, resolved_at, acked_at, acked_by, message, channels, last_notified_at)
			VALUES ($1, $2, $3, $4, $5, $6, 'm', '{}', $3) RETURNING id`,
			name, int16(level), opened, resolved, ackedAt, ackedBy).Scan(&id))
		return id
	}
	event := func(id int64, kind string, level check.Status, at time.Time) {
		t.Helper()
		_, err := conn.Exec(ctx, `INSERT INTO incident_events (incident_id, at, kind, level) VALUES ($1, $2, $3, $4)`, id, at, kind, int16(level))
		require.NoError(t, err)
	}

	insert("a", check.StatusDown, from.Add(-2*time.Hour), new(from.Add(-time.Hour)), nil)
	a2 := insert("a", check.StatusWarning, from.Add(-time.Hour), new(from.Add(30*time.Minute)), new("alice"))
	a3 := insert("a", check.StatusWarning, from.Add(2*time.Hour), new(from.Add(3*time.Hour)), nil)
	event(a3, "opened", check.StatusDown, from.Add(2*time.Hour))
	event(a3, "deescalated", check.StatusWarning, from.Add(2*time.Hour+10*time.Minute))
	insert("a", check.StatusDown, to.Add(time.Hour), new(to.Add(2*time.Hour)), nil)
	a4 := insert("a", check.StatusDown, from.Add(5*time.Hour), nil, nil)
	insert("b", check.StatusDown, from.Add(time.Hour), nil, nil)
	insert("c", check.StatusDown, from.Add(-3*time.Hour), new(from.Add(-2*time.Hour)), nil)

	verify := func() {
		t.Helper()
		incs, overlapping, opened, err := s.CheckIncidentsInRange(ctx, "a", from, to, 50)
		require.NoError(t, err)
		require.Equal(t, []int64{a4, a3, a2}, rangeIDs(incs))
		require.Equal(t, 3, overlapping)
		require.Equal(t, 2, opened)

		i4, i3, i2 := incs[0], incs[1], incs[2]
		require.Equal(t, check.StatusWarning, i2.Level)
		require.Equal(t, "alice", i2.AckedBy)
		require.NotNil(t, i2.ResolvedAt)
		require.Equal(t, from.Add(30*time.Minute), *i2.ResolvedAt)
		require.Equal(t, time.UTC, i2.ResolvedAt.Location())
		require.Equal(t, time.UTC, i2.OpenedAt.Location())
		require.Equal(t, from.Add(-time.Hour), i2.OpenedAt)

		require.Nil(t, i4.ResolvedAt)
		require.Equal(t, "", i4.AckedBy)
		require.Equal(t, check.StatusDown, i4.Level)
		require.Equal(t, check.StatusDown, i4.PeakLevel)

		require.Equal(t, check.StatusWarning, i3.Level)
		require.Equal(t, check.StatusDown, i3.PeakLevel)
	}
	verify()

	incs, overlapping, opened, err := s.CheckIncidentsInRange(ctx, "a", from, to, 2)
	require.NoError(t, err)
	require.Equal(t, []int64{a4, a3}, rangeIDs(incs))
	require.Equal(t, 3, overlapping)
	require.Equal(t, 2, opened)

	incs, overlapping, opened, err = s.CheckIncidentsInRange(ctx, "a", from, to, 0)
	require.NoError(t, err)
	require.NotNil(t, incs)
	require.Empty(t, incs)
	require.Equal(t, 3, overlapping)
	require.Equal(t, 2, opened)

	// A long incident history before the range changes nothing.
	for k := 0; k < 200; k++ {
		opened := from.Add(-3*time.Hour - time.Duration(k)*48*time.Hour)
		insert("a", check.StatusDown, opened, new(opened.Add(time.Hour)), nil)
	}
	verify()

	incs, overlapping, opened, err = s.CheckIncidentsInRange(ctx, "c", from, to, 50)
	require.NoError(t, err)
	require.NotNil(t, incs)
	require.Empty(t, incs)
	require.Equal(t, 0, overlapping)
	require.Equal(t, 0, opened)
}

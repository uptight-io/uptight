package store_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/store"
	"uptight.io/uptight/internal/testutil"
)

func openStore(t *testing.T, url string) *store.Store {
	t.Helper()
	s, err := store.Open(context.Background(), url)
	require.NoError(t, err)
	t.Cleanup(s.Close)
	return s
}

func newStore(t *testing.T) *store.Store {
	t.Helper()
	s := openStore(t, testutil.NewDB(t))
	require.NoError(t, s.Migrate(context.Background()))
	return s
}

func row(name string) store.CheckRow {
	return store.CheckRow{Name: name, Type: "http", Env: "prod", Severity: "critical", Spec: json.RawMessage(`{"url":"x"}`)}
}

func TestMigrateIsIdempotent(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	require.NoError(t, s.Migrate(ctx))
	var kind string
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT relkind FROM pg_class WHERE relname='results'`).Scan(&kind))
	require.Equal(t, "p", kind)
}

func TestSyncChecksRetiresOnlyGitMissing(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	t0 := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	_, err := s.Pool().Exec(ctx, `INSERT INTO checks (name,type,env,severity,owner,spec,created_at,updated_at)
		VALUES ('stray','http','prod','info','agent','{}',$1,$1)`, t0)
	require.NoError(t, err)

	r1, err := s.SyncChecks(ctx, []store.CheckRow{row("a"), row("b")}, t0)
	require.NoError(t, err)
	require.Empty(t, r1.Retired)
	require.Len(t, r1.IDs, 2)

	r2, err := s.SyncChecks(ctx, []store.CheckRow{row("b")}, t0.Add(time.Minute))
	require.NoError(t, err)
	require.Equal(t, []string{"a"}, r2.Retired)
	require.Equal(t, r1.IDs["b"], r2.IDs["b"])

	var retired *time.Time
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT retired_at FROM checks WHERE name='stray'`).Scan(&retired))
	require.Nil(t, retired)

	r3, err := s.SyncChecks(ctx, []store.CheckRow{row("a"), row("b")}, t0.Add(2*time.Minute))
	require.NoError(t, err)
	require.Empty(t, r3.Retired)
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT retired_at FROM checks WHERE name='a'`).Scan(&retired))
	require.Nil(t, retired)
	require.Equal(t, r1.IDs["a"], r3.IDs["a"])
	require.Equal(t, r1.IDs["b"], r3.IDs["b"])
}

func TestSyncChecksRetiresMissingUIRow(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	t0 := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	u := row("u")
	u.Owner = "ui"
	_, err := s.SyncChecks(ctx, []store.CheckRow{u, row("g")}, t0)
	require.NoError(t, err)
	r, err := s.SyncChecks(ctx, []store.CheckRow{row("g")}, t0.Add(time.Minute))
	require.NoError(t, err)
	require.Equal(t, []string{"u"}, r.Retired)
}

func TestSyncChecksGitTakesOverUIRowKeepsID(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	t0 := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	u := row("x")
	u.Owner = "ui"
	r1, err := s.SyncChecks(ctx, []store.CheckRow{u}, t0)
	require.NoError(t, err)
	c, err := s.CheckByName(ctx, "x")
	require.NoError(t, err)
	require.Equal(t, "ui", c.Owner)
	r2, err := s.SyncChecks(ctx, []store.CheckRow{row("x")}, t0.Add(time.Minute))
	require.NoError(t, err)
	require.Equal(t, r1.IDs["x"], r2.IDs["x"])
	c, err = s.CheckByName(ctx, "x")
	require.NoError(t, err)
	require.Equal(t, "git", c.Owner)
}

func TestSyncChecksAgentOwnedStillErrors(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	t0 := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	_, err := s.Pool().Exec(ctx, `INSERT INTO checks (name,type,env,severity,owner,spec,created_at,updated_at)
		VALUES ('x','http','prod','info','agent','{}',$1,$1)`, t0)
	require.NoError(t, err)
	_, err = s.SyncChecks(ctx, []store.CheckRow{row("x")}, t0)
	require.ErrorContains(t, err, "owned by agent")
}

func TestInsertResultStoresMessageOnlyWhenNotUp(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	require.NoError(t, s.Maintain(ctx, now, store.Retention{Raw: 720 * time.Hour, Hourly: 9600 * time.Hour}))

	detail := json.RawMessage(`{"k":1}`)
	require.NoError(t, s.InsertResult(ctx, store.ResultRow{Time: now, CheckID: 1, Status: check.StatusUp, LatencyMS: 5, Message: "fine", Detail: detail}))
	require.NoError(t, s.InsertResult(ctx, store.ResultRow{Time: now.Add(time.Second), CheckID: 1, Status: check.StatusDown, LatencyMS: 5, Message: "boom", Detail: detail}))
	// A failing-step body truncated mid-rune must still be insertable.
	require.NoError(t, s.InsertResult(ctx, store.ResultRow{Time: now.Add(2 * time.Second), CheckID: 1, Status: check.StatusDown, LatencyMS: 5, Message: "body \xe2\x82", Detail: detail}))
	// KeepMessage preserves up messages (such as zip download summaries).
	require.NoError(t, s.InsertResult(ctx, store.ResultRow{Time: now.Add(3 * time.Second), CheckID: 1, Status: check.StatusUp, LatencyMS: 5, Message: "200 · 5ms · 3 files, 1.2 KiB", KeepMessage: true}))

	var msg, det *string
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT message, detail::text FROM results WHERE status=1 AND time=$1`, now).Scan(&msg, &det))
	require.Nil(t, msg)
	require.Nil(t, det)
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT message, detail::text FROM results WHERE status=1 AND time=$1`, now.Add(3*time.Second)).Scan(&msg, &det))
	require.Equal(t, "200 · 5ms · 3 files, 1.2 KiB", *msg)
	require.Nil(t, det)
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT message, detail::text FROM results WHERE status=3 AND latency_ms=5 AND time=$1`, now.Add(time.Second)).Scan(&msg, &det))
	require.Equal(t, "boom", *msg)
	require.JSONEq(t, `{"k":1}`, *det)
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT message FROM results WHERE time=$1`, now.Add(2*time.Second)).Scan(&msg))
	require.Equal(t, "body �", *msg)
}

func TestInsertResultStoresValues(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	require.NoError(t, s.Maintain(ctx, now, store.Retention{Raw: 720 * time.Hour, Hourly: 9600 * time.Hour}))

	require.NoError(t, s.InsertResult(ctx, store.ResultRow{Time: now, CheckID: 1, Status: check.StatusUp, LatencyMS: 5,
		Message: "fine", Detail: json.RawMessage(`{"k":1}`), Value: new(62), Value2: new(12)}))
	require.NoError(t, s.InsertResult(ctx, store.ResultRow{Time: now.Add(time.Second), CheckID: 1, Status: check.StatusDown, LatencyMS: 5,
		Message: "full", Value: new(97)}))
	require.NoError(t, s.InsertResult(ctx, store.ResultRow{Time: now.Add(2 * time.Second), CheckID: 1, Status: check.StatusUp, LatencyMS: 5}))
	require.NoError(t, s.InsertResult(ctx, store.ResultRow{Time: now.Add(3 * time.Second), CheckID: 1, Status: check.StatusUp, LatencyMS: 5,
		Value: new(0), Value2: new(0)}))

	type got struct {
		V, V2       *int16
		Msg, Detail *string
	}
	rows, err := s.Pool().Query(ctx, `SELECT value, value2, message, detail::text FROM results ORDER BY time`)
	require.NoError(t, err)
	var all []got
	for rows.Next() {
		var g got
		require.NoError(t, rows.Scan(&g.V, &g.V2, &g.Msg, &g.Detail))
		all = append(all, g)
	}
	require.NoError(t, rows.Err())
	require.Equal(t, []got{
		{V: new(int16(62)), V2: new(int16(12))},
		{V: new(int16(97)), Msg: new("full")},
		{},
		{V: new(int16(0)), V2: new(int16(0))}, // zero is kept, not turned into NULL
	}, all)
}

func TestInsertResultValueOutOfRange(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	require.NoError(t, s.Maintain(ctx, now, store.Retention{Raw: 720 * time.Hour, Hourly: 9600 * time.Hour}))

	in := []struct{ v, v2 int }{{101, 100}, {-1, -5}, {40000, 1 << 20}}
	for i, c := range in {
		require.NoError(t, s.InsertResult(ctx, store.ResultRow{Time: now.Add(time.Duration(i) * time.Second), CheckID: 1,
			Status: check.StatusUp, LatencyMS: 5, Value: new(c.v), Value2: new(c.v2)}))
	}
	rows, err := s.Pool().Query(ctx, `SELECT value, value2 FROM results ORDER BY time`)
	require.NoError(t, err)
	var all [][2]*int16
	for rows.Next() {
		var p [2]*int16
		require.NoError(t, rows.Scan(&p[0], &p[1]))
		all = append(all, p)
	}
	require.NoError(t, rows.Err())
	require.Equal(t, [][2]*int16{{nil, new(int16(100))}, {nil, nil}, {nil, nil}}, all)
}

func TestInsertResultCreatesMissingPartition(t *testing.T) {
	ctx := context.Background()
	url := testutil.NewDB(t)
	s := openStore(t, url)
	require.NoError(t, s.Migrate(ctx))
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	require.NoError(t, s.InsertResult(ctx, store.ResultRow{Time: now.Add(240 * time.Hour), CheckID: 1, Status: check.StatusUp, LatencyMS: 1}))

	var dbname string
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT current_database()`).Scan(&dbname))
	_, err := s.Pool().Exec(ctx, `ALTER DATABASE `+dbname+` SET timezone='America/Los_Angeles'`)
	require.NoError(t, err)
	s.Close()

	s2 := openStore(t, url)
	// 03:00 UTC is still the previous evening in Los Angeles.
	at := time.Date(2027, 3, 3, 3, 0, 0, 0, time.UTC)
	require.NoError(t, s2.InsertResult(ctx, store.ResultRow{Time: at, CheckID: 1, Status: check.StatusUp, LatencyMS: 1}))
	var n int
	require.NoError(t, s2.Pool().QueryRow(ctx, `SELECT count(*) FROM results_p20270303 WHERE time=$1`, at).Scan(&n))
	require.Equal(t, 1, n)
}

func TestRevisions(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	_, ok, err := s.LastAppliedRevision(ctx)
	require.NoError(t, err)
	require.False(t, ok)
	at := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	require.NoError(t, s.RecordRevision(ctx, "aaa", true, nil, at))
	require.NoError(t, s.RecordRevision(ctx, "bbb", false, []string{"x"}, at.Add(time.Minute)))
	rev, ok, err := s.LastAppliedRevision(ctx)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, "aaa", rev)
}

func TestMigrateConcurrently(t *testing.T) {
	ctx := context.Background()
	url := testutil.NewDB(t)
	a, b := openStore(t, url), openStore(t, url)

	errs := make(chan error, 2)
	for _, s := range []*store.Store{a, b} {
		go func() { errs <- s.Migrate(ctx) }()
	}
	require.NoError(t, <-errs)
	require.NoError(t, <-errs)
	require.NoError(t, a.Migrate(ctx))
}

package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/store"
	"uptight.io/uptight/internal/testutil"
)

func partitionExists(t *testing.T, s *store.Store, name string) bool {
	t.Helper()
	var ok bool
	require.NoError(t, s.Pool().QueryRow(context.Background(), `SELECT to_regclass($1) IS NOT NULL`, name).Scan(&ok))
	return ok
}

func TestMaintainDropsOldPartitionsAndRollsUp(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	now := time.Date(2026, 11, 6, 12, 30, 0, 0, time.UTC)
	ret := store.Retention{Raw: 720 * time.Hour, Hourly: 9600 * time.Hour}

	old := now.Add(-40 * 24 * time.Hour)
	require.NoError(t, s.Maintain(ctx, old, ret))
	oldName := "results_p" + old.Format("20060102")
	require.True(t, partitionExists(t, s, oldName))

	hour := now.Truncate(time.Hour).Add(-2 * time.Hour)
	for i, c := range []struct {
		st check.Status
		ms int
	}{{check.StatusUp, 10}, {check.StatusUp, 20}, {check.StatusDown, 30}} {
		require.NoError(t, s.InsertResult(ctx, store.ResultRow{Time: hour.Add(time.Duration(i) * time.Minute), CheckID: 1, Status: c.st, LatencyMS: c.ms, Message: "m"}))
	}

	check1 := func() {
		t.Helper()
		var total, up, warn, down, avg, min, max, n int
		require.NoError(t, s.Pool().QueryRow(ctx, `SELECT count(*) FROM results_hourly`).Scan(&n))
		require.Equal(t, 1, n)
		require.NoError(t, s.Pool().QueryRow(ctx, `SELECT total, up, warning, down, avg_ms, min_ms, max_ms FROM results_hourly WHERE check_id=1 AND bucket=$1`, hour).
			Scan(&total, &up, &warn, &down, &avg, &min, &max))
		require.Equal(t, []int{3, 2, 0, 1, 20, 10, 30}, []int{total, up, warn, down, avg, min, max})
	}

	require.NoError(t, s.Maintain(ctx, now, ret))
	require.False(t, partitionExists(t, s, oldName))
	require.True(t, partitionExists(t, s, "results_p"+now.Format("20060102")))
	require.True(t, partitionExists(t, s, "results_hourly_p"+now.Format("200601")))
	check1()

	require.NoError(t, s.Maintain(ctx, now, ret))
	check1()
}

func TestInsertResultCleansMessage(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	now := time.Now().UTC()
	require.NoError(t, s.InsertResult(ctx, store.ResultRow{Time: now, CheckID: 1, Status: check.StatusDown, Message: "bad\x00byte"}))
	var msg string
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT message FROM results`).Scan(&msg))
	require.Equal(t, "bad�byte", msg)
}

func TestMaintainConcurrently(t *testing.T) {
	ctx := context.Background()
	url := testutil.NewDB(t)
	a, b := openStore(t, url), openStore(t, url)
	require.NoError(t, a.Migrate(ctx))
	require.NoError(t, b.Migrate(ctx))

	now := time.Date(2026, 11, 6, 12, 30, 0, 0, time.UTC)
	ret := store.Retention{Raw: 720 * time.Hour, Hourly: 9600 * time.Hour}
	for round := 0; round < 10; round++ {
		at := now.Add(time.Duration(round) * 24 * time.Hour)
		errs := make(chan error, 2)
		for _, s := range []*store.Store{a, b} {
			go func() { errs <- s.Maintain(ctx, at, ret) }()
		}
		require.NoError(t, <-errs, "round %d", round)
		require.NoError(t, <-errs, "round %d", round)
	}
}

func TestMaintainRollsUpMaxValue(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	now := time.Date(2026, 11, 6, 12, 30, 0, 0, time.UTC)
	ret := store.Retention{Raw: 720 * time.Hour, Hourly: 9600 * time.Hour}
	require.NoError(t, s.Maintain(ctx, now, ret))
	hour := now.Truncate(time.Hour).Add(-2 * time.Hour)

	for i, v := range []struct{ used, inode int }{{30, 10}, {70, 12}, {40, 11}} {
		require.NoError(t, s.InsertResult(ctx, store.ResultRow{Time: hour.Add(time.Duration(i) * time.Minute), CheckID: 1,
			Status: check.StatusUp, LatencyMS: 5, Value: new(v.used), Value2: new(v.inode)}))
	}
	for _, m := range []int{5, 6} {
		require.NoError(t, s.InsertResult(ctx, store.ResultRow{Time: hour.Add(time.Duration(m) * time.Minute), CheckID: 2,
			Status: check.StatusUp, LatencyMS: 5}))
	}

	maxima := func(id int64) (*int, *int) {
		t.Helper()
		var v, v2 *int
		require.NoError(t, s.Pool().QueryRow(ctx, `SELECT max_value, max_value2 FROM results_hourly WHERE check_id=$1 AND bucket=$2`, id, hour).
			Scan(&v, &v2))
		return v, v2
	}

	require.NoError(t, s.Maintain(ctx, now, ret))
	v, v2 := maxima(1)
	require.Equal(t, new(70), v)
	require.Equal(t, new(12), v2)
	v, v2 = maxima(2)
	require.Nil(t, v)
	require.Nil(t, v2)

	require.NoError(t, s.InsertResult(ctx, store.ResultRow{Time: hour.Add(30 * time.Minute), CheckID: 1,
		Status: check.StatusUp, LatencyMS: 5, Value: new(80)}))
	require.NoError(t, s.Maintain(ctx, now, ret))
	v, v2 = maxima(1)
	require.Equal(t, new(80), v, "the conflict path updates max_value")
	require.Equal(t, new(12), v2)
}

func TestMaintainRollsUpHTTPTiming(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	now := time.Date(2026, 11, 6, 12, 30, 0, 0, time.UTC)
	ret := store.Retention{Raw: 720 * time.Hour, Hourly: 9600 * time.Hour}
	require.NoError(t, s.Maintain(ctx, now, ret))
	hour := now.Truncate(time.Hour).Add(-2 * time.Hour)

	require.NoError(t, s.InsertResult(ctx, store.ResultRow{Time: hour.Add(time.Minute), CheckID: 7,
		Status: check.StatusUp, LatencyMS: 40,
		Timing: &check.HTTPTiming{DNSMS: 4, ConnectMS: 8, TLSMS: 10, WaitMS: 12, DownloadMS: 6, Bytes: 1000}}))
	require.NoError(t, s.InsertResult(ctx, store.ResultRow{Time: hour.Add(2 * time.Minute), CheckID: 7,
		Status: check.StatusUp, LatencyMS: 80,
		Timing: &check.HTTPTiming{DNSMS: 6, ConnectMS: 12, TLSMS: 20, WaitMS: 28, DownloadMS: 14, Bytes: 3000}}))

	require.NoError(t, s.Maintain(ctx, now, ret))
	var dns, conn, tls, wait, dl *int
	var bytes *int64
	require.NoError(t, s.Pool().QueryRow(ctx,
		`SELECT avg_dns_ms, avg_connect_ms, avg_tls_ms, avg_wait_ms, avg_download_ms, avg_body_bytes
		 FROM results_hourly WHERE check_id=$1 AND bucket=$2`, 7, hour).Scan(&dns, &conn, &tls, &wait, &dl, &bytes))
	require.Equal(t, new(5), dns)
	require.Equal(t, new(10), conn)
	require.Equal(t, new(15), tls)
	require.Equal(t, new(20), wait)
	require.Equal(t, new(10), dl)
	require.Equal(t, new(int64(2000)), bytes)
}

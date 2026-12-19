package store_test

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/store"
)

var histNow = time.Date(2026, 11, 6, 12, 30, 0, 0, time.UTC)

func histRetention() store.Retention {
	return store.Retention{Raw: 720 * time.Hour, Hourly: 9600 * time.Hour}
}

func at(h, m, sec int) time.Time {
	return time.Date(2026, 11, 6, h, m, sec, 0, time.UTC)
}

func TestHistoryBarsMergesHourlyAndRaw(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	require.NoError(t, s.Maintain(ctx, histNow, histRetention()))
	syncOne(t, s, "site", histNow)
	rec, err := s.CheckByName(ctx, "site")
	require.NoError(t, err)
	id := rec.ID
	for _, r := range []struct {
		t   time.Time
		st  check.Status
		lat int
	}{
		{at(9, 10, 0), check.StatusUp, 100},
		{at(9, 20, 0), check.StatusDown, 300},
		{at(11, 5, 0), check.StatusWarning, 200},
		{at(11, 40, 0), check.StatusUp, 100},
		{at(12, 10, 0), check.StatusUp, 100},
	} {
		require.NoError(t, s.InsertResult(ctx, store.ResultRow{Time: r.t, CheckID: id, Status: r.st, LatencyMS: r.lat, Message: "m"}))
	}
	require.NoError(t, s.Maintain(ctx, histNow, histRetention()))

	bars, err := s.HistoryBars(ctx, []int64{id, 999}, histNow)
	require.NoError(t, err)
	require.Len(t, bars[id], 3)
	require.Equal(t, store.Bucket{Start: at(9, 0, 0), Total: 2, Up: 1, Down: 1, AvgMS: 200, MinMS: 100, MaxMS: 300}, bars[id][0])
	require.Equal(t, at(11, 0, 0), bars[id][1].Start)
	require.Equal(t, 2, bars[id][1].Total)
	require.Equal(t, 1, bars[id][1].Up)
	require.Equal(t, 1, bars[id][1].Warning)
	require.Equal(t, at(12, 0, 0), bars[id][2].Start)
	require.Equal(t, 1, bars[id][2].Total)
	require.Len(t, bars[999], 0)

	require.Equal(t, check.StatusDown, bars[id][0].Worst())
	require.Equal(t, check.StatusWarning, bars[id][1].Worst())
	require.Equal(t, check.StatusUnknown, store.Bucket{Total: 2}.Worst())
}

func TestHistoryBarsCapsIDs(t *testing.T) {
	s := newStore(t)
	_, err := s.HistoryBars(context.Background(), make([]int64, 501), histNow)
	require.ErrorContains(t, err, "too many ids")
}

func TestHourlyHistoryRange(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	require.NoError(t, s.Maintain(ctx, histNow, histRetention()))
	syncOne(t, s, "site", histNow)
	rec, err := s.CheckByName(ctx, "site")
	require.NoError(t, err)
	require.NoError(t, s.InsertResult(ctx, store.ResultRow{Time: at(9, 10, 0), CheckID: rec.ID, Status: check.StatusUp, LatencyMS: 100}))
	require.NoError(t, s.InsertResult(ctx, store.ResultRow{Time: at(11, 5, 0), CheckID: rec.ID, Status: check.StatusUp, LatencyMS: 100}))
	require.NoError(t, s.Maintain(ctx, histNow, histRetention()))

	got, err := s.HourlyHistory(ctx, rec.ID, at(9, 0, 0), at(11, 0, 0))
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, at(9, 0, 0), got[0].Start)
}

func TestRecentResultsCursorAndSteps(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	require.NoError(t, s.Maintain(ctx, histNow, histRetention()))
	syncOne(t, s, "site", histNow)
	rec, err := s.CheckByName(ctx, "site")
	require.NoError(t, err)
	for i := 1; i <= 5; i++ {
		r := store.ResultRow{Time: at(12, 0, i), CheckID: rec.ID, Status: check.StatusUp, LatencyMS: 10}
		if i%2 == 1 {
			r.Status = check.StatusDown
			r.Message = "boom"
			r.Detail = json.RawMessage(`{"steps":[{"index":1}]}`)
		}
		require.NoError(t, s.InsertResult(ctx, r))
	}

	got, err := s.RecentResults(ctx, rec.ID, time.Time{}, 2, false)
	require.NoError(t, err)
	require.Len(t, got, 2)
	require.Equal(t, at(12, 0, 5), got[0].Time)
	require.Equal(t, at(12, 0, 4), got[1].Time)

	got, err = s.RecentResults(ctx, rec.ID, at(12, 0, 4), 10, false)
	require.NoError(t, err)
	require.Len(t, got, 3)

	got, err = s.RecentResults(ctx, rec.ID, time.Time{}, 10, true)
	require.NoError(t, err)
	require.Len(t, got, 3)
	for _, r := range got {
		require.Equal(t, check.StatusDown, r.Status)
		require.Contains(t, string(r.Detail), "steps")
		require.NotEmpty(t, r.Message)
	}
}

func TestCheckByNameIncludesRetired(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	syncOne(t, s, "a", histNow)
	_, err := s.SyncChecks(ctx, []store.CheckRow{}, histNow.Add(time.Minute))
	require.NoError(t, err)
	rec, err := s.CheckByName(ctx, "a")
	require.NoError(t, err)
	require.NotNil(t, rec.RetiredAt)
	require.Equal(t, "git", rec.Owner)
	_, err = s.CheckByName(ctx, "zz")
	require.ErrorIs(t, err, store.ErrCheckNotFound)
}

func TestRecentRevisionsNewestFirst(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	require.NoError(t, s.RecordRevision(ctx, "r1", true, nil, histNow))
	require.NoError(t, s.RecordRevision(ctx, "r2", false, []string{"p"}, histNow.Add(time.Minute)))
	got, err := s.RecentRevisions(ctx, 10)
	require.NoError(t, err)
	require.Len(t, got, 2)
	require.Equal(t, "r2", got[0].Revision)
	require.False(t, got[0].Applied)
	require.Equal(t, []string{"p"}, got[0].Problems)
	require.Equal(t, "r1", got[1].Revision)
	require.True(t, got[1].Applied)
}

func TestServiceHoursSpansRollupAndRaw(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	old := time.Date(2026, 11, 3, 14, 30, 0, 0, time.UTC) // three days before histNow
	require.NoError(t, s.Maintain(ctx, old, histRetention()))
	require.NoError(t, s.Maintain(ctx, histNow, histRetention()))
	syncOne(t, s, "site", histNow)
	rec, err := s.CheckByName(ctx, "site")
	require.NoError(t, err)
	id := rec.ID
	insert := func(at time.Time, st check.Status) {
		t.Helper()
		require.NoError(t, s.InsertResult(ctx, store.ResultRow{Time: at, CheckID: id, Status: st, LatencyMS: 100, Message: "m"}))
	}
	insert(time.Date(2026, 11, 3, 12, 10, 0, 0, time.UTC), check.StatusDown) // before from: left out
	insert(time.Date(2026, 11, 3, 13, 10, 0, 0, time.UTC), check.StatusUp)
	insert(time.Date(2026, 11, 3, 13, 20, 0, 0, time.UTC), check.StatusDown)
	require.NoError(t, s.Maintain(ctx, old, histRetention())) // rolls up 11:00..13:00 on Nov 3
	insert(at(9, 10, 0), check.StatusUp)
	insert(at(9, 20, 0), check.StatusDown)
	insert(at(11, 5, 0), check.StatusWarning)
	insert(at(11, 40, 0), check.StatusUp)
	insert(at(12, 10, 0), check.StatusUp)
	require.NoError(t, s.Maintain(ctx, histNow, histRetention())) // rolls up 9:00..11:00
	// Written after the roll-up: results_hourly says 2 for 11:00, raw says 3.
	insert(at(11, 50, 0), check.StatusUp)

	got, err := s.ServiceHours(ctx, []int64{id, 999}, histNow.Add(-72*time.Hour), histNow)
	require.NoError(t, err)
	require.Len(t, got[999], 0)
	bs := got[id]
	require.Len(t, bs, 4)
	require.Equal(t, store.Bucket{Start: time.Date(2026, 11, 3, 13, 0, 0, 0, time.UTC), Total: 2, Up: 1, Down: 1, AvgMS: 100, MinMS: 100, MaxMS: 100}, bs[0])
	require.Equal(t, at(9, 0, 0), bs[1].Start)
	require.Equal(t, 2, bs[1].Total)
	require.Equal(t, at(11, 0, 0), bs[2].Start)
	require.Equal(t, 3, bs[2].Total, "the last completed hour comes from raw results")
	require.Equal(t, 2, bs[2].Up)
	require.Equal(t, 1, bs[2].Warning)
	require.Equal(t, at(12, 0, 0), bs[3].Start)
	require.Equal(t, 1, bs[3].Total)

	none, err := s.ServiceHours(ctx, nil, histNow.Add(-72*time.Hour), histNow)
	require.NoError(t, err)
	require.Empty(t, none)
}

func TestServiceHoursChunks(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	require.NoError(t, s.Maintain(ctx, histNow, histRetention()))
	rows := make([]store.CheckRow, store.MaxHistoryIDs+1)
	for i := range rows {
		rows[i] = row(fmt.Sprintf("c%03d", i))
	}
	res, err := s.SyncChecks(ctx, rows, histNow)
	require.NoError(t, err)
	ids := make([]int64, 0, len(rows))
	for _, id := range res.IDs {
		ids = append(ids, id)
		require.NoError(t, s.InsertResult(ctx, store.ResultRow{Time: at(12, 10, 0), CheckID: id, Status: check.StatusUp, LatencyMS: 5}))
	}
	require.Len(t, ids, store.MaxHistoryIDs+1)

	got, err := s.ServiceHours(ctx, ids, histNow.Add(-24*time.Hour), histNow)
	require.NoError(t, err)
	require.Len(t, got, store.MaxHistoryIDs+1)
	for _, id := range ids {
		require.Len(t, got[id], 1)
		require.Equal(t, 1, got[id][0].Up)
	}

	// The ids may repeat; each check is still read once.
	got, err = s.ServiceHours(ctx, append(ids, ids[0]), histNow.Add(-24*time.Hour), histNow)
	require.NoError(t, err)
	require.Len(t, got[ids[0]], 1)
}

// insertUsageRows stores the disk-usage rows of the max-value history tests
// for check "site", rolls them up at histNow and then writes one more row in
// the previous hour, after the roll-up. It returns the check id.
func insertUsageRows(t *testing.T, s *store.Store) int64 {
	t.Helper()
	ctx := context.Background()
	require.NoError(t, s.Maintain(ctx, histNow, histRetention()))
	syncOne(t, s, "site", histNow)
	rec, err := s.CheckByName(ctx, "site")
	require.NoError(t, err)
	insert := func(at time.Time, v, v2 *int) {
		t.Helper()
		require.NoError(t, s.InsertResult(ctx, store.ResultRow{Time: at, CheckID: rec.ID, Status: check.StatusUp, LatencyMS: 5, Value: v, Value2: v2}))
	}
	insert(at(9, 10, 0), new(55), new(5))
	insert(at(9, 20, 0), new(50), nil)
	insert(at(10, 10, 0), nil, nil)
	insert(at(11, 5, 0), new(60), nil)
	insert(at(12, 10, 0), new(30), nil)
	insert(at(12, 11, 0), new(70), new(20))
	insert(at(12, 12, 0), new(40), nil)
	require.NoError(t, s.Maintain(ctx, histNow, histRetention()))
	insert(at(11, 50, 0), new(65), nil) // written after the roll-up
	return rec.ID
}

// requireUsageBuckets checks the four buckets written by insertUsageRows.
func requireUsageBuckets(t *testing.T, bs []store.Bucket) {
	t.Helper()
	require.Len(t, bs, 4)
	require.Equal(t, at(9, 0, 0), bs[0].Start)
	require.Equal(t, new(55), bs[0].MaxValue)
	require.Equal(t, new(5), bs[0].MaxValue2)
	require.Equal(t, at(10, 0, 0), bs[1].Start)
	require.Nil(t, bs[1].MaxValue)
	require.Nil(t, bs[1].MaxValue2)
	require.Equal(t, at(11, 0, 0), bs[2].Start)
	require.Equal(t, new(65), bs[2].MaxValue, "the previous hour comes from raw results, late row included")
	require.Nil(t, bs[2].MaxValue2)
	require.Equal(t, at(12, 0, 0), bs[3].Start)
	require.Equal(t, new(70), bs[3].MaxValue)
	require.Equal(t, new(20), bs[3].MaxValue2)
}

func TestHistoryBarsCarriesMaxValue(t *testing.T) {
	s := newStore(t)
	id := insertUsageRows(t, s)
	bars, err := s.HistoryBars(context.Background(), []int64{id}, histNow)
	require.NoError(t, err)
	requireUsageBuckets(t, bars[id])
}

func TestServiceHoursCarriesMaxValue(t *testing.T) {
	s := newStore(t)
	id := insertUsageRows(t, s)
	got, err := s.ServiceHours(context.Background(), []int64{id}, histNow.Add(-72*time.Hour), histNow)
	require.NoError(t, err)
	requireUsageBuckets(t, got[id])
}

func TestHourlyHistoryMaxValue(t *testing.T) {
	s := newStore(t)
	id := insertUsageRows(t, s)
	got, err := s.HourlyHistory(context.Background(), id, at(0, 0, 0), at(11, 0, 0))
	require.NoError(t, err)
	require.Len(t, got, 2)
	require.Equal(t, at(9, 0, 0), got[0].Start)
	require.Equal(t, new(55), got[0].MaxValue)
	require.Equal(t, new(5), got[0].MaxValue2)
	require.Equal(t, at(10, 0, 0), got[1].Start)
	require.Nil(t, got[1].MaxValue)
	require.Nil(t, got[1].MaxValue2)
}

func TestHistoryCarriesHTTPTiming(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	id := int64(42)
	// 09:00 rolled up with mixed pre-upgrade (nil) and post-upgrade rows.
	require.NoError(t, s.InsertResult(ctx, store.ResultRow{
		Time: at(9, 10, 0), CheckID: id, Status: check.StatusUp, LatencyMS: 100,
	}))
	require.NoError(t, s.InsertResult(ctx, store.ResultRow{
		Time: at(9, 20, 0), CheckID: id, Status: check.StatusUp, LatencyMS: 150,
		Timing: &check.HTTPTiming{DNSMS: 10, ConnectMS: 20, TLSMS: 30, WaitMS: 70, DownloadMS: 20, Bytes: 2048},
	}))
	require.NoError(t, s.InsertResult(ctx, store.ResultRow{
		Time: at(9, 30, 0), CheckID: id, Status: check.StatusUp, LatencyMS: 190,
		Timing: &check.HTTPTiming{DNSMS: 20, ConnectMS: 30, TLSMS: 50, WaitMS: 80, DownloadMS: 10, Bytes: 4096},
	}))
	require.NoError(t, s.Maintain(ctx, histNow, store.Retention{Raw: 720 * time.Hour, Hourly: 9600 * time.Hour}))

	// 12:00 raw current hour.
	require.NoError(t, s.InsertResult(ctx, store.ResultRow{
		Time: at(12, 5, 0), CheckID: id, Status: check.StatusUp, LatencyMS: 60,
		Timing: &check.HTTPTiming{DNSMS: 5, ConnectMS: 10, TLSMS: 15, WaitMS: 25, DownloadMS: 5, Bytes: 1024},
	}))

	bars, err := s.HistoryBars(ctx, []int64{id}, histNow)
	require.NoError(t, err)
	require.Len(t, bars[id], 2)
	b9 := bars[id][0]
	require.Equal(t, new(15), b9.AvgDNSMS)
	require.Equal(t, new(25), b9.AvgConnectMS)
	require.Equal(t, new(40), b9.AvgTLSMS)
	require.Equal(t, new(75), b9.AvgWaitMS)
	require.Equal(t, new(15), b9.AvgDownloadMS)
	require.Equal(t, new(int64(3072)), b9.AvgBytes)

	b12 := bars[id][1]
	require.Equal(t, new(5), b12.AvgDNSMS)
	require.Equal(t, new(int64(1024)), b12.AvgBytes)

	recs, err := s.QueryResults(ctx, id, store.ResultQuery{Limit: 10})
	require.NoError(t, err)
	require.Len(t, recs, 4)
	require.Equal(t, &check.HTTPTiming{DNSMS: 5, ConnectMS: 10, TLSMS: 15, WaitMS: 25, DownloadMS: 5, Bytes: 1024}, recs[0].Timing)
	require.Nil(t, recs[3].Timing)
}

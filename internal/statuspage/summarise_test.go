package statuspage_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agents"
	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/config"
	"github.com/brandonmc21/uptight/internal/statuspage"
	"github.com/brandonmc21/uptight/internal/store"
)

var day0 = time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)

func services() *agents.Services {
	return agents.CompileServices([]config.Service{
		{Name: "web", Display: "Web", Members: config.ServiceMembers{Checks: []string{"a", "b"}}},
		{Name: "pool", MinUp: 2, Members: config.ServiceMembers{Checks: []string{"p1", "p2", "p3"}}},
		{Name: "crit", CriticalMembers: []string{"db"}, Members: config.ServiceMembers{Checks: []string{"db", "app"}}},
	})
}

var (
	up   = store.Bucket{Total: 4, Up: 4}
	down = store.Bucket{Total: 4, Down: 4}
	warn = store.Bucket{Total: 4, Up: 2, Warning: 2}
)

// series returns one bucket per hour of [day0, day0+hours), using pick to
// choose each hour's bucket; pick returning ok == false leaves the hour out.
func series(hours int, pick func(i int) (store.Bucket, bool)) []store.Bucket {
	var out []store.Bucket
	for i := range hours {
		b, ok := pick(i)
		if !ok {
			continue
		}
		b.Start = day0.Add(time.Duration(i) * time.Hour)
		out = append(out, b)
	}
	return out
}

func always(b store.Bucket) func(int) (store.Bucket, bool) {
	return func(int) (store.Bucket, bool) { return b, true }
}

func dates(n int) []string {
	out := make([]string, n)
	for i := range n {
		out[i] = day0.AddDate(0, 0, i).Format("2006-01-02")
	}
	return out
}

func TestMemberHour(t *testing.T) {
	for _, tc := range []struct {
		b    store.Bucket
		want check.Status
	}{
		{store.Bucket{Total: 4, Down: 2}, check.StatusDown},
		{store.Bucket{Total: 4, Down: 1, Warning: 1}, check.StatusWarning},
		{store.Bucket{Total: 4, Down: 1, Up: 3}, check.StatusUp},
		{store.Bucket{Total: 4, Up: 0}, check.StatusUnknown},
		{store.Bucket{}, check.StatusUnknown},
		{store.Bucket{Total: 3, Down: 1, Up: 2}, check.StatusUp},
		{store.Bucket{Total: 4, Warning: 2, Up: 2}, check.StatusWarning},
		{store.Bucket{Total: 4, Up: 1}, check.StatusUp},
	} {
		require.Equal(t, tc.want, statuspage.MemberHour(tc.b), "%+v", tc.b)
	}
}

func TestSummariseDayIsWorstHour(t *testing.T) {
	hours := map[int64][]store.Bucket{
		1: series(48, func(i int) (store.Bucket, bool) {
			if i == 30 {
				return down, true
			}
			return up, true
		}),
		2: series(48, always(up)),
	}
	h := statuspage.Summarise(services(), "web", []statuspage.Member{{"a", 1}, {"b", 2}}, hours, day0, 2)
	d := dates(2)
	require.Equal(t, []statuspage.Day{{d[0], "up"}, {d[1], "degraded"}}, h.Days)
	require.NotNil(t, h.UptimePct)
	require.Equal(t, 100.0, *h.UptimePct)
}

func TestSummariseCriticalMemberDown(t *testing.T) {
	hours := map[int64][]store.Bucket{
		1: series(48, func(i int) (store.Bucket, bool) {
			if i == 5 {
				return down, true
			}
			return up, true
		}),
		2: series(48, always(up)),
	}
	h := statuspage.Summarise(services(), "crit", []statuspage.Member{{"db", 1}, {"app", 2}}, hours, day0, 2)
	d := dates(2)
	require.Equal(t, []statuspage.Day{{d[0], "down"}, {d[1], "up"}}, h.Days)
	require.Equal(t, round2(100*47.0/48), *h.UptimePct)
}

func TestSummariseMinUp(t *testing.T) {
	members := []statuspage.Member{{"p1", 1}, {"p2", 2}, {"p3", 3}}
	for _, tc := range []struct {
		up   int
		want string
	}{{1, "down"}, {2, "degraded"}, {3, "up"}} {
		hours := map[int64][]store.Bucket{}
		for i, m := range members {
			b := down
			if i < tc.up {
				b = up
			}
			hours[m.ID] = series(24, always(b))
		}
		h := statuspage.Summarise(services(), "pool", members, hours, day0, 1)
		require.Equal(t, []statuspage.Day{{dates(1)[0], tc.want}}, h.Days, "%d up", tc.up)
	}
}

func TestSummariseUptimeCountsDegradedAsAvailable(t *testing.T) {
	hours := map[int64][]store.Bucket{
		1: series(48, func(i int) (store.Bucket, bool) {
			switch i {
			case 3, 40: // no data: two unknown hours
				return store.Bucket{}, false
			case 10:
				return down, true
			case 11, 12, 30:
				return warn, true
			}
			return up, true
		}),
	}
	h := statuspage.Summarise(services(), "web", []statuspage.Member{{"a", 1}}, hours, day0, 2)
	require.NotNil(t, h.UptimePct)
	require.Equal(t, 97.83, *h.UptimePct)
	require.Equal(t, round2(100*45.0/46), *h.UptimePct)
	d := dates(2)
	require.Equal(t, []statuspage.Day{{d[0], "down"}, {d[1], "degraded"}}, h.Days)

	none := statuspage.Summarise(services(), "web", []statuspage.Member{{"a", 1}}, map[int64][]store.Bucket{}, day0, 3)
	require.Nil(t, none.UptimePct)
	require.Len(t, none.Days, 3)
	for _, day := range none.Days {
		require.Equal(t, "unknown", day.State)
	}

	empty := statuspage.Summarise(services(), "web", nil, nil, day0, 1)
	require.Nil(t, empty.UptimePct)
	require.Equal(t, []statuspage.Day{{dates(1)[0], "unknown"}}, empty.Days)
}

func TestSummariseMemberWithoutDataIgnored(t *testing.T) {
	hours := map[int64][]store.Bucket{
		1: series(48, always(up)),
		2: series(48, func(i int) (store.Bucket, bool) { return up, i >= 24 }),
	}
	h := statuspage.Summarise(services(), "web", []statuspage.Member{{"a", 1}, {"b", 2}}, hours, day0, 2)
	d := dates(2)
	require.Equal(t, []statuspage.Day{{d[0], "up"}, {d[1], "up"}}, h.Days)
	require.Equal(t, 100.0, *h.UptimePct)
}

func TestSummariseIgnoresBucketsOutsideRange(t *testing.T) {
	hours := map[int64][]store.Bucket{1: {
		{Start: day0.Add(-time.Hour), Total: 1, Down: 1},
		{Start: day0.Add(2 * time.Hour), Total: 1, Up: 1},
		{Start: day0.Add(24 * time.Hour), Total: 1, Down: 1},
	}}
	h := statuspage.Summarise(services(), "web", []statuspage.Member{{"a", 1}}, hours, day0, 1)
	require.Equal(t, []statuspage.Day{{dates(1)[0], "up"}}, h.Days)
	require.Equal(t, 100.0, *h.UptimePct)
}

func TestSummariseDaysOldestFirst(t *testing.T) {
	h := statuspage.Summarise(services(), "web", []statuspage.Member{{"a", 1}}, map[int64][]store.Bucket{1: series(24, always(up))}, day0, 90)
	require.Len(t, h.Days, 90)
	require.Equal(t, day0.Format("2006-01-02"), h.Days[0].Date)
	require.Equal(t, day0.AddDate(0, 0, 89).Format("2006-01-02"), h.Days[89].Date)
	require.Equal(t, "up", h.Days[0].State)
	require.Equal(t, "unknown", h.Days[1].State)
}

func TestPublicAndOverall(t *testing.T) {
	for in, want := range map[string]string{"up": "operational", "degraded": "degraded", "down": "outage", "unknown": "unknown", "": "unknown", "warning": "unknown"} {
		require.Equal(t, want, statuspage.Public(in), in)
	}
	require.Equal(t, "degraded", statuspage.Overall([]string{"operational", "degraded"}, ""))
	require.Equal(t, "outage", statuspage.Overall([]string{"operational"}, "outage"))
	require.Equal(t, "operational", statuspage.Overall([]string{"operational"}, "info"))
	require.Equal(t, "unknown", statuspage.Overall(nil, ""))
	require.Equal(t, "operational", statuspage.Overall([]string{"unknown", "operational"}, ""))
	require.Equal(t, "outage", statuspage.Overall([]string{"degraded", "outage", "operational"}, ""))
	require.Equal(t, "unknown", statuspage.Overall([]string{"unknown"}, "info"))
	require.Equal(t, "degraded", statuspage.Overall([]string{"unknown"}, "degraded"))
	require.Equal(t, "degraded", statuspage.Overall([]string{"operational"}, "degraded"))
	require.Equal(t, "outage", statuspage.Overall([]string{"outage"}, "degraded"))
	require.Equal(t, "outage", statuspage.Overall(nil, "outage"))
}

func round2(x float64) float64 { return float64(int(x*100+0.5)) / 100 }

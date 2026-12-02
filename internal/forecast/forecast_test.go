package forecast

import (
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

var now = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

// series is hours hourly points ending at now (the last one at now), with
// f(h) the value h hours before now, rounded up like df.
func series(hours int, f func(h float64) float64) []Point {
	var out []Point
	for h := hours - 1; h >= 0; h-- {
		out = append(out, Point{At: now.Add(-time.Duration(h) * time.Hour), Pct: int(math.Ceil(f(float64(h))))})
	}
	return out
}

func hours(t *testing.T, p *int) int {
	t.Helper()
	require.NotNil(t, p)
	return *p
}

func TestSteadyGrowth(t *testing.T) {
	// 3 points a day, 86% now: critical (95) in 3 days, full in about 5.
	pts := series(7*24, func(h float64) float64 { return 86 - 3*h/24 })
	tr := Fit(pts, 95, now)
	require.Equal(t, Filling, tr.State)
	require.Equal(t, MethodHourly, tr.Method)
	require.InDelta(t, 3, tr.RatePerDay, 0.1)
	require.InDelta(t, 72, hours(t, tr.CriticalInHours), 4)
	require.Equal(t, "about 3 days", tr.CriticalIn)
	require.Equal(t, "about 5 days", tr.FullIn)
	require.Equal(t, now.Add(-(7*24-1)*time.Hour), *tr.Since)

	d := FitDisk(pts, nil, 95, 95, now)
	require.Equal(t, "full in about 5 days", d.Summary)
	require.Equal(t, Space, d.Resource)
	require.Nil(t, d.Inodes)
	msg, ok := d.WarnWithin(7, 86, nil)
	require.True(t, ok)
	require.Equal(t, "critical (95%) in about 3 days", msg)
	_, ok = d.WarnWithin(2, 86, nil)
	require.False(t, ok)
	_, ok = d.WarnWithin(0, 86, nil)
	require.False(t, ok, "off")
	_, ok = d.WarnWithin(7, 60, nil)
	require.False(t, ok, "cleaned up since the forecast")
}

func TestFlat(t *testing.T) {
	tr := Fit(series(7*24, func(float64) float64 { return 62 }), 95, now)
	require.Equal(t, NotFilling, tr.State)
	require.Equal(t, ReasonFlat, tr.Reason)
	require.Nil(t, tr.CriticalInHours)
	require.Equal(t, "not filling", FitDisk(series(48, func(float64) float64 { return 62 }), nil, 95, 95, now).Summary)
}

func TestNoisyFlat(t *testing.T) {
	// Hourly peaks wobbling between 61 and 63.
	tr := Fit(series(7*24, func(h float64) float64 { return 62 + math.Sin(h) }), 95, now)
	require.Equal(t, NotFilling, tr.State)
}

func TestShrinking(t *testing.T) {
	tr := Fit(series(3*24, func(h float64) float64 { return 50 + h/24 }), 95, now)
	require.Equal(t, NotFilling, tr.State)
	require.Equal(t, ReasonShrinking, tr.Reason)
	require.Less(t, tr.RatePerDay, 0.0)
}

func TestTooLittleHistory(t *testing.T) {
	tr := Fit(series(20, func(h float64) float64 { return 80 - h }), 95, now)
	require.Equal(t, Unknown, tr.State)
	require.Equal(t, ReasonTooLittleHistory, tr.Reason)
	require.Equal(t, 80, tr.NowPct)
	require.Equal(t, "", FitDisk(nil, nil, 95, 95, now).Summary)

	// A day's span but too few points (a reporting gap).
	sparse := []Point{{now.Add(-30 * time.Hour), 50}, {now.Add(-10 * time.Hour), 55}, {now, 60}}
	require.Equal(t, ReasonTooLittleHistory, Fit(sparse, 95, now).Reason)
}

func TestNoRecentData(t *testing.T) {
	pts := series(3*24, func(h float64) float64 { return 80 - h/24 })
	tr := Fit(pts, 95, now.Add(5*time.Hour))
	require.Equal(t, Unknown, tr.State)
	require.Equal(t, ReasonNoRecentData, tr.Reason)
}

func TestSlowGrowthPastHorizon(t *testing.T) {
	// 0.2 points a day from 40%: critical in about 9 months.
	tr := Fit(series(7*24, func(h float64) float64 { return 40 - 0.2*h/24 }), 95, now)
	require.Equal(t, NotFilling, tr.State)
	require.Equal(t, ReasonSlow, tr.Reason)
	require.Nil(t, tr.CriticalInHours)
	require.Equal(t, "not filling soon", FitDisk(series(7*24, func(h float64) float64 { return 40 - 0.2*h/24 }), nil, 95, 95, now).Summary)
}

func TestOneOffCleanup(t *testing.T) {
	// Filling at 1 point a day, then a cleanup two days ago took 30
	// points off, and since then it fills at 4 points a day: the recent
	// slope wins.
	pts := series(7*24, func(h float64) float64 {
		if h >= 48 {
			return 90 - h/24
		}
		return 60 + 4*(48-h)/24
	})
	tr := Fit(pts, 95, now)
	require.Equal(t, Filling, tr.State)
	require.Equal(t, MethodHourly, tr.Method)
	require.InDelta(t, 4, tr.RatePerDay, 0.2)
	require.Equal(t, now.Add(-47*time.Hour), *tr.Since)
	require.Equal(t, "about 7 days", tr.CriticalIn)
}

func TestRecentCleanup(t *testing.T) {
	// One cleanup 10 hours ago: too little since to say anything.
	pts := series(7*24, func(h float64) float64 {
		if h >= 10 {
			return 90 - h/24
		}
		return 60
	})
	tr := Fit(pts, 95, now)
	require.Equal(t, Unknown, tr.State)
	require.Equal(t, ReasonRecentDrop, tr.Reason)
}

// rotating is a disk that rotates its logs every day at the same hour,
// losing 8 points, and whose daily high grows by growth points a day,
// with an 8-point climb each day.
func rotating(growth float64) []Point {
	return series(7*24, func(h float64) float64 {
		day := math.Floor((h + 6) / 24) // rotation 6 hours ago, then every 24h
		into := 24 - math.Mod(h+6, 24)  // hours since that day's rotation
		return 80 - growth*day + 8*into/24
	})
}

func TestSawtoothFilling(t *testing.T) {
	tr := Fit(rotating(1.5), 95, now)
	require.Equal(t, Filling, tr.State)
	require.Equal(t, MethodDailyPeaks, tr.Method)
	require.InDelta(t, 1.5, tr.RatePerDay, 0.3)
	// The highs are at 88 and rise 1.5 a day: critical in about 5 days.
	require.InDelta(t, 5*24, hours(t, tr.CriticalInHours), 30)
}

func TestSawtoothFlat(t *testing.T) {
	tr := Fit(rotating(0), 95, now)
	require.Equal(t, NotFilling, tr.State)
	require.Equal(t, MethodDailyPeaks, tr.Method)
}

func TestSawtoothShrinking(t *testing.T) {
	tr := Fit(rotating(-1), 95, now)
	require.Equal(t, NotFilling, tr.State)
	require.Equal(t, ReasonShrinking, tr.Reason)
}

func TestIrregular(t *testing.T) {
	// Jumps up and down by 4 (below a big drop) around a slow rise: no
	// line fits.
	pts := series(7*24, func(h float64) float64 { return 70 - h/48 + 4*float64(int(h/7)%2) })
	tr := Fit(pts, 95, now)
	require.Equal(t, Unknown, tr.State)
	require.Equal(t, ReasonIrregular, tr.Reason)
}

func TestAlreadyCritical(t *testing.T) {
	pts := series(3*24, func(h float64) float64 { return 97 - h/24 })
	tr := Fit(pts, 95, now)
	require.Equal(t, Filling, tr.State)
	require.Equal(t, 0, hours(t, tr.CriticalInHours))
	require.InDelta(t, 72, hours(t, tr.FullInHours), 12)
	require.Equal(t, "about 3 days", tr.FullIn)
	d := FitDisk(pts, nil, 95, 95, now)
	require.Equal(t, "full in about 3 days", d.Summary)
	_, ok := d.WarnWithin(30, 97, nil)
	require.False(t, ok, "a critical disk is down already")

	full := Fit(series(3*24, func(h float64) float64 { return math.Min(100, 101-h/24) }), 95, now)
	require.Equal(t, 0, hours(t, full.FullInHours))
	require.Equal(t, "full", summary(full, Space))
}

func TestInodesFirst(t *testing.T) {
	space := series(7*24, func(h float64) float64 { return 50 - h/24 })
	inodes := series(7*24, func(h float64) float64 { return 80 - 5*h/24 })
	d := FitDisk(space, inodes, 95, 90, now)
	require.Equal(t, Inodes, d.Resource)
	require.Equal(t, Filling, d.State)
	require.Equal(t, "inodes full in about 4 days", d.Summary)
	require.Equal(t, Filling, d.Inodes.State)
	ino := 80
	msg, ok := d.WarnWithin(7, 50, &ino)
	require.True(t, ok)
	require.Equal(t, "inodes critical (90%) in about 2 days", msg)
	_, ok = d.WarnWithin(7, 50, nil)
	require.False(t, ok, "inodes no longer reported")

	// Space filling sooner wins.
	d = FitDisk(series(7*24, func(h float64) float64 { return 90 - 5*h/24 }), inodes, 95, 90, now)
	require.Equal(t, Space, d.Resource)
}

func TestOutOfWindowIgnored(t *testing.T) {
	old := []Point{{now.Add(-30 * 24 * time.Hour), 10}}
	tr := Fit(append(old, series(7*24, func(float64) float64 { return 62 })...), 95, now)
	require.Equal(t, NotFilling, tr.State)
	require.Equal(t, ReasonFlat, tr.Reason)
}

func TestAbout(t *testing.T) {
	for h, want := range map[float64]string{
		0.4: "less than an hour", 1: "about an hour", 6.4: "about 6 hours", 19: "about 19 hours",
		22: "about a day", 40: "about 2 days", 72: "about 3 days", 13 * 24: "about 13 days",
		14 * 24: "about 2 weeks", 30 * 24: "about 4 weeks", 60 * 24: "about 2 months", 90 * 24: "about 3 months",
	} {
		require.Equal(t, want, About(h), "%v hours", h)
	}
}

func TestSlowGrowthNearCritical(t *testing.T) {
	// 0.3 points a day just under critical: whole-percent steps must not
	// read as flat.
	tr := Fit(series(7*24, func(h float64) float64 { return 93.5 - 0.3*h/24 }), 95, now)
	require.Equal(t, Filling, tr.State)
	require.InDelta(t, 0.3, tr.RatePerDay, 0.15)
	require.NotNil(t, tr.CriticalInHours)
}

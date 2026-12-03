// Package forecast estimates when a disk fills up from the hourly peaks of
// its used % (or inode %) that central already keeps (results_hourly). It
// stores nothing and collects nothing: Fit takes the points and returns an
// estimate. It is pure and safe for concurrent use.
//
// The method, in order:
//
//  1. Keep the points of the last Window (7 days). With less than MinSpan
//     (24h) or MinPoints of them, or none in the last StaleAfter, there is
//     no estimate.
//  2. Sawtooth disks (log rotation, cleanups): a drop of DropPct points or
//     more within DropWithin starts the series again, so the trend is the
//     one since the last big drop. When that leaves less than MinSpan and
//     the window holds two or more such drops (a recurring sawtooth), the
//     trend is the one of the daily peaks instead: the highest point of
//     each 24 hours, counted back from the last point. A single recent
//     drop with too little since gives no estimate.
//  3. The slope is the least-squares line through those points. (A median
//     of pairwise slopes, Theil–Sen, reads slow growth as flat: df's whole
//     percentages make most pairs equal.) Below MinRatePerDay points a day
//     the disk is not filling.
//  4. The trend must fit: R² of the line at least MinFit, and the series
//     must not end lower than it started (the median of its last quarter
//     at least that of its first). Otherwise there is no estimate.
//  5. The time to the critical threshold and to 100% runs from the last
//     point at that slope. Past Horizon (90 days) there is no estimate: the
//     disk is "not filling soon".
//
// Times are for people only as rounded text (About): "about 3 days", never
// a date.
package forecast

import (
	"fmt"
	"math"
	"slices"
	"time"
)

// Tuning. They are fixed: the README documents them.
const (
	// Window is how far back the points go.
	Window = 7 * 24 * time.Hour
	// MinSpan is the least time the points used must cover.
	MinSpan = 24 * time.Hour
	// MinPoints is the least number of hourly points used.
	MinPoints = 12
	// MinPeakPoints is the least number of daily peaks of a sawtooth disk.
	MinPeakPoints = 3
	// StaleAfter: with no point this recent there is no estimate.
	StaleAfter = 3 * time.Hour
	// DropPct is a big drop, in percentage points, within DropWithin.
	DropPct    = 5
	DropWithin = 3 * time.Hour
	// MinRatePerDay is the slowest growth, in points a day, that counts
	// as filling.
	MinRatePerDay = 0.1
	// MinFit is the least R² of the trend.
	MinFit = 0.5
	// Horizon caps an estimate.
	Horizon = 90 * 24 * time.Hour
)

// State is what a forecast says.
type State string

const (
	// Filling: the critical threshold (or 100%, when critical is already
	// reached) is expected within Horizon.
	Filling State = "filling"
	// NotFilling: flat, shrinking, or growing too slowly to matter within
	// Horizon (Reason says which).
	NotFilling State = "not_filling"
	// Unknown: no estimate (Reason says why).
	Unknown State = "unknown"
)

// Reasons.
const (
	ReasonTooLittleHistory = "too_little_history"
	ReasonRecentDrop       = "recent_drop"
	ReasonNoRecentData     = "no_recent_data"
	ReasonIrregular        = "irregular"
	ReasonFlat             = "flat"
	ReasonShrinking        = "shrinking"
	ReasonSlow             = "slow"
)

// Methods: which points the trend was fitted to.
const (
	MethodHourly     = "hourly"
	MethodDailyPeaks = "daily_peaks"
)

// Point is one hour's peak percentage.
type Point struct {
	At  time.Time
	Pct int
}

// Trend is the forecast of one series (space or inodes).
type Trend struct {
	State  State  `json:"state"`
	Reason string `json:"reason,omitempty"`
	// Method is the points the trend was fitted to: hourly (the hourly
	// peaks, since the last big drop) or daily_peaks (a sawtooth disk's
	// daily highs). "" without a fit.
	Method string `json:"method,omitempty"`
	// RatePerDay is the trend in percentage points a day, one decimal; 0
	// without a fit.
	RatePerDay float64 `json:"rate_pct_per_day"`
	// Since is the first point the trend used; nil without a fit.
	Since *time.Time `json:"since"`
	// NowPct is the last point's value; CriticalPct the threshold the
	// estimate is for.
	NowPct      int `json:"now_pct"`
	CriticalPct int `json:"critical_pct"`
	// CriticalInHours and FullInHours are the estimates, rounded to the
	// hour (0: already there); nil when there is none or it is past
	// Horizon. CriticalIn and FullIn are the same as text ("about 3
	// days").
	CriticalInHours *int   `json:"critical_in_hours"`
	FullInHours     *int   `json:"full_in_hours"`
	CriticalIn      string `json:"critical_in,omitempty"`
	FullIn          string `json:"full_in,omitempty"`
}

// Fit forecasts the series pts (any order; points outside the last Window
// before now are ignored) against the critical threshold critPct.
func Fit(pts []Point, critPct int, now time.Time) Trend {
	from := now.Add(-Window)
	var in []Point
	for _, p := range pts {
		if !p.At.Before(from) && !p.At.After(now) {
			in = append(in, p)
		}
	}
	slices.SortFunc(in, func(a, b Point) int { return a.At.Compare(b.At) })
	t := Trend{State: Unknown, CriticalPct: critPct}
	if len(in) == 0 {
		t.Reason = ReasonTooLittleHistory
		return t
	}
	last := in[len(in)-1]
	t.NowPct = last.Pct
	if now.Sub(last.At) > StaleAfter {
		t.Reason = ReasonNoRecentData
		return t
	}
	if last.At.Sub(in[0].At) < MinSpan || len(in) < MinPoints {
		t.Reason = ReasonTooLittleHistory
		return t
	}

	drops := dropStarts(in)
	seg, method := in, MethodHourly
	if len(drops) > 0 {
		seg = in[drops[len(drops)-1]:]
	}
	if seg[len(seg)-1].At.Sub(seg[0].At) < MinSpan || len(seg) < MinPoints {
		if len(drops) < 2 {
			t.Reason = ReasonRecentDrop
			return t
		}
		seg, method = dailyPeaks(in), MethodDailyPeaks
		if len(seg) < MinPeakPoints {
			t.Reason = ReasonTooLittleHistory
			return t
		}
	}

	origin := seg[0].At
	xs, ys := make([]float64, len(seg)), make([]float64, len(seg))
	for i, p := range seg {
		xs[i], ys[i] = p.At.Sub(origin).Hours()/24, float64(p.Pct)
	}
	slope, icept := leastSquares(xs, ys)
	t.Method = method
	t.RatePerDay = math.Round(slope*10) / 10
	since := origin
	t.Since = &since
	if slope < MinRatePerDay {
		t.State = NotFilling
		t.Reason = ReasonFlat
		if slope < 0 {
			t.Reason = ReasonShrinking
		}
		return t
	}
	if rSquared(xs, ys, slope, icept) < MinFit || !endsHigher(ys) {
		t.State, t.Reason = Unknown, ReasonIrregular
		return t
	}

	base := float64(seg[len(seg)-1].Pct)
	if method == MethodDailyPeaks {
		// The latest daily high may be from a part day: the fitted high
		// at the last point when that is higher.
		base = max(base, icept+slope*last.At.Sub(origin).Hours()/24)
	}
	// Hours from the last point; the estimate is from now.
	age := now.Sub(last.At).Hours()
	hoursTo := func(target int) (float64, bool) {
		h := max(0, (float64(target)-base)/slope*24-age)
		return h, h <= Horizon.Hours()
	}
	crit, critOK := hoursTo(critPct)
	full, fullOK := hoursTo(100)
	if critOK {
		t.CriticalInHours, t.CriticalIn = hoursPtr(crit), About(crit)
	}
	if fullOK {
		t.FullInHours, t.FullIn = hoursPtr(full), About(full)
	}
	// Filling when the next mark is within the horizon: critical, or 100%
	// on a disk that is critical already.
	if (critOK && crit > 0) || (crit == 0 && fullOK) {
		t.State = Filling
	} else {
		t.State, t.Reason = NotFilling, ReasonSlow
	}
	return t
}

func hoursPtr(h float64) *int {
	n := int(math.Round(h))
	return &n
}

// dropStarts are the indexes of in where a big drop ends: in[i] is lower
// than in[i-1] and DropPct or more below a point at most DropWithin before
// it. Consecutive indexes of one drop (a cleanup over a few hours) give its
// last one only.
func dropStarts(in []Point) []int {
	var out []int
	for i := 1; i < len(in); i++ {
		if in[i].Pct >= in[i-1].Pct {
			continue
		}
		big := false
		for j := i - 1; j >= 0 && in[i].At.Sub(in[j].At) <= DropWithin; j-- {
			if in[j].Pct-in[i].Pct >= DropPct {
				big = true
				break
			}
		}
		if !big {
			continue
		}
		if n := len(out); n > 0 && out[n-1] == i-1 {
			out[n-1] = i
		} else {
			out = append(out, i)
		}
	}
	return out
}

// dailyPeaks is the highest point of each 24 hours counted back from the
// last point of in (sorted), oldest first; days without points are left
// out. A tie keeps the later point.
func dailyPeaks(in []Point) []Point {
	end := in[len(in)-1].At
	byDay := map[int]Point{}
	for _, p := range in {
		d := int(end.Sub(p.At) / (24 * time.Hour))
		if cur, ok := byDay[d]; !ok || p.Pct >= cur.Pct {
			byDay[d] = p
		}
	}
	out := make([]Point, 0, len(byDay))
	for _, p := range byDay {
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b Point) int { return a.At.Compare(b.At) })
	return out
}

// leastSquares is the least-squares line through (xs, ys): its slope and
// intercept. Equal xs give a flat line through the mean.
func leastSquares(xs, ys []float64) (slope, icept float64) {
	n := float64(len(xs))
	var mx, my float64
	for i := range xs {
		mx += xs[i]
		my += ys[i]
	}
	mx, my = mx/n, my/n
	var sxy, sxx float64
	for i := range xs {
		sxy += (xs[i] - mx) * (ys[i] - my)
		sxx += (xs[i] - mx) * (xs[i] - mx)
	}
	if sxx == 0 {
		return 0, my
	}
	slope = sxy / sxx
	return slope, my - slope*mx
}

// median returns the median of v (sorted in place); 0 for none.
func median(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	slices.Sort(v)
	n := len(v)
	if n%2 == 1 {
		return v[n/2]
	}
	return (v[n/2-1] + v[n/2]) / 2
}

// rSquared is the share of ys's variance the line explains (1 for a
// series with none).
func rSquared(xs, ys []float64, slope, icept float64) float64 {
	var mean float64
	for _, y := range ys {
		mean += y
	}
	mean /= float64(len(ys))
	var res, tot float64
	for i := range xs {
		d := ys[i] - (icept + slope*xs[i])
		res += d * d
		tot += (ys[i] - mean) * (ys[i] - mean)
	}
	if tot == 0 {
		return 1
	}
	return 1 - res/tot
}

// endsHigher reports whether the median of the last quarter of ys is at
// least that of its first quarter (at least one point each).
func endsHigher(ys []float64) bool {
	q := max(1, len(ys)/4)
	return median(slices.Clone(ys[len(ys)-q:])) >= median(slices.Clone(ys[:q]))
}

// About is hours as rounded text: "less than an hour", "about 5 hours",
// "about a day", "about 3 days", "about 2 weeks", "about 3 months".
func About(hours float64) string {
	days := hours / 24
	switch {
	case hours < 1:
		return "less than an hour"
	case hours < 1.5:
		return "about an hour"
	case hours < 20:
		return fmt.Sprintf("about %d hours", int(math.Round(hours)))
	case days < 1.5:
		return "about a day"
	case days < 13.5:
		return fmt.Sprintf("about %d days", int(math.Round(days)))
	case days < 52.5:
		return fmt.Sprintf("about %d weeks", int(math.Round(days/7)))
	}
	return fmt.Sprintf("about %d months", int(math.Round(days/30)))
}

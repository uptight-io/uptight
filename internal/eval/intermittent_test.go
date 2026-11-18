package eval

import (
	"math/rand/v2"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/brandonmc21/uptight/internal/check"
	"github.com/stretchr/testify/require"
)

// it0 has nanoseconds on purpose: Postgres keeps microseconds (Judgment call t).
var it0 = time.Date(2026, 11, 13, 10, 0, 0, 123456789, time.UTC)

var flowSpec = IntermittentSpec{Enabled: true, Failures: 3, Of: 10}

// win builds a window from pattern, one run per second from t0: d down,
// u up, w warning, ? unknown.
func win(pattern string, t0 time.Time) Window {
	var w Window
	for i, c := range pattern {
		st := map[rune]check.Status{'d': check.StatusDown, 'u': check.StatusUp, 'w': check.StatusWarning, '?': check.StatusUnknown}[c]
		w = w.Push(RunOf(st, "run "+string(c), t0.Add(time.Duration(i)*time.Second)))
	}
	return w
}

// plainInput is the IntermittentInput of a plain check's tally.
func plainInput(sp IntermittentSpec, t Tally) IntermittentInput {
	return IntermittentInput{Spec: sp, Tripped: t.Tripped(sp), Clean: t.Clean(sp), Tally: t}
}

func TestRunOf(t *testing.T) {
	for _, s := range []check.Status{check.StatusUnknown, check.StatusUp, check.StatusWarning, check.StatusDown} {
		r := RunOf(s, "m", it0)
		require.Equal(t, s == check.StatusDown, r.Failed, s.String())
		require.Equal(t, "m", r.Message)
		require.Equal(t, it0, r.At)
	}
}

func TestWindowPushCaps(t *testing.T) {
	var w Window
	for i := range 60 {
		w = w.Push(Run{At: it0.Add(time.Duration(i) * time.Second), Message: string(rune('A' + i%26))})
	}
	require.Len(t, w.Runs, MaxIntermittentOf)
	require.Equal(t, it0.Add(10*time.Second).Truncate(time.Microsecond), w.Runs[0].At)
	require.Equal(t, it0.Add(59*time.Second).Truncate(time.Microsecond), w.Runs[49].At)

	// Push never changes the original's runs.
	orig := win("dud", it0)
	snapshot := append([]Run(nil), orig.Runs...)
	next := orig.Push(Run{At: it0.Add(time.Minute), Failed: true})
	require.Len(t, next.Runs, 4)
	require.Equal(t, snapshot, orig.Runs)
	full := w
	fullSnap := append([]Run(nil), full.Runs...)
	_ = full.Push(Run{At: it0.Add(time.Hour)})
	require.Equal(t, fullSnap, full.Runs)

	// At is truncated to the microsecond.
	one := Window{}.Push(Run{At: it0})
	require.Equal(t, it0.Truncate(time.Microsecond), one.Runs[0].At)

	// A run not after the newest is dropped (already seeded).
	same := one.Push(Run{At: it0.Add(100 * time.Nanosecond), Failed: true}) // same microsecond
	require.Equal(t, one.Runs, same.Runs)
	older := one.Push(Run{At: it0.Add(-time.Second), Failed: true})
	require.Equal(t, one.Runs, older.Runs)
}

func TestWindowTallySinceTruncated(t *testing.T) {
	S := it0
	w := Window{Runs: []Run{{At: S.Truncate(time.Microsecond), Failed: true, Message: "seeded"}}}
	tl := w.Tally(S, 10)
	require.Equal(t, 1, tl.Runs)
	require.Equal(t, 1, tl.Failures)
	require.Equal(t, "seeded", tl.LastFailure.Message)
}

func TestWindowTally(t *testing.T) {
	w := win("dudud", it0)
	tl := w.Tally(it0, 10)
	require.Equal(t, 3, tl.Failures)
	require.Equal(t, 5, tl.Runs)
	require.Equal(t, it0.Add(4*time.Second).Truncate(time.Microsecond), tl.LastFailure.At)
	require.True(t, tl.LastFailure.Failed)

	tl = w.Tally(it0, 2)
	require.Equal(t, 1, tl.Failures)
	require.Equal(t, 2, tl.Runs)

	tl = w.Tally(it0.Add(2*time.Second), 10)
	require.Equal(t, 2, tl.Failures)
	require.Equal(t, 3, tl.Runs)

	require.Equal(t, Tally{}, Window{}.Tally(it0, 10))
	require.Equal(t, Tally{Runs: 3}, win("uuu", it0).Tally(it0, 10))
}

func TestDecideIntermittent(t *testing.T) {
	up := State{Status: check.StatusUp, Since: it0}
	type row struct {
		name             string
		pattern          string
		since            time.Duration // offset of the epoch from it0; -1 for a zero epoch
		st               func(State) State
		spec             *IntermittentSpec
		statusOpen       bool
		intermittentOpen bool
		want             IntermittentEdge
	}
	off := IntermittentSpec{Enabled: false, Failures: 3, Of: 10}
	flapping := func(s State) State { s.FlappingSince = it0.Add(time.Minute); return s }
	rows := []row{
		{name: "3 of 10 opens", pattern: "uduuduuduu", want: IntermittentOpen},
		{name: "2 of 10 does not", pattern: "uduuuuduuu", want: IntermittentNone},
		{name: "3 failures in 6 runs since epoch opens", pattern: "ududdu", want: IntermittentOpen},
		{name: "streak in progress defers", pattern: "uuuuuuuddd",
			st: func(s State) State { s.Candidate, s.Streak = check.StatusDown, 3; return s }, want: IntermittentNone},
		{name: "opens after the streak breaks", pattern: "uuuuuudddu", want: IntermittentOpen},
		{name: "warning in the streak still defers", pattern: "uuuuuudddw",
			st: func(s State) State { s.Candidate, s.Streak = check.StatusDown, 4; return s }, want: IntermittentNone},
		{name: "never-confirmed hard down never opens", pattern: "ddd", since: -1,
			st: func(State) State { return State{Candidate: check.StatusDown, Streak: 3} }, want: IntermittentNone},
		{name: "degraded ignored", pattern: "wuwuwuwuww", want: IntermittentNone},
		{name: "unknown ignored", pattern: "?u?u?u?u??", want: IntermittentNone},
		{name: "failures before the epoch ignored", pattern: "ddduuuu", since: 3 * time.Second, want: IntermittentNone},
		{name: "flapping suppresses", pattern: "dududududu", st: flapping, want: IntermittentNone},
		{name: "status incident open suppresses", pattern: "dududududu", statusOpen: true, want: IntermittentNone},
		{name: "status not up does not open", pattern: "dududududu",
			st: func(s State) State { s.Status = check.StatusWarning; return s }, want: IntermittentNone},
		{name: "disabled does not open", pattern: "dududududu", spec: &off, want: IntermittentNone},
		{name: "open stays with one failure in 10", pattern: "duuuuuuuuu", intermittentOpen: true, want: IntermittentNone},
		{name: "open stays with 9 clean", pattern: "d" + strings.Repeat("u", 9), intermittentOpen: true, want: IntermittentNone},
		{name: "open resolves at exactly 10 clean", pattern: "d" + strings.Repeat("u", 10), intermittentOpen: true, want: IntermittentResolve},
		{name: "degraded counts as clean", pattern: "d" + strings.Repeat("w", 10), intermittentOpen: true, want: IntermittentResolve},
		{name: "half window never clean", pattern: "uuuu", intermittentOpen: true, want: IntermittentNone},
		{name: "open resolves when disabled", pattern: "dududu", spec: &off, intermittentOpen: true, want: IntermittentResolve},
		{name: "open not resolved while status not up", pattern: strings.Repeat("u", 10), intermittentOpen: true,
			st: func(s State) State { s.Status = check.StatusWarning; return s }, want: IntermittentNone},
		{name: "open not reopened", pattern: "dududududu", intermittentOpen: true, want: IntermittentNone},
		{name: "never confirmed counts as up", pattern: "dududu", since: -1,
			st: func(State) State { return State{Candidate: check.StatusUp, Streak: 1} }, want: IntermittentOpen},
		{name: "confirmed unknown is not eligible", pattern: "dududu",
			st: func(s State) State { s.Status = check.StatusUnknown; return s }, want: IntermittentNone},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			st := up
			if r.st != nil {
				st = r.st(st)
			}
			since := it0.Add(r.since)
			if r.since < 0 {
				since = time.Time{}
			}
			sp := flowSpec
			if r.spec != nil {
				sp = *r.spec
			}
			in := plainInput(sp, win(r.pattern, it0).Tally(since, sp.Of))
			require.Equal(t, r.want, DecideIntermittent(in, st, r.statusOpen, r.intermittentOpen))
		})
	}
}

func TestIntermittentEligible(t *testing.T) {
	require.True(t, IntermittentEligible(State{Status: check.StatusUp, Since: it0}))
	require.True(t, IntermittentEligible(State{}))
	require.False(t, IntermittentEligible(State{Status: check.StatusUnknown, Since: it0}))
	require.False(t, IntermittentEligible(State{Status: check.StatusWarning, Since: it0}))
	require.False(t, IntermittentEligible(State{Status: check.StatusDown, Since: it0}))
}

func TestCombineIntermittent(t *testing.T) {
	tripped := func(newest time.Duration) Tally {
		return Tally{Failures: 3, Runs: 10, LastFailure: Run{At: it0.Add(newest), Failed: true, Message: "boom"}}
	}
	clean := Tally{Runs: 10}
	unclean := Tally{Failures: 1, Runs: 10, LastFailure: Run{At: it0, Failed: true}}
	short := Tally{Runs: 6}
	loc := func(name string, tl Tally) LocTally {
		return LocTally{Name: name, Tally: tl, Recent: tl, Reporting: true}
	}

	in := CombineIntermittent(flowSpec, []LocTally{loc("a", tripped(time.Second)), loc("b", clean), loc("c", clean)}, 2)
	require.False(t, in.Tripped)
	require.Equal(t, 1, in.TrippedLocations)
	require.Equal(t, "a", in.Location)
	require.Equal(t, flowSpec, in.Spec)

	in = CombineIntermittent(flowSpec, []LocTally{loc("a", tripped(time.Second)), loc("b", tripped(2*time.Second)), loc("c", clean)}, 2)
	require.True(t, in.Tripped)
	require.Equal(t, 2, in.TrippedLocations)
	require.Equal(t, "b", in.Location)
	require.Equal(t, tripped(2*time.Second), in.Tally)
	require.Equal(t, 3, in.Locations)

	stale := loc("a", tripped(3*time.Second))
	stale.Reporting = false
	in = CombineIntermittent(flowSpec, []LocTally{stale, loc("b", tripped(2*time.Second)), loc("c", clean)}, 2)
	require.False(t, in.Tripped)
	require.Equal(t, 1, in.TrippedLocations)
	require.Equal(t, "b", in.Location)

	streaking := loc("b", tripped(2*time.Second))
	streaking.Streaking = true
	in = CombineIntermittent(flowSpec, []LocTally{loc("a", tripped(time.Second)), streaking, loc("c", clean)}, 2)
	require.False(t, in.Tripped)
	require.Equal(t, 1, in.TrippedLocations)

	// No location tripped: the reporting location with the most failures.
	in = CombineIntermittent(flowSpec, []LocTally{loc("a", clean), loc("b", Tally{Failures: 2, Runs: 10}), loc("c", unclean)}, 2)
	require.Equal(t, "b", in.Location)
	require.Equal(t, 2, in.Tally.Failures)

	// Clean.
	require.True(t, CombineIntermittent(flowSpec, []LocTally{loc("a", clean), loc("b", clean), loc("c", clean)}, 2).Clean)
	require.True(t, CombineIntermittent(flowSpec, []LocTally{loc("a", unclean), loc("b", clean), loc("c", clean)}, 2).Clean)
	require.False(t, CombineIntermittent(flowSpec, []LocTally{loc("a", unclean), loc("b", unclean), loc("c", clean)}, 2).Clean)
	require.False(t, CombineIntermittent(flowSpec, []LocTally{loc("a", short), loc("b", short), loc("c", short)}, 2).Clean)
	sa, sb := loc("a", tripped(time.Second)), loc("b", tripped(time.Second))
	sa.Reporting, sb.Reporting = false, false
	require.False(t, CombineIntermittent(flowSpec, []LocTally{sa, sb, loc("c", clean)}, 2).Clean)
	pa, pb := loc("a", Tally{}), loc("b", Tally{})
	pa.Reporting, pb.Reporting = false, false
	require.False(t, CombineIntermittent(flowSpec, []LocTally{pa, pb, loc("c", clean)}, 2).Clean)

	// Clean is judged on Recent: a location whose epoch tally is short (the
	// check confirmed up during the clean runs) but whose newest 10 runs
	// passed is clean; one whose epoch tally is clean but whose newest runs
	// hold a failure is not.
	epoch := func(name string, since, recent Tally) LocTally {
		return LocTally{Name: name, Tally: since, Recent: recent, Reporting: true}
	}
	require.True(t, CombineIntermittent(flowSpec, []LocTally{epoch("a", short, clean), epoch("b", short, clean), loc("c", clean)}, 2).Clean)
	require.False(t, CombineIntermittent(flowSpec, []LocTally{epoch("a", clean, unclean), epoch("b", clean, unclean), loc("c", clean)}, 2).Clean)

	// Quorum 0.
	in = CombineIntermittent(flowSpec, []LocTally{loc("a", tripped(time.Second)), loc("b", tripped(time.Second))}, 0)
	require.False(t, in.Tripped)
	require.True(t, in.Clean)
}

// TestIntermittentCycleRate measures how often a check failing 20% of its
// runs at random opens an intermittent incident in a day of 1-minute runs
// (Judgment call u). The hysteresis bound is one open per of+failures runs.
func TestIntermittentCycleRate(t *testing.T) {
	rng := rand.New(rand.NewPCG(20261113, 1))
	th := Thresholds{Fail: 4, Recovery: 2}
	st := State{Status: check.StatusUp, Since: it0}
	var w Window
	open := false
	opens, resolves, supersedes := 0, 0, 0
	const n = 1440
	for i := range n {
		at := it0.Add(time.Duration(i+1) * time.Minute)
		got := check.StatusUp
		if rng.Float64() < 0.2 {
			got = check.StatusDown
		}
		var changed bool
		st, changed = Step(st, got, "", at, th)
		st, _ = Flap(st, changed, at)
		statusOpen := st.Status == check.StatusDown || st.Status == check.StatusWarning
		if statusOpen && open {
			open = false
			supersedes++
		}
		if !IntermittentEligible(st) {
			continue
		}
		w = w.Push(RunOf(got, "", at))
		in := plainInput(flowSpec, w.Tally(st.Since.Truncate(time.Microsecond), flowSpec.Of))
		switch DecideIntermittent(in, st, statusOpen, open) {
		case IntermittentOpen:
			open = true
			opens++
		case IntermittentResolve:
			open = false
			resolves++
		}
	}
	t.Logf("p=0.2, %d runs, fail 4: %d opens, %d resolves, %d superseded", n, opens, resolves, supersedes)
	require.GreaterOrEqual(t, opens, 1)
	require.LessOrEqual(t, opens, n/(flowSpec.Of+flowSpec.Failures))
}

func TestIntermittentMessages(t *testing.T) {
	const fail = "step 3 checkout: status 502, expected 200"
	in := IntermittentInput{Spec: flowSpec, Tripped: true, Tally: Tally{Failures: 5, Runs: 10, LastFailure: Run{Failed: true, Message: fail}}}
	require.Equal(t, "INTERMITTENT: designsense [prod] 5 of the last 10 runs failed (step 3 checkout: status 502, expected 200)",
		IntermittentMessage("designsense", "prod", in))

	multi := in
	multi.Location, multi.Locations, multi.TrippedLocations = "ams", 3, 2
	require.Equal(t, "INTERMITTENT: designsense [prod] 5 of the last 10 runs failed at 2 of 3 locations (ams: step 3 checkout: status 502, expected 200)",
		IntermittentMessage("designsense", "prod", multi))

	single := in
	single.Location, single.Locations, single.TrippedLocations = "ams", 1, 1
	require.Equal(t, "INTERMITTENT: designsense [prod] 5 of the last 10 runs failed (ams: step 3 checkout: status 502, expected 200)",
		IntermittentMessage("designsense", "prod", single))

	empty := in
	empty.Tally.LastFailure.Message = ""
	require.Equal(t, "INTERMITTENT: designsense [prod] 5 of the last 10 runs failed", IntermittentMessage("designsense", "prod", empty))

	long := in
	long.Tally.LastFailure.Message = strings.Repeat("é", 300)
	got := IntermittentMessage("f", "prod", long)
	prefix := "INTERMITTENT: f [prod] 5 of the last 10 runs failed ("
	require.True(t, strings.HasPrefix(got, prefix), got)
	inner := strings.TrimSuffix(strings.TrimPrefix(got, prefix), ")")
	require.Equal(t, 200, utf8.RuneCountInString(inner))
	require.True(t, strings.HasSuffix(inner, "…"), inner)
	require.Equal(t, strings.Repeat("é", 199)+"…", inner)

	require.Equal(t, "INTERMITTENT: f [prod] cleared: the last 10 runs passed", IntermittentClearedMessage("f", "prod", 10))
	require.Equal(t, "INTERMITTENT: f [prod] cleared: intermittent detection is off for this check", IntermittentOffMessage("f", "prod"))
	require.Equal(t, "INTERMITTENT: f [prod] superseded by a down incident", IntermittentSupersededMessage("f", "prod", check.StatusDown))
	require.Equal(t, "INTERMITTENT: f [prod] superseded by a warning incident", IntermittentSupersededMessage("f", "prod", check.StatusWarning))
}

func TestIntermittentMarker(t *testing.T) {
	require.True(t, IsIntermittent("INTERMITTENT: x"))
	require.False(t, IsIntermittent("intermittent: x"))
	require.False(t, IsIntermittent("result: INTERMITTENT: x"))
	require.Equal(t, "result: INTERMITTENT: x", StatusMessage("INTERMITTENT: x"))
	require.Equal(t, "boom", StatusMessage("boom"))
	require.Equal(t, "INTERMITTENT: config removed", IntermittentResolveReason("config removed"))
	require.Equal(t, "INTERMITTENT: config removed", IntermittentResolveReason(IntermittentResolveReason("config removed")))
	require.True(t, IsIntermittent(IntermittentClearedMessage("f", "prod", 10)))
}

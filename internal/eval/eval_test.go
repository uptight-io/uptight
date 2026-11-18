package eval

import (
	"testing"
	"time"

	"github.com/brandonmc21/uptight/internal/check"
	"github.com/stretchr/testify/require"
)

func TestStepNeedsConsecutiveFailures(t *testing.T) {
	t0 := time.Date(2026, 11, 6, 0, 0, 0, 0, time.UTC)
	t1 := t0.Add(time.Minute)
	th := Thresholds{Fail: 3, Recovery: 2}
	s := State{Status: check.StatusUp}
	var ch bool
	s, ch = Step(s, check.StatusDown, "", t0, th)
	require.False(t, ch)
	s, ch = Step(s, check.StatusDown, "", t0, th)
	require.False(t, ch)
	s, ch = Step(s, check.StatusUp, "", t0, th)
	require.False(t, ch) // blip resets
	for i := 0; i < 2; i++ {
		s, ch = Step(s, check.StatusDown, "", t0, th)
		require.False(t, ch)
	}
	s, ch = Step(s, check.StatusDown, "boom", t1, th)
	require.True(t, ch)
	require.Equal(t, check.StatusDown, s.Status)
	require.Equal(t, t1, s.Since)
	require.Equal(t, t1, s.LastResultAt)
	require.Equal(t, "boom", s.LastMessage)
	s, _ = Step(s, check.StatusUp, "", t0, th)
	s, ch = Step(s, check.StatusUp, "", t0, th)
	require.True(t, ch) // recovery 2
	require.Equal(t, check.StatusUp, s.Status)
}

func TestStepNewCheck(t *testing.T) {
	t0 := time.Date(2026, 11, 6, 0, 0, 0, 0, time.UTC)
	th := Thresholds{Fail: 2, Recovery: 2}
	s, ch := Step(State{}, check.StatusUp, "", t0, th)
	require.False(t, ch)
	s, ch = Step(s, check.StatusUp, "", t0, th)
	require.True(t, ch)
	require.Equal(t, check.StatusUp, s.Status)
}

func TestStepThresholdOne(t *testing.T) {
	t0 := time.Date(2026, 11, 6, 0, 0, 0, 0, time.UTC)
	s, ch := Step(State{Status: check.StatusUp}, check.StatusDown, "", t0, Thresholds{Fail: 1, Recovery: 1})
	require.True(t, ch)
	require.Equal(t, check.StatusDown, s.Status)
}

func TestDecideTable(t *testing.T) {
	U, W, D, N := check.StatusUp, check.StatusWarning, check.StatusDown, check.StatusUnknown
	cases := []struct {
		open, new check.Status
		want      Action
	}{
		{N, U, Action{Kind: ActNone}},
		{N, W, Action{Kind: ActOpen, Level: W}},
		{N, D, Action{Kind: ActOpen, Level: D}},
		{N, N, Action{Kind: ActNone}},
		{W, U, Action{Kind: ActResolve}},
		{W, W, Action{Kind: ActNone}},
		{W, D, Action{Kind: ActEscalate, Level: D}},
		{W, N, Action{Kind: ActNone}},
		{D, U, Action{Kind: ActResolve}},
		{D, W, Action{Kind: ActDeescalate, Level: W}},
		{D, D, Action{Kind: ActNone}},
		{D, N, Action{Kind: ActNone}},
	}
	for _, c := range cases {
		require.Equal(t, c.want, Decide(c.open, c.new), "open=%v new=%v", c.open, c.new)
	}
}

// feed steps s through each status in got and returns the final state plus the
// 1-based index of each result that changed the confirmed status.
func feed(s State, th Thresholds, got ...check.Status) (State, []int) {
	t0 := time.Date(2026, 11, 6, 0, 0, 0, 0, time.UTC)
	var changes []int
	for i, g := range got {
		var ch bool
		s, ch = Step(s, g, "", t0.Add(time.Duration(i)*time.Second), th)
		if ch {
			changes = append(changes, i+1)
		}
	}
	return s, changes
}

func TestStepMixedNonUpStreak(t *testing.T) {
	U, W, D := check.StatusUp, check.StatusWarning, check.StatusDown
	th := Thresholds{Fail: 3, Recovery: 2}

	s, changes := feed(State{Status: U}, th, W, D, W, D)
	require.Equal(t, []int{3}, changes, "confirms on the 3rd non-up result")
	require.Equal(t, D, s.Status, "worst status of the streak")

	s, changes = feed(State{Status: U}, th, W, W, W)
	require.Equal(t, []int{3}, changes)
	require.Equal(t, W, s.Status)

	s, changes = feed(State{Status: W}, th, D, D, D)
	require.Equal(t, []int{3}, changes)
	require.Equal(t, D, s.Status)

	// From Warning, Down results must be consecutive to escalate.
	s, changes = feed(State{Status: W}, th, D, D, W, D, D)
	require.Empty(t, changes)
	require.Equal(t, W, s.Status)

	// An up result resets the non-up streak.
	s, changes = feed(State{Status: U}, th, W, D, U, D, W)
	require.Empty(t, changes)
	require.Equal(t, U, s.Status)
}

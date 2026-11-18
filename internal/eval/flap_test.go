package eval

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

var flapT0 = time.Date(2026, 11, 10, 9, 0, 0, 0, time.UTC)

func minutes(m float64) time.Time { return flapT0.Add(time.Duration(m * float64(time.Minute))) }

// changesAt feeds a change at each minute offset and returns the state and
// the edges.
func changesAt(st State, ms ...float64) (State, []FlapEdge) {
	var edges []FlapEdge
	for _, m := range ms {
		var e FlapEdge
		st, e = Flap(st, true, minutes(m))
		edges = append(edges, e)
	}
	return st, edges
}

func TestFlapStartsOnFifthChange(t *testing.T) {
	st, edges := changesAt(State{}, 0, 5, 10, 15)
	require.Equal(t, []FlapEdge{FlapNone, FlapNone, FlapNone, FlapNone}, edges)
	require.True(t, st.FlappingSince.IsZero())
	st, e := Flap(st, true, minutes(20))
	require.Equal(t, FlapStart, e)
	require.True(t, minutes(20).Equal(st.FlappingSince))
	require.Len(t, st.Changes, FlapChanges+1)
}

func TestFlapNeedsFiveWithinWindow(t *testing.T) {
	st, edges := changesAt(State{}, 0, 10, 20, 30, 31)
	require.Equal(t, []FlapEdge{FlapNone, FlapNone, FlapNone, FlapNone, FlapNone}, edges)
	st, e := Flap(st, true, minutes(32))
	require.Equal(t, FlapStart, e)
	require.True(t, minutes(32).Equal(st.FlappingSince))
	require.True(t, minutes(10).Equal(st.Changes[0]))
}

func TestFlapWindowBoundaryIsInclusive(t *testing.T) {
	_, edges := changesAt(State{}, 0, 10, 20, 25, 30)
	require.Equal(t, FlapStart, edges[4])
}

func TestFlapEndsAfterQuiet(t *testing.T) {
	st, edges := changesAt(State{}, 0, 5, 10, 15, 20)
	require.Equal(t, FlapStart, edges[4])
	st, e := Flap(st, false, minutes(49+59.0/60))
	require.Equal(t, FlapNone, e)
	require.False(t, st.FlappingSince.IsZero())
	st, e = Flap(st, false, minutes(50))
	require.Equal(t, FlapEnd, e)
	require.True(t, st.FlappingSince.IsZero())
	require.Empty(t, st.Changes)

	// Once ended, a quiet result is nothing, and a new flap needs five
	// fresh changes.
	st, e = Flap(st, false, minutes(90))
	require.Equal(t, FlapNone, e)
	_, edges = changesAt(st, 91, 92, 93, 94)
	require.Equal(t, []FlapEdge{FlapNone, FlapNone, FlapNone, FlapNone}, edges)
}

func TestFlapChangeWhileFlappingExtends(t *testing.T) {
	st, _ := changesAt(State{}, 0, 5, 10, 15, 20)
	st, e := Flap(st, true, minutes(40))
	require.Equal(t, FlapNone, e)
	require.True(t, minutes(20).Equal(st.FlappingSince), "a change while flapping keeps FlappingSince")
	st, e = Flap(st, false, minutes(50))
	require.Equal(t, FlapNone, e)
	st, e = Flap(st, false, minutes(69))
	require.Equal(t, FlapNone, e)
	_, e = Flap(st, false, minutes(70))
	require.Equal(t, FlapEnd, e)
}

func TestFlapEndOnChangedResultNeverFires(t *testing.T) {
	// A change resets the quiet clock, so it can never end flapping.
	st, _ := changesAt(State{}, 0, 5, 10, 15, 20)
	_, e := Flap(st, true, minutes(80))
	require.Equal(t, FlapNone, e)
}

func TestFlapKeepsLastFive(t *testing.T) {
	var ms []float64
	for i := range 12 {
		ms = append(ms, float64(i*10))
	}
	st, _ := changesAt(State{}, ms...)
	require.Len(t, st.Changes, 5)
	require.True(t, minutes(110).Equal(st.Changes[4]))
	require.True(t, minutes(70).Equal(st.Changes[0]))
}

func TestFlapDoesNotAliasInput(t *testing.T) {
	backing := make([]time.Time, 3, 10)
	backing[0], backing[1], backing[2] = minutes(0), minutes(1), minutes(2)
	in := State{Changes: backing}
	out, _ := Flap(in, true, minutes(3))
	require.Len(t, in.Changes, 3)
	require.True(t, backing[:4][3].IsZero(), "spare capacity of the input was written")
	require.Len(t, out.Changes, 4)
	out.Changes[0] = minutes(99)
	require.True(t, minutes(0).Equal(in.Changes[0]))

	// The same holds once the window is full.
	full := make([]time.Time, 5, 10)
	for i := range full {
		full[i] = minutes(float64(i))
	}
	in = State{Changes: full}
	_, _ = Flap(in, true, minutes(5))
	require.True(t, full[:6][5].IsZero())
	require.True(t, minutes(0).Equal(full[0]))
}

func TestFlapUnchangedNotFlappingIsNone(t *testing.T) {
	st, _ := changesAt(State{}, 0, 1)
	out, e := Flap(st, false, minutes(500))
	require.Equal(t, FlapNone, e)
	require.Len(t, out.Changes, 2)
}

package eval

import "time"

// Flapping thresholds: more than FlapChanges confirmed status changes within
// FlapWindow starts flapping; FlapQuiet with no change ends it.
const (
	FlapChanges = 4
	FlapWindow  = 30 * time.Minute
	FlapQuiet   = 30 * time.Minute
)

// FlapEdge is what one result did to a check's flapping.
type FlapEdge int

const (
	FlapNone FlapEdge = iota
	FlapStart
	FlapEnd
)

// Flap advances st's flap tracking for one result at at; changed is Step's
// report that the confirmed status changed. A change is recorded in
// st.Changes (the last FlapChanges+1 kept); when not flapping, the
// (FlapChanges+1)th change within FlapWindow starts flapping (FlapStart,
// FlappingSince = at). While flapping, a result FlapQuiet or more after the
// last change ends it (FlapEnd), clearing FlappingSince and Changes. The input
// st.Changes is never modified.
func Flap(st State, changed bool, at time.Time) (State, FlapEdge) {
	if changed {
		keep := st.Changes[max(0, len(st.Changes)-FlapChanges):]
		ch := make([]time.Time, 0, len(keep)+1)
		ch = append(append(ch, keep...), at)
		st.Changes = ch
		if st.FlappingSince.IsZero() && len(ch) == FlapChanges+1 && at.Sub(ch[0]) <= FlapWindow {
			st.FlappingSince = at
			return st, FlapStart
		}
	}
	if st.FlappingSince.IsZero() {
		return st, FlapNone
	}
	last := st.FlappingSince
	if n := len(st.Changes); n > 0 && st.Changes[n-1].After(last) {
		last = st.Changes[n-1]
	}
	if at.Sub(last) >= FlapQuiet {
		st.FlappingSince = time.Time{}
		st.Changes = nil
		return st, FlapEnd
	}
	return st, FlapNone
}

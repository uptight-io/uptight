// Package eval turns raw check results into debounced status changes and
// incident decisions.
package eval

import (
	"time"

	"github.com/brandonmc21/uptight/internal/check"
)

// Thresholds are the consecutive-result counts needed to change status.
type Thresholds struct{ Fail, Recovery int }

// State is the evaluator state of one check. The zero value is a new check
// whose Status is unknown.
type State struct {
	Status, Candidate check.Status
	Streak            int
	Since             time.Time
	LastResultAt      time.Time
	LastMessage       string
	// Changes holds the times of the last FlapChanges+1 confirmed status
	// changes, oldest first; FlappingSince is when the check started
	// flapping, zero when it is not flapping. See Flap.
	Changes       []time.Time
	FlappingSince time.Time
}

// Step feeds one result into the state machine and reports whether the
// confirmed Status changed.
//
// From up (or a new check), every non-up result counts toward Fail and
// Candidate carries the worst status of that non-up streak, which is the
// status confirmed when the streak reaches Fail. From warning or down, a
// change needs Fail (or, to up, Recovery) consecutive results of the new
// status. An up result resets any non-up streak.
func Step(s State, got check.Status, msg string, at time.Time, th Thresholds) (State, bool) {
	s.LastResultAt = at
	s.LastMessage = msg
	if got == s.Status {
		s.Candidate = got
		s.Streak = 0
		return s, false
	}
	healthy := s.Status == check.StatusUp || s.Status == check.StatusUnknown
	switch {
	case healthy && got != check.StatusUp && s.Streak > 0 && s.Candidate != check.StatusUp:
		s.Candidate = check.Worst(s.Candidate, got)
		s.Streak++
	case got == s.Candidate:
		s.Streak++
	default:
		s.Candidate = got
		s.Streak = 1
	}
	need := th.Fail
	if got == check.StatusUp {
		need = th.Recovery
	}
	if s.Streak >= need {
		s.Status = s.Candidate
		s.Since = at
		s.Streak = 0
		return s, true
	}
	return s, false
}

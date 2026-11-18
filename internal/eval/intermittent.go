package eval

import (
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/brandonmc21/uptight/internal/check"
)

const (
	// IntermittentPrefix starts the message of every intermittent-failure
	// incident; it is the incident kind marker.
	IntermittentPrefix = "INTERMITTENT: "
	// MaxIntermittentOf is the most runs a window keeps; equal to
	// config.MaxIntermittentOf.
	MaxIntermittentOf = 50
	// intermittentMsgMax caps the failed run's message in the incident
	// message, in runes.
	intermittentMsgMax = 200
)

// Run is one completed run of a check (or of one run_from location).
type Run struct {
	At      time.Time
	Failed  bool   // the raw result was down
	Message string // the scrubbed result message
}

// RunOf is the Run of a raw result: Failed only for StatusDown. Warning
// (degraded, certificate, slow) and unknown runs did not fail.
func RunOf(status check.Status, msg string, at time.Time) Run {
	return Run{At: at, Failed: status == check.StatusDown, Message: msg}
}

// Window is a unit's newest runs, oldest first, at most MaxIntermittentOf.
type Window struct{ Runs []Run }

// Push returns w with r appended (r.At truncated to the microsecond) and the
// oldest dropped beyond MaxIntermittentOf. A run whose truncated At is not
// after the newest run's At is dropped: it is already in the window from the
// seed. w.Runs is never modified.
func (w Window) Push(r Run) Window {
	r.At = r.At.Truncate(time.Microsecond)
	if n := len(w.Runs); n > 0 && !r.At.After(w.Runs[n-1].At) {
		return w
	}
	keep := w.Runs[max(0, len(w.Runs)-(MaxIntermittentOf-1)):]
	runs := make([]Run, 0, len(keep)+1)
	runs = append(append(runs, keep...), r)
	return Window{Runs: runs}
}

// Tally is the count of a window's newest runs.
type Tally struct {
	Failures, Runs int
	LastFailure    Run // the newest failed run counted; zero when Failures == 0
}

// Tally counts the newest `of` runs of w whose At is not before since
// truncated to the microsecond.
func (w Window) Tally(since time.Time, of int) Tally {
	since = since.Truncate(time.Microsecond)
	var t Tally
	for i := len(w.Runs) - 1; i >= 0 && t.Runs < of; i-- {
		r := w.Runs[i]
		if r.At.Before(since) {
			break
		}
		t.Runs++
		if r.Failed {
			if t.Failures == 0 {
				t.LastFailure = r
			}
			t.Failures++
		}
	}
	return t
}

// IntermittentSpec mirrors config.Intermittent (same fields, convertible).
type IntermittentSpec struct {
	Enabled  bool
	Failures int
	Of       int
}

// Tripped reports whether t has at least sp.Failures failures.
func (t Tally) Tripped(sp IntermittentSpec) bool { return t.Failures >= sp.Failures }

// Clean reports whether t counted at least sp.Of runs, none failed.
func (t Tally) Clean(sp IntermittentSpec) bool { return t.Runs >= sp.Of && t.Failures == 0 }

// IntermittentInput is one evaluation's view of a check's recent runs.
//
// Tripped is judged on the runs since the state's epoch (State.Since), so
// failures from before a recovery never open a new incident. Clean is
// judged on the newest runs whatever the epoch: while an intermittent
// incident is open the only possible confirmation is a never-confirmed
// check confirming up, which is not a recovery, and the clean runs before
// it count toward the resolve.
type IntermittentInput struct {
	Spec IntermittentSpec
	// Tripped: the check (or a quorum of locations) meets failures-of-of.
	Tripped bool
	// Clean: the check (or at least quorum reporting locations, with fewer
	// than quorum unclean) had `of` clean runs in a row.
	Clean    bool
	Tally    Tally  // the plain check's tally, or the reported location's
	Location string // the reported run_from location; "" for a plain check
	// Locations and TrippedLocations are set for run_from checks only.
	Locations, TrippedLocations int
}

// LocTally is one run_from location's tally: Tally since the combined
// state's epoch (for Tripped and the message) and Recent, the newest runs
// whatever the epoch (for Clean). Reporting is false for a stale or pending
// location. Streaking is the location's own unconfirmed non-up
// streak (its State.Streak > 0 with a non-up Candidate).
type LocTally struct {
	Name      string
	Tally     Tally
	Recent    Tally
	Reporting bool
	Streaking bool
}

// CombineIntermittent applies a run_from check's quorum to its per-location
// tallies. It trips when at least quorum reporting, non-streaking locations
// are tripped, and is clean when at least quorum reporting locations are
// clean and fewer than quorum reporting locations are not. A quorum below 1
// never trips and is always clean. The reported location is the counted
// tripped location with the newest failure, else the reporting location
// with the most failures (ties: first in order).
func CombineIntermittent(sp IntermittentSpec, locs []LocTally, quorum int) IntermittentInput {
	in := IntermittentInput{Spec: sp, Locations: len(locs)}
	cleanReporting, notClean := 0, 0
	rep, repTripped := -1, false
	for i, l := range locs {
		if !l.Reporting {
			continue
		}
		if l.Recent.Clean(sp) {
			cleanReporting++
		} else {
			notClean++
		}
		if l.Tally.Tripped(sp) && !l.Streaking {
			in.TrippedLocations++
			if !repTripped || l.Tally.LastFailure.At.After(locs[rep].Tally.LastFailure.At) {
				rep, repTripped = i, true
			}
			continue
		}
		if !repTripped && (rep < 0 || l.Tally.Failures > locs[rep].Tally.Failures) {
			rep = i
		}
	}
	in.Tripped = quorum >= 1 && in.TrippedLocations >= quorum
	in.Clean = quorum < 1 || (cleanReporting >= quorum && notClean < quorum)
	if rep >= 0 {
		in.Tally, in.Location = locs[rep].Tally, locs[rep].Name
	}
	return in
}

// IntermittentEdge is what one evaluation does to a check's intermittent
// incident.
type IntermittentEdge int

const (
	IntermittentNone IntermittentEdge = iota
	IntermittentOpen
	IntermittentResolve
)

// IntermittentEligible reports whether st may count toward an intermittent
// incident: confirmed up, or unknown with a zero Since (never confirmed).
func IntermittentEligible(st State) bool {
	return st.Status == check.StatusUp || (st.Status == check.StatusUnknown && st.Since.IsZero())
}

// DecideIntermittent is the intermittent edge for the post-Step state st.
// statusOpen is a status (non-intermittent) incident being open;
// intermittentOpen an intermittent one.
//
// An open intermittent incident resolves when detection is off, or when st
// is eligible and in is clean. Otherwise one opens when detection is on,
// nothing is open, st is eligible and not flapping, no unconfirmed non-up
// streak is building toward fail_threshold, and in is tripped.
func DecideIntermittent(in IntermittentInput, st State, statusOpen, intermittentOpen bool) IntermittentEdge {
	if intermittentOpen {
		if !in.Spec.Enabled || (IntermittentEligible(st) && in.Clean) {
			return IntermittentResolve
		}
		return IntermittentNone
	}
	switch {
	case !in.Spec.Enabled, statusOpen, !IntermittentEligible(st), !st.FlappingSince.IsZero(),
		st.Streak > 0 && st.Candidate != check.StatusUp, !in.Tripped:
		return IntermittentNone
	}
	return IntermittentOpen
}

// IsIntermittent reports whether msg is an intermittent incident's message.
func IsIntermittent(msg string) bool { return strings.HasPrefix(msg, IntermittentPrefix) }

// StatusMessage is msg as a status incident's message: prefixed "result: "
// when it would otherwise read as intermittent.
func StatusMessage(msg string) string {
	if IsIntermittent(msg) {
		return "result: " + msg
	}
	return msg
}

// IntermittentResolveReason is reason as an intermittent incident's resolve
// message: reason when it is already intermittent, else prefixed.
func IntermittentResolveReason(reason string) string {
	if IsIntermittent(reason) {
		return reason
	}
	return IntermittentPrefix + reason
}

// intermittentHead is "INTERMITTENT: <check> [<env>]".
func intermittentHead(name, env string) string {
	return fmt.Sprintf("%s%s [%s]", IntermittentPrefix, name, env)
}

// IntermittentMessage is the opened incident's message:
// "INTERMITTENT: <check> [<env>] <F> of the last <R> runs failed" plus
// " at <k> of <n> locations" for more than one location, then
// " (<loc>: <msg>)" (the location only for run_from), where msg is the
// newest failed run's message, at most 200 runes. The parenthesis is left
// out when msg is empty.
func IntermittentMessage(name, env string, in IntermittentInput) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %d of the last %d runs failed", intermittentHead(name, env), in.Tally.Failures, in.Tally.Runs)
	if in.Locations > 1 {
		fmt.Fprintf(&b, " at %d of %d locations", in.TrippedLocations, in.Locations)
	}
	msg := in.Tally.LastFailure.Message
	if utf8.RuneCountInString(msg) > intermittentMsgMax {
		msg = string([]rune(msg)[:intermittentMsgMax-1]) + "…"
	}
	if msg != "" {
		b.WriteString(" (")
		if in.Location != "" {
			b.WriteString(in.Location + ": ")
		}
		b.WriteString(msg + ")")
	}
	return b.String()
}

// IntermittentClearedMessage is the resolve message after of clean runs.
func IntermittentClearedMessage(name, env string, of int) string {
	return fmt.Sprintf("%s cleared: the last %d runs passed", intermittentHead(name, env), of)
}

// IntermittentOffMessage is the resolve message when detection is off.
func IntermittentOffMessage(name, env string) string {
	return intermittentHead(name, env) + " cleared: intermittent detection is off for this check"
}

// IntermittentSupersededMessage is the resolve message when a status
// incident of level opens: "superseded by a warning incident" for warning,
// "... down incident" otherwise.
func IntermittentSupersededMessage(name, env string, level check.Status) string {
	word := "down"
	if level == check.StatusWarning {
		word = "warning"
	}
	return fmt.Sprintf("%s superseded by a %s incident", intermittentHead(name, env), word)
}

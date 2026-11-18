package eval

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/brandonmc21/uptight/internal/check"
)

// combinedMaxLen caps a combined message, in runes.
const combinedMaxLen = 300

// LocStatus is one location's status as Combine counts it: its debounced
// status, or unknown when it is stale or pending.
type LocStatus struct {
	Name    string
	Status  check.Status
	Message string
	// Stale is set for a location that counts as unknown because it stopped
	// reporting (not for one still waiting for its first result).
	Stale bool
}

// atLeast counts the locations at s or worse (down is worse than warning).
func atLeast(locs []LocStatus, s check.Status) int {
	n := 0
	for _, l := range locs {
		switch {
		case l.Status == check.StatusDown:
			n++
		case l.Status == check.StatusWarning && s == check.StatusWarning:
			n++
		}
	}
	return n
}

// Combine is the combined status of locs under quorum: the worst S in
// (down, warning) with at least quorum locations at S or worse; else up
// when any location is up; else unknown. A quorum below 1 is unknown.
func Combine(locs []LocStatus, quorum int) check.Status {
	if quorum < 1 {
		return check.StatusUnknown
	}
	for _, s := range []check.Status{check.StatusDown, check.StatusWarning} {
		if atLeast(locs, s) >= quorum {
			return s
		}
	}
	for _, l := range locs {
		if l.Status == check.StatusUp {
			return check.StatusUp
		}
	}
	return check.StatusUnknown
}

// CombinedMessage is the message of the combined status st of locs (in
// display order) under quorum, at most 300 runes.
func CombinedMessage(st check.Status, locs []LocStatus, quorum int) string {
	n := len(locs)
	var b strings.Builder
	list := func(keep func(LocStatus) bool, sep string) {
		first := true
		for _, l := range locs {
			if !keep(l) {
				continue
			}
			if first {
				b.WriteString(sep)
				first = false
			} else {
				b.WriteString("; ")
			}
			b.WriteString(l.Name + ": " + l.Message)
		}
	}
	notUp := func(l LocStatus) bool { return l.Status != check.StatusUp }
	switch {
	case n == 0:
		b.WriteString("no location: no live agent matches run_from.agents")
	case n == 1:
		b.WriteString(locs[0].Name + ": " + locs[0].Message)
	case st == check.StatusDown || st == check.StatusWarning:
		k := atLeast(locs, st)
		fmt.Fprintf(&b, "%s from %d of %d locations", st, k, n)
		list(func(l LocStatus) bool { return atLeast([]LocStatus{l}, st) == 1 }, ": ")
	case st == check.StatusUp:
		u := 0
		for _, l := range locs {
			if l.Status == check.StatusUp {
				u++
			}
		}
		fmt.Fprintf(&b, "up from %d of %d locations", u, n)
		list(notUp, "; ")
	default:
		var d, w, u, k, s int
		for _, l := range locs {
			switch {
			case l.Status == check.StatusDown:
				d++
			case l.Status == check.StatusWarning:
				w++
			case l.Status == check.StatusUp:
				u++
			case l.Stale:
				s++
			default:
				k++ // unknown and still reporting, or pending
			}
		}
		fmt.Fprintf(&b, "no quorum (%d down, %d warning, %d up, %d unknown, %d stale of %d; quorum %d)", d, w, u, k, s, n, quorum)
		list(notUp, "; ")
	}
	msg := b.String()
	if utf8.RuneCountInString(msg) > combinedMaxLen {
		msg = string([]rune(msg)[:combinedMaxLen-1]) + "…"
	}
	return msg
}

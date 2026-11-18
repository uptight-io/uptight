package eval

import "github.com/brandonmc21/uptight/internal/check"

// ActionKind is what to do with a check's incident after a status change.
type ActionKind int

const (
	ActNone ActionKind = iota
	ActOpen
	ActEscalate
	ActDeescalate
	ActResolve
)

// Action is the incident decision. Level is set for Open, Escalate and
// Deescalate.
type Action struct {
	Kind  ActionKind
	Level check.Status
}

// Decide maps the open incident's level (StatusUnknown when none is open) and
// the newly confirmed status to an Action.
func Decide(openLevel, newStatus check.Status) Action {
	switch newStatus {
	case check.StatusUp:
		if openLevel != check.StatusUnknown {
			return Action{Kind: ActResolve}
		}
	case check.StatusWarning:
		switch openLevel {
		case check.StatusUnknown:
			return Action{Kind: ActOpen, Level: check.StatusWarning}
		case check.StatusDown:
			return Action{Kind: ActDeescalate, Level: check.StatusWarning}
		}
	case check.StatusDown:
		switch openLevel {
		case check.StatusUnknown:
			return Action{Kind: ActOpen, Level: check.StatusDown}
		case check.StatusWarning:
			return Action{Kind: ActEscalate, Level: check.StatusDown}
		}
	}
	return Action{Kind: ActNone}
}

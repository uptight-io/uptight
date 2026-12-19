package alert

import (
	"fmt"
	"net/url"
	"strings"
	"time"

	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
)

type Event string

const (
	EventOpened    Event = "opened"
	EventEscalated Event = "escalated"
	EventResolved  Event = "resolved"
	EventReminder  Event = "reminder"
	EventTest      Event = "test"
	// EventGrouped announces a storm or service alert group; EventUpdated
	// updates a service alert group as checks fail or recover; EventFlapping
	// and EventStable announce the start and end of a check's flapping.
	EventGrouped  Event = "grouped"
	EventUpdated  Event = "updated"
	EventFlapping Event = "flapping"
	EventStable   Event = "stable"
	// EventEscalation is an escalation chain step: an extra notification
	// because the incident (or storm) is still not acknowledged. Not to be
	// confused with EventEscalated, a level change (warning -> down).
	EventEscalation Event = "escalation"
)

// EscalationInfo marks an escalation step notification.
type EscalationInfo struct {
	Name  string `json:"name"`
	Step  int    `json:"step"`  // 1-based
	Steps int    `json:"steps"` // steps in the chain
	// Repeat is a re-send of the last step (repeat_last_every).
	Repeat bool `json:"repeat,omitempty"`
	// UnackedMS is how long the owner has gone unacknowledged, in
	// milliseconds.
	UnackedMS int64 `json:"unacked_ms"`
}

// MaxGroupMembers is how many members a group notification lists.
const MaxGroupMembers = 50

// GroupInfo describes an alert group (storm, flapping or service) a
// notification is about: Count is the failing member count (Total for service
// groups is every member check in the service), and Members holds at most
// MaxGroupMembers of them, oldest first.
type GroupInfo struct {
	ID      int64         `json:"id"`
	Kind    string        `json:"kind"`
	Key     string        `json:"key,omitempty"`
	Value   string        `json:"value,omitempty"`
	Service string        `json:"service,omitempty"`
	Display string        `json:"display,omitempty"`
	Status  string        `json:"status,omitempty"`
	Total   int           `json:"total,omitempty"`
	Count   int           `json:"count"`
	Members []GroupMember `json:"members"`
}

// GroupMember is one incident of a group. IncidentID lets a receiver that
// tracks incidents by id close the members a group alert covers.
type GroupMember struct {
	IncidentID int64        `json:"incident_id"`
	Check      string       `json:"check"`
	Type       string       `json:"type,omitempty"`
	Env        string       `json:"env"`
	Severity   string       `json:"severity"`
	Level      check.Status `json:"level"`
	// LevelLabel is LevelLabel(Type or group check type, Level); webhook
	// payload only (filled at send time).
	LevelLabel string    `json:"level_label,omitempty"`
	OpenedAt   time.Time `json:"opened_at"`
}

// Notification is the payload sent to every channel.
type Notification struct {
	Event      Event        `json:"event"`
	IncidentID int64        `json:"incident_id"`
	Check      string       `json:"check"`
	Type       string       `json:"type"`
	Env        string       `json:"env"`
	Severity   string       `json:"severity"`
	Level      check.Status `json:"level"`
	// LevelLabel is LevelLabel(Type, Level). Only the webhook payload
	// carries it (filled at send time); stored outbox payloads leave it
	// empty.
	LevelLabel string             `json:"level_label,omitempty"`
	Message    string             `json:"message"`
	Steps      []check.StepResult `json:"steps,omitempty"`
	OpenedAt   time.Time          `json:"opened_at"`
	At         time.Time          `json:"at"`
	Link       string             `json:"link,omitempty"`
	Group      *GroupInfo         `json:"group,omitempty"`
	Escalation *EscalationInfo    `json:"escalation,omitempty"`
	// Maintenance is set for EventMaintenance; Message then holds the
	// rendered MaintenanceMessage, so a retry sends the same text.
	Maintenance *MaintenanceInfo `json:"maintenance,omitempty"`
	// Digest is set for EventDigest (the scheduled daily summary).
	Digest *DigestInfo `json:"digest,omitempty"`
	// QuietResolve is set when EventResolved summarizes multiple incidents
	// resolved together by an operator or configuration change.
	QuietResolve *QuietResolveInfo `json:"quiet_resolve,omitempty"`
	// Intermittent marks a notification about an intermittent-failure
	// incident (a check that keeps failing some runs without confirming
	// down).
	Intermittent bool `json:"intermittent,omitempty"`
	// Supersedes is the intermittent incident an opened status incident
	// ended.
	Supersedes int64 `json:"supersedes,omitempty"`
}

// FormatDuration renders d as 45s, 12m, 1h5m or 2d3h.
func FormatDuration(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d/time.Second))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d/time.Minute))
	case d < 24*time.Hour:
		h, m := int(d/time.Hour), int(d%time.Hour/time.Minute)
		if m == 0 {
			return fmt.Sprintf("%dh", h)
		}
		return fmt.Sprintf("%dh%dm", h, m)
	}
	days, h := int(d/(24*time.Hour)), int(d%(24*time.Hour)/time.Hour)
	if h == 0 {
		return fmt.Sprintf("%dd", days)
	}
	return fmt.Sprintf("%dd%dh", days, h)
}

// levelWord is the upper-case word for an incident level of a check of
// checkType: WARNING, else the down label (CRITICAL for a resource check,
// DOWN otherwise). An incident is never up or unknown; those read as down.
func levelWord(checkType string, l check.Status) string {
	if l == check.StatusWarning {
		return "WARNING"
	}
	return strings.ToUpper(LevelLabel(checkType, check.StatusDown))
}

// stateWord is levelWord that also names UP.
func stateWord(checkType string, l check.Status) string {
	if l == check.StatusUp {
		return "UP"
	}
	return levelWord(checkType, l)
}

// isStorm reports whether n is about a storm group.
func isStorm(n Notification) bool { return n.Group != nil && n.Group.Kind == "storm" }

// isServiceGroup reports whether n is about a service alert group.
func isServiceGroup(n Notification) bool { return n.Group != nil && n.Group.Kind == "service" }

func serviceGroupLabel(g *GroupInfo) string {
	if g.Display != "" {
		return g.Display
	}
	return g.Service
}

func checkNoun(n int) string {
	if n == 1 {
		return "check"
	}
	return "checks"
}

// groupCount is how many members n's group has, at least as many as it lists.
func groupCount(g *GroupInfo) int { return max(g.Count, len(g.Members)) }

// escalationBase is n rendered as the event an escalation step repeats:
// "grouped" for a storm or service group, else "opened".
func escalationBase(n Notification) Notification {
	n.Escalation = nil
	n.Event = EventOpened
	if isStorm(n) || isServiceGroup(n) {
		n.Event = EventGrouped
	}
	return n
}

func Title(n Notification) string {
	if n.Event == EventDigest && n.Digest != nil {
		return DigestTitle(*n.Digest)
	}
	if n.Event == EventResolved && n.QuietResolve != nil {
		return QuietResolveTitle(*n.QuietResolve)
	}
	if n.Event == EventMaintenance && n.Maintenance != nil {
		return MaintenanceTitle(*n.Maintenance)
	}
	if n.Event == EventEscalation && n.Escalation != nil {
		e := n.Escalation
		again := ""
		if e.Repeat {
			again = " again"
		}
		return fmt.Sprintf("ESCALATION (step %d%s, not acknowledged after %s): %s", e.Step, again,
			FormatDuration(time.Duration(e.UnackedMS)*time.Millisecond), Title(escalationBase(n)))
	}
	tail := fmt.Sprintf("%s [%s/%s]", n.Check, n.Env, n.Severity)
	dur := FormatDuration(n.At.Sub(n.OpenedAt))
	if isStorm(n) {
		g := n.Group
		switch n.Event {
		case EventGrouped:
			return fmt.Sprintf("STORM: %d %s checks %s in %s=%s", groupCount(g), n.Type, levelWord(n.Type, n.Level), g.Key, g.Value)
		case EventResolved:
			return fmt.Sprintf("RESOLVED after %s: storm of %d %s checks, %s=%s", dur, groupCount(g), n.Type, g.Key, g.Value)
		}
	}
	if isServiceGroup(n) {
		g := n.Group
		label := serviceGroupLabel(g)
		switch n.Event {
		case EventGrouped, EventUpdated:
			state := strings.ToUpper(g.Status)
			if state == "" {
				state = levelWord(n.Type, n.Level)
			}
			failing := groupCount(g)
			total := max(g.Total, failing)
			return fmt.Sprintf("%s %s: %d of %d %s failing", label, state, failing, total, checkNoun(total))
		case EventResolved:
			if g.Total > 0 {
				return fmt.Sprintf("RESOLVED after %s: %s (%d %s)", dur, label, g.Total, checkNoun(g.Total))
			}
			return fmt.Sprintf("RESOLVED after %s: %s", dur, label)
		}
	}
	switch n.Event {
	case EventFlapping:
		return "FLAPPING: " + tail
	case EventStable:
		return fmt.Sprintf("STABLE (%s): %s", stateWord(n.Type, n.Level), tail)
	case EventEscalated:
		if config.IsResourceType(n.Type) {
			return fmt.Sprintf("WARNING → %s: %s", levelWord(n.Type, n.Level), tail)
		}
		return fmt.Sprintf("%s (was WARNING): %s", levelWord(n.Type, n.Level), tail)
	case EventReminder:
		if n.Intermittent {
			return fmt.Sprintf("STILL INTERMITTENT (%s): %s", dur, tail)
		}
		return fmt.Sprintf("STILL %s (%s): %s", levelWord(n.Type, n.Level), dur, tail)
	case EventTest:
		return "TEST: Uptight channel test"
	case EventResolved:
		return fmt.Sprintf("RESOLVED after %s: %s", dur, tail)
	case EventOpened:
		if n.Intermittent {
			return "INTERMITTENT: " + tail
		}
	}
	return fmt.Sprintf("%s: %s", levelWord(n.Type, n.Level), tail)
}

const maxExcerpt = 500

func Body(n Notification) string {
	switch {
	case n.Event == EventEscalation && n.Escalation != nil:
		e := n.Escalation
		return fmt.Sprintf("Escalation %s, step %d of %d.\n%s", e.Name, e.Step, e.Steps, Body(escalationBase(n)))
	case n.Event == EventTest:
		return n.Message
	case n.Event == EventDigest:
		return DigestBody(n)
	case n.Event == EventResolved && n.QuietResolve != nil:
		return QuietResolveBody(n)
	case n.Event == EventMaintenance:
		return withLink(n.Message, n.Link)
	case isStorm(n) && n.Event == EventGrouped:
		return withLink(groupMemberLines(n.Group, n.Type), n.Link)
	case isStorm(n) && n.Event == EventResolved:
		return withLink(fmt.Sprintf("%d %s checks recovered; storm lasted %s", groupCount(n.Group), n.Type,
			FormatDuration(n.At.Sub(n.OpenedAt))), n.Link)
	case isServiceGroup(n) && (n.Event == EventGrouped || n.Event == EventUpdated):
		return withLink(groupMemberLines(n.Group, n.Type), n.Link)
	case isServiceGroup(n) && n.Event == EventResolved:
		dur := FormatDuration(n.At.Sub(n.OpenedAt))
		msg := fmt.Sprintf("Checks recovered; outage lasted %s", dur)
		switch total := n.Group.Total; {
		case total == 1:
			msg = fmt.Sprintf("Check recovered; outage lasted %s", dur)
		case total > 1:
			msg = fmt.Sprintf("All %d checks recovered; outage lasted %s", total, dur)
		}
		return withLink(msg, n.Link)
	case n.Event == EventFlapping, n.Event == EventStable:
		return withLink(n.Message, n.Link)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s\nOpened: %s", n.Message, n.OpenedAt.UTC().Format("2006-01-02 15:04 UTC"))
	if len(n.Steps) > 0 {
		b.WriteString("\n")
		for _, s := range n.Steps {
			p := "/"
			if u, err := url.Parse(s.URL); err == nil && u.Path != "" {
				p = u.Path
			}
			fmt.Fprintf(&b, "\n%d  %s %s  %d  %dms  %s", s.Index, s.Method, p, s.HTTPStatus, s.Latency.Milliseconds(), s.Status)
		}
		for _, s := range n.Steps {
			if s.Status != check.StatusUp && s.Body != "" {
				body := s.Body
				if len(body) > maxExcerpt {
					body = body[:maxExcerpt]
				}
				fmt.Fprintf(&b, "\nResponse (step %d):\n%s", s.Index, body)
				break
			}
		}
	}
	if n.Link != "" {
		b.WriteString("\n" + n.Link)
	}
	if n.Event == EventOpened && n.Supersedes != 0 {
		fmt.Fprintf(&b, "\nReplaces INTERMITTENT incident #%d.", n.Supersedes)
	}
	return b.String()
}

// groupMemberLines lists up to MaxGroupMembers of g's members, one per line,
// then "+N more" for the members not listed. checkType is the fallback check
// type when a member does not carry its own Type.
func groupMemberLines(g *GroupInfo, checkType string) string {
	shown := g.Members[:min(len(g.Members), MaxGroupMembers)]
	lines := make([]string, 0, len(shown)+1)
	for _, m := range shown {
		typ := m.Type
		if typ == "" {
			typ = checkType
		}
		lines = append(lines, fmt.Sprintf("- %s [%s/%s] %s since %s", m.Check, m.Env, m.Severity, levelWord(typ, m.Level),
			m.OpenedAt.UTC().Format("15:04 UTC")))
	}
	if more := groupCount(g) - len(shown); more > 0 {
		lines = append(lines, fmt.Sprintf("+%d more", more))
	}
	return strings.Join(lines, "\n")
}

// withLink appends link on its own line, when there is one.
func withLink(text, link string) string {
	switch {
	case link == "":
		return text
	case text == "":
		return link
	}
	return text + "\n" + link
}

package alert

import (
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/brandonmc21/uptight/internal/config"
)

// EventMaintenance announces the start, change or end of a maintenance
// window started through the API. It is never muted and never routed
// through alert rules.
const EventMaintenance Event = "maintenance"

// MaintenanceInfo describes a maintenance window announcement.
type MaintenanceInfo struct {
	ID        int64                      `json:"id"`
	Phase     string                     `json:"phase"` // started|extended|shortened|ended
	Targets   []config.MaintenanceTarget `json:"targets"`
	Summary   string                     `json:"summary"` // TargetsSummary(Targets)
	Reason    string                     `json:"reason"`
	CreatedBy string                     `json:"created_by"`
	StartsAt  time.Time                  `json:"starts_at"`
	EndsAt    time.Time                  `json:"ends_at"`
	ChangedBy string                     `json:"changed_by,omitempty"` // extended|shortened
	EndedAt   time.Time                  `json:"ended_at,omitzero"`    // ended
	EndedBy   string                     `json:"ended_by,omitempty"`   // ended early
	Expired   bool                       `json:"expired,omitempty"`
	Opened    int                        `json:"opened"`               // ended: N
	StillOpen int                        `json:"still_open"`           // ended: M
	StillHeld int                        `json:"still_held,omitempty"` // ended: K
}

// maxTargetsSummary caps TargetsSummary, in bytes.
const maxTargetsSummary = 300

// TargetsSummary renders targets as "check web-*, service shop, tags
// env=prod role=web|api" (tag keys sorted, values in order), capped at 300
// bytes on a rune boundary with "…" appended when cut.
func TargetsSummary(ts []config.MaintenanceTarget) string {
	parts := make([]string, 0, len(ts))
	for _, t := range ts {
		switch {
		case t.Check != "":
			parts = append(parts, "check "+t.Check)
		case t.Server != "":
			parts = append(parts, "server "+t.Server)
		case t.Service != "":
			parts = append(parts, "service "+t.Service)
		case len(t.Tags) > 0:
			keys := make([]string, 0, len(t.Tags))
			for k := range t.Tags {
				keys = append(keys, k)
			}
			slices.Sort(keys)
			kv := make([]string, len(keys))
			for i, k := range keys {
				kv[i] = k + "=" + strings.Join(t.Tags[k], "|")
			}
			parts = append(parts, "tags "+strings.Join(kv, " "))
		}
	}
	s := strings.Join(parts, ", ")
	if len(s) <= maxTargetsSummary {
		return s
	}
	const ellipsis = "…"
	cut := maxTargetsSummary - len(ellipsis)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + ellipsis
}

// clockUTC renders t as "15:04 UTC", or "Jan 2 15:04 UTC" when t falls on
// another UTC date than ref.
func clockUTC(t, ref time.Time) string {
	t, ref = t.UTC(), ref.UTC()
	ty, tm, td := t.Date()
	ry, rm, rd := ref.Date()
	if ty == ry && tm == rm && td == rd {
		return t.Format("15:04 UTC")
	}
	return t.Format("Jan 2 15:04 UTC")
}

// summary is m.Summary, or the summary of m.Targets when it is empty.
func (m MaintenanceInfo) summary() string {
	if m.Summary != "" {
		return m.Summary
	}
	return TargetsSummary(m.Targets)
}

// plural renders "1 incident" or "<n> incidents".
func plural(n int, word string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", word)
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// MaintenanceMessage is the one-line announcement of m.
func MaintenanceMessage(m MaintenanceInfo) string {
	sum := m.summary()
	switch m.Phase {
	case "extended", "shortened":
		return fmt.Sprintf("Maintenance %s: %s until %s (by %s)", m.Phase, sum, clockUTC(m.EndsAt, m.StartsAt), m.ChangedBy)
	case "ended":
		how := "expired"
		if !m.Expired {
			how = "ended early"
			if m.EndedBy != "" {
				how += " by " + m.EndedBy
			}
		}
		msg := fmt.Sprintf("Maintenance ended: %s after %s (%s). %s opened during the window; %d still open and now alerting.",
			sum, FormatDuration(m.EndedAt.Sub(m.StartsAt)), how, plural(m.Opened, "incident"), m.StillOpen)
		if m.StillHeld > 0 {
			msg += fmt.Sprintf(" %d still muted by another mute or window.", m.StillHeld)
		}
		return msg
	}
	reason := ""
	if m.Reason != "" {
		reason = " — " + m.Reason
	}
	return fmt.Sprintf("Maintenance started: %s%s (by %s) until %s (%s). Alerts for these checks are held.",
		sum, reason, m.CreatedBy, clockUTC(m.EndsAt, m.StartsAt), FormatDuration(m.EndsAt.Sub(m.StartsAt)))
}

// MaintenanceTitle is "Maintenance <phase>: <targets summary>".
func MaintenanceTitle(m MaintenanceInfo) string {
	return fmt.Sprintf("Maintenance %s: %s", m.Phase, m.summary())
}

// slackEscape escapes the three characters Slack treats as control
// sequences, so text cannot mention @channel or a user, or forge a link.
func slackEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

package alert

import (
	"fmt"
	"strings"
	"time"

	"uptight.io/uptight/internal/check"
)

// EventDigest sends the scheduled once-a-day summary of open down incidents
// and open source/config errors.
const EventDigest Event = "digest"

// MaxDigestItems caps how many incidents or source errors a digest lists.
const MaxDigestItems = 50

const digestMsgMaxRunes = 120

// DigestIncident is one open down incident in a daily digest.
type DigestIncident struct {
	IncidentID int64     `json:"incident_id"`
	Check      string    `json:"check"`
	Type       string    `json:"type"`
	Env        string    `json:"env"`
	Severity   string    `json:"severity"`
	Host       string    `json:"host,omitempty"`
	LevelLabel string    `json:"level_label"`
	OpenedAt   time.Time `json:"opened_at"`
	Message    string    `json:"message"`
	GroupKind  string    `json:"group_kind,omitempty"`
	Muted      bool      `json:"muted,omitempty"`
	Silenced   bool      `json:"silenced,omitempty"`
	Acked      bool      `json:"acked"`
	AckedBy    string    `json:"acked_by,omitempty"`
}

// DigestSourceError is one open data source or config error in a daily digest.
type DigestSourceError struct {
	Source string    `json:"source"`
	Type   string    `json:"type"`
	Error  string    `json:"error"`
	At     time.Time `json:"at,omitzero"`
}

// DigestInfo describes the contents of an EventDigest notification.
type DigestInfo struct {
	Date              string              `json:"date"`
	At                string              `json:"at"`
	Timezone          string              `json:"timezone"`
	ScheduledAt       time.Time           `json:"scheduled_at"`
	IncidentsTotal    int                 `json:"incidents_total"`
	Incidents         []DigestIncident    `json:"incidents"`
	SourceErrorsTotal int                 `json:"source_errors_total"`
	SourceErrors      []DigestSourceError `json:"source_errors"`
}

// DigestTitle renders the notification title for d.
func DigestTitle(d DigestInfo) string {
	inc := max(d.IncidentsTotal, len(d.Incidents))
	src := max(d.SourceErrorsTotal, len(d.SourceErrors))
	var parts []string
	if inc > 0 {
		parts = append(parts, fmt.Sprintf("%d down", inc))
	}
	if src > 0 {
		parts = append(parts, plural(src, "source error"))
	}
	if len(parts) == 0 {
		return "DAILY DIGEST: all clear"
	}
	return "DAILY DIGEST: " + strings.Join(parts, ", ")
}

// DigestBody renders the human-readable body of an EventDigest notification.
func DigestBody(n Notification) string {
	d := n.Digest
	if d == nil {
		return withLink(n.Message, n.Link)
	}
	when := d.Date
	if d.At != "" {
		tz := d.Timezone
		if tz == "" {
			tz = "UTC"
		}
		when = fmt.Sprintf("%s (%s %s)", d.Date, d.At, tz)
	}
	sections := []string{"Daily digest for " + when + ":"}

	incTotal := max(d.IncidentsTotal, len(d.Incidents))
	if incTotal > 0 {
		shown := d.Incidents[:min(len(d.Incidents), MaxDigestItems)]
		lines := make([]string, 0, len(shown)+2)
		lines = append(lines, fmt.Sprintf("Open down incidents (%d):", incTotal))
		for _, inc := range shown {
			lvl := strings.ToUpper(inc.LevelLabel)
			if lvl == "" {
				lvl = levelWord(inc.Type, check.StatusDown)
			}
			dur := FormatDuration(max(0, n.At.Sub(inc.OpenedAt)))
			var notes []string
			if inc.GroupKind != "" {
				notes = append(notes, inc.GroupKind)
			}
			if inc.Muted {
				notes = append(notes, "muted")
			}
			if inc.Silenced {
				notes = append(notes, "silenced")
			}
			if inc.Acked {
				if inc.AckedBy != "" {
					notes = append(notes, "acked by "+digestOneLine(inc.AckedBy, 40))
				} else {
					notes = append(notes, "acked")
				}
			} else {
				notes = append(notes, "unacked")
			}
			line := fmt.Sprintf("- %s [%s/%s] %s for %s (%s)",
				inc.Check, inc.Env, inc.Severity, lvl, dur, strings.Join(notes, ", "))
			if msg := digestOneLine(inc.Message, digestMsgMaxRunes); msg != "" {
				line += " — " + msg
			}
			lines = append(lines, line)
		}
		if more := incTotal - len(shown); more > 0 {
			lines = append(lines, fmt.Sprintf("+%d more", more))
		}
		sections = append(sections, strings.Join(lines, "\n"))
	}

	srcTotal := max(d.SourceErrorsTotal, len(d.SourceErrors))
	if srcTotal > 0 {
		shown := d.SourceErrors[:min(len(d.SourceErrors), MaxDigestItems)]
		lines := make([]string, 0, len(shown)+2)
		lines = append(lines, fmt.Sprintf("Open source errors (%d):", srcTotal))
		for _, se := range shown {
			ago := ""
			if !se.At.IsZero() && !n.At.Before(se.At) {
				ago = fmt.Sprintf(" (%s ago)", FormatDuration(n.At.Sub(se.At)))
			}
			errTxt := digestOneLine(se.Error, digestMsgMaxRunes)
			lines = append(lines, fmt.Sprintf("- %s (%s): %s%s", se.Source, se.Type, errTxt, ago))
		}
		if more := srcTotal - len(shown); more > 0 {
			lines = append(lines, fmt.Sprintf("+%d more", more))
		}
		sections = append(sections, strings.Join(lines, "\n"))
	}

	return withLink(strings.Join(sections, "\n\n"), n.Link)
}

func digestOneLine(s string, maxRunes int) string {
	s = strings.Join(strings.Fields(s), " ")
	if s == "" {
		return ""
	}
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes-1]) + "…"
}

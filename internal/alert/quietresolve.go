package alert

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// MaxQuietResolveItems is the maximum number of resolved items listed in a
// quiet resolve summary notification.
const MaxQuietResolveItems = 50

// Causes of a quiet grouped resolve batch.
const (
	QuietCauseConfig  = "config"
	QuietCauseIgnore  = "ignore"
	QuietCauseRetire  = "retire"
	QuietCauseRevoke  = "revoke"
	QuietCauseRemoved = "removed"
	QuietCauseSource  = "source"
	QuietCauseVulns   = "vulnerabilities"
)

// QuietResolveItem describes one incident resolved as part of a quiet batch.
type QuietResolveItem struct {
	IncidentID int64  `json:"incident_id,omitempty"`
	Check      string `json:"check"`
	Type       string `json:"type,omitempty"`
	Env        string `json:"env,omitempty"`
	Severity   string `json:"severity,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

// QuietResolveInfo summarizes multiple incidents resolved together by an
// operator or configuration change into one notification per channel.
type QuietResolveInfo struct {
	Cause  string             `json:"cause"`
	Target string             `json:"target,omitempty"`
	Count  int                `json:"count"`
	Reason string             `json:"reason,omitempty"`
	Items  []QuietResolveItem `json:"items,omitempty"`
}

// quietTargetCut caps Target inside titles so long check or item names stay
// compact on mobile notifications.
const quietTargetCut = 80

func cleanQuietOneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func truncateQuietRunes(s string, limit int) string {
	if utf8.RuneCountInString(s) <= limit {
		return s
	}
	return string([]rune(s)[:limit-1]) + "…"
}

// QuietResolveTitle renders the title line of q.
func QuietResolveTitle(q QuietResolveInfo) string {
	noun := plural(q.Count, "incident")
	target := truncateQuietRunes(cleanQuietOneLine(q.Target), quietTargetCut)
	switch q.Cause {
	case QuietCauseConfig:
		return fmt.Sprintf("RESOLVED: %s after config change", noun)
	case QuietCauseIgnore:
		if target != "" {
			return fmt.Sprintf("RESOLVED: %s after ignoring %s", noun, target)
		}
		return fmt.Sprintf("RESOLVED: %s after ignore decision", noun)
	case QuietCauseRetire:
		if target != "" {
			return fmt.Sprintf("RESOLVED: %s after retiring %s", noun, target)
		}
		return fmt.Sprintf("RESOLVED: %s after retiring agent", noun)
	case QuietCauseRevoke:
		if target != "" {
			return fmt.Sprintf("RESOLVED: %s after revoking %s", noun, target)
		}
		return fmt.Sprintf("RESOLVED: %s after revoking agent", noun)
	case QuietCauseRemoved:
		if target != "" {
			return fmt.Sprintf("RESOLVED: %s removed from %s", noun, target)
		}
		return fmt.Sprintf("RESOLVED: %s removed", noun)
	case QuietCauseSource:
		return fmt.Sprintf("RESOLVED: %s after data source change", noun)
	case QuietCauseVulns:
		return fmt.Sprintf("RESOLVED: %s after vulnerability update", noun)
	}
	return fmt.Sprintf("RESOLVED: %s", noun)
}

// QuietResolveBody renders the plain-text summary body of a quiet resolve
// notification.
func QuietResolveBody(n Notification) string {
	if n.QuietResolve == nil {
		return ""
	}
	q := *n.QuietResolve
	total := max(q.Count, len(q.Items))
	shown := q.Items
	if len(shown) > MaxQuietResolveItems {
		shown = shown[:MaxQuietResolveItems]
	}

	var lines []string
	if reason := cleanQuietOneLine(q.Reason); reason != "" {
		lines = append(lines, "Reason: "+reason)
	}
	for _, it := range shown {
		meta := ""
		switch {
		case it.Env != "" && it.Severity != "":
			meta = fmt.Sprintf(" [%s/%s]", cleanQuietOneLine(it.Env), cleanQuietOneLine(it.Severity))
		case it.Env != "":
			meta = fmt.Sprintf(" [%s]", cleanQuietOneLine(it.Env))
		}
		line := "- " + cleanQuietOneLine(it.Check) + meta
		if q.Reason == "" {
			if r := cleanQuietOneLine(it.Reason); r != "" {
				line += " (" + r + ")"
			}
		}
		lines = append(lines, line)
	}
	if more := total - len(shown); more > 0 {
		lines = append(lines, fmt.Sprintf("+%d more", more))
	}
	return withLink(strings.Join(lines, "\n"), n.Link)
}

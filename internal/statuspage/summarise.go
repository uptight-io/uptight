// Package statuspage holds the pure logic behind public status pages: the
// hourly status of a member check, a service's per-day history and uptime,
// and the public wording of statuses.
package statuspage

import (
	"math"
	"time"

	"github.com/brandonmc21/uptight/internal/agents"
	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/store"
)

// Member is one member check of a service.
type Member struct {
	Check string
	ID    int64
}

// Day is one day of a service's history. Date is 2006-01-02 in UTC; State is
// up, degraded, down or unknown.
type Day struct {
	Date  string `json:"date"`
	State string `json:"state"`
}

// History is a service's per-day states, oldest first, and its uptime over
// the hours anything was known (nil when nothing was).
type History struct {
	Days      []Day
	UptimePct *float64
}

// MemberHour is the status of a check over one hourly bucket. An hour of
// mostly unknown results is unknown, not up.
func MemberHour(b store.Bucket) check.Status {
	switch {
	case b.Total == 0:
		return check.StatusUnknown
	case b.Down*2 >= b.Total:
		return check.StatusDown
	case (b.Down+b.Warning)*2 >= b.Total:
		return check.StatusWarning
	case b.Up > 0:
		return check.StatusUp
	}
	return check.StatusUnknown
}

// stateRank orders service states for "worst of": down > degraded > up >
// unknown.
var stateRank = map[string]int{"unknown": 0, "up": 1, "degraded": 2, "down": 3}

// Summarise computes the history of service over days days starting at day0
// from its members' hourly buckets. For each hour, members with a bucket
// starting at that hour are rolled up with the service's rules; members
// without one are left out, and an hour with none is unknown. A day is its
// worst hour. Uptime counts up and degraded hours as available.
func Summarise(svcs *agents.Services, service string, members []Member, hours map[int64][]store.Bucket, day0 time.Time, days int) History {
	day0 = day0.UTC()
	byHour := make([]map[time.Time]store.Bucket, len(members))
	for i, m := range members {
		idx := make(map[time.Time]store.Bucket, len(hours[m.ID]))
		for _, b := range hours[m.ID] {
			idx[b.Start.UTC()] = b
		}
		byHour[i] = idx
	}

	out := History{Days: make([]Day, 0, max(days, 0))}
	known, available := 0, 0
	statuses := make([]agents.MemberStatus, 0, len(members))
	for d := range max(days, 0) {
		start := day0.Add(time.Duration(d) * 24 * time.Hour)
		worst := "unknown"
		for h := range 24 {
			at := start.Add(time.Duration(h) * time.Hour)
			statuses = statuses[:0]
			for i, m := range members {
				if b, ok := byHour[i][at]; ok {
					statuses = append(statuses, agents.MemberStatus{Check: m.Check, Status: MemberHour(b)})
				}
			}
			state := "unknown"
			if len(statuses) > 0 {
				state = svcs.Rollup(service, statuses).Status
			}
			if state != "unknown" {
				known++
				if state == "up" || state == "degraded" {
					available++
				}
			}
			if stateRank[state] > stateRank[worst] {
				worst = state
			}
		}
		out.Days = append(out.Days, Day{Date: start.Format("2006-01-02"), State: worst})
	}
	if known > 0 {
		pct := math.Round(100*float64(available)/float64(known)*100) / 100
		out.UptimePct = &pct
	}
	return out
}

// Public maps a service status to its public wording.
func Public(status string) string {
	switch status {
	case "up":
		return "operational"
	case "degraded":
		return "degraded"
	case "down":
		return "outage"
	}
	return "unknown"
}

// publicRank orders public statuses for "worst of".
var publicRank = map[string]int{"unknown": 0, "operational": 1, "degraded": 2, "outage": 3}

// Overall is a page's overall status: the worst of its services' public
// statuses (unknown when there are none or all are unknown), raised by an
// active note of level degraded or outage. A note of level info changes
// nothing.
func Overall(public []string, noteLevel string) string {
	out := "unknown"
	for _, p := range public {
		if publicRank[p] > publicRank[out] {
			out = p
		}
	}
	switch noteLevel {
	case "degraded":
		if publicRank[out] < publicRank["degraded"] {
			out = "degraded"
		}
	case "outage":
		out = "outage"
	}
	return out
}

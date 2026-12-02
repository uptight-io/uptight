package forecast

import (
	"strconv"
	"time"
)

// Resources a disk forecast can be about.
const (
	Space  = "space"
	Inodes = "inodes"
)

// Disk is a disk's forecast: space and, when the disk reports them,
// inodes. The headline fields (State, Reason, Resource, CriticalInHours,
// FullInHours, Summary) are those of the series that reaches its critical
// threshold first; without one filling, those of space.
type Disk struct {
	State  State  `json:"state"`
	Reason string `json:"reason,omitempty"`
	// Resource is space or inodes: the series the headline is about.
	Resource        string `json:"resource"`
	CriticalInHours *int   `json:"critical_in_hours"`
	FullInHours     *int   `json:"full_in_hours"`
	// Summary is the headline for people: "full in about 3 days",
	// "inodes full in about 2 weeks", "critical in about 5 days" (100%
	// past the horizon), "not filling", "not filling soon", or "" (no
	// estimate).
	Summary string `json:"summary"`
	Space   Trend  `json:"space"`
	// Inodes is nil for a disk without inode figures.
	Inodes *Trend `json:"inodes"`
	// ComputedAt is when the forecast was made.
	ComputedAt time.Time `json:"computed_at"`
}

// FitDisk forecasts a disk from its space and inode series (inodes nil or
// empty: not reported) against its critical thresholds.
func FitDisk(space, inodes []Point, critPct, inodeCritPct int, now time.Time) Disk {
	d := Disk{Space: Fit(space, critPct, now), ComputedAt: now}
	head, res := d.Space, Space
	if len(inodes) > 0 {
		it := Fit(inodes, inodeCritPct, now)
		d.Inodes = &it
		if it.State == Filling && (head.State != Filling || *it.CriticalInHours < *head.CriticalInHours) {
			head, res = it, Inodes
		}
	}
	d.State, d.Reason, d.Resource = head.State, head.Reason, res
	d.CriticalInHours, d.FullInHours = head.CriticalInHours, head.FullInHours
	d.Summary = summary(head, res)
	return d
}

// summary is the headline text of t, about res.
func summary(t Trend, res string) string {
	prefix := ""
	if res == Inodes {
		prefix = "inodes "
	}
	switch t.State {
	case Filling:
		if t.FullInHours != nil {
			if *t.FullInHours == 0 {
				return prefix + "full"
			}
			return prefix + "full in " + t.FullIn
		}
		return prefix + "critical in " + t.CriticalIn
	case NotFilling:
		if t.Reason == ReasonSlow {
			return "not filling soon"
		}
		return "not filling"
	}
	return ""
}

// WarnWithin reports whether d expects a critical threshold within days
// (and not already reached: a disk at critical is down already), and the
// text a warning gives, such as "critical (95%) in about 3 days". usedPct
// and inodesPct (nil: not reported) are the disk's latest measurement: a
// disk that has dropped DropPct or more below the forecast's last point
// since (a cleanup) gets no warning until the next forecast.
func (d Disk) WarnWithin(days, usedPct int, inodesPct *int) (string, bool) {
	if days <= 0 || d.State != Filling || d.CriticalInHours == nil {
		return "", false
	}
	h := *d.CriticalInHours
	if h <= 0 || h > days*24 {
		return "", false
	}
	t, cur, what := d.Space, usedPct, "critical"
	if d.Resource == Inodes {
		if d.Inodes == nil || inodesPct == nil {
			return "", false
		}
		t, cur, what = *d.Inodes, *inodesPct, "inodes critical"
	}
	if cur <= t.NowPct-DropPct {
		return "", false
	}
	return what + " (" + strconv.Itoa(t.CriticalPct) + "%) in " + t.CriticalIn, true
}

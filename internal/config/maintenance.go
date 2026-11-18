package config

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"sync"
	"time"
)

// MaintenanceTarget selects checks for a maintenance window. Exactly one
// field is set.
type MaintenanceTarget struct {
	Check   string                `yaml:"check,omitempty" json:"check,omitempty"`     // glob on the check name
	Server  string                `yaml:"server,omitempty" json:"server,omitempty"`   // glob on Tags["host"]
	Service string                `yaml:"service,omitempty" json:"service,omitempty"` // service membership
	Tags    map[string]StringList `yaml:"tags,omitempty" json:"tags,omitempty"`       // AND across keys, OR within
}

// TargetProblem is one problem of a maintenance target list. Field is
// "targets", "targets[i]" or "targets[i].check|server|service|tags".
type TargetProblem struct{ Field, Msg string }

// ValidateMaintenanceTargets checks targets as config maintenance windows
// are checked. A nil serviceNames skips the unknown-service check.
func ValidateMaintenanceTargets(targets []MaintenanceTarget, serviceNames map[string]bool) []TargetProblem {
	var out []TargetProblem
	add := func(field, msg string) { out = append(out, TargetProblem{field, msg}) }
	if len(targets) == 0 {
		add("targets", "at least one target is required")
	}
	badGlob := func(g string) bool { _, err := path.Match(g, ""); return errors.Is(err, path.ErrBadPattern) }
	for i, t := range targets {
		field := fmt.Sprintf("targets[%d]", i)
		set := 0
		for _, on := range []bool{t.Check != "", t.Server != "", t.Service != "", len(t.Tags) > 0} {
			if on {
				set++
			}
		}
		if set != 1 {
			add(field, "set exactly one of check, server, service or tags")
			continue
		}
		switch {
		case t.Check != "":
			if badGlob(t.Check) {
				add(field+".check", "invalid glob")
			}
		case t.Server != "":
			if badGlob(t.Server) {
				add(field+".server", "invalid glob")
			}
		case t.Service != "":
			if serviceNames != nil && !serviceNames[t.Service] {
				add(field+".service", fmt.Sprintf("unknown service %q", t.Service))
			}
		default:
			for k, vals := range t.Tags {
				if k == "" || len(vals) == 0 || slices.Contains(vals, "") {
					add(field+".tags", "every key needs at least one non-empty value")
					break
				}
			}
		}
	}
	return out
}

// Repeat is a daily or weekly window schedule.
type Repeat struct {
	Days     StringList `yaml:"days,omitempty"` // mon..sun; empty = every day
	At       string     `yaml:"at"`             // HH:MM, local to Timezone
	Duration Duration   `yaml:"duration"`
	Timezone string     `yaml:"timezone,omitempty"` // IANA; empty = UTC
}

// Maintenance is a window during which matching checks are muted: one-off
// (Start, End) or repeating (Repeat).
type Maintenance struct {
	Name    string              `yaml:"name"`
	Reason  string              `yaml:"reason,omitempty"`
	Targets []MaintenanceTarget `yaml:"targets"`
	Start   *Timestamp          `yaml:"start,omitempty"`
	End     *Timestamp          `yaml:"end,omitempty"`
	Repeat  *Repeat             `yaml:"repeat,omitempty"`
	File    string              `yaml:"-"`
}

// weekdays maps the repeat.days names to time.Weekday.
var weekdays = map[string]time.Weekday{
	"sun": time.Sunday, "mon": time.Monday, "tue": time.Tuesday, "wed": time.Wednesday,
	"thu": time.Thursday, "fri": time.Friday, "sat": time.Saturday,
}

// Matches reports whether any target selects the check name with config c
// and service membership services.
func (m Maintenance) Matches(name string, c Check, services []string) bool {
	for _, t := range m.Targets {
		if t.matches(name, c, services) {
			return true
		}
	}
	return false
}

func (t MaintenanceTarget) matches(name string, c Check, services []string) bool {
	switch {
	case t.Check != "":
		ok, err := path.Match(t.Check, name)
		return err == nil && ok
	case t.Server != "":
		host := c.Tags["host"]
		if host == "" {
			return false
		}
		ok, err := path.Match(t.Server, host)
		return err == nil && ok
	case t.Service != "":
		return slices.Contains(services, t.Service)
	case len(t.Tags) > 0:
		for k, want := range t.Tags {
			v, ok := c.Tags[k]
			if !ok || !slices.Contains(want, v) {
				return false
			}
		}
		return true
	}
	return false
}

// Active reports the occurrence of the window that contains at
// (start <= at < end). Of several active repeat occurrences, the one with
// the latest end wins.
func (m Maintenance) Active(at time.Time) (start, end time.Time, ok bool) {
	if m.Repeat == nil {
		if m.Start == nil || m.End == nil {
			return time.Time{}, time.Time{}, false
		}
		s, e := m.Start.Time, m.End.Time
		if !at.Before(s) && at.Before(e) {
			return s, e, true
		}
		return time.Time{}, time.Time{}, false
	}
	return m.Repeat.Active(at)
}

// Active reports the occurrence of the repeat that contains at
// (start <= at < end). Of several active occurrences, the one with the
// latest end wins. An invalid repeat is never active.
func (rp Repeat) Active(at time.Time) (start, end time.Time, ok bool) {
	r, valid := rp.compile()
	if !valid {
		return time.Time{}, time.Time{}, false
	}
	back := int((r.dur + 24*time.Hour - 1) / (24 * time.Hour))
	y, mo, d := at.In(r.loc).Date()
	for i := back; i >= 0; i-- {
		s, e, on := r.occurrence(y, mo, d-i)
		if !on || at.Before(s) || !at.Before(e) {
			continue
		}
		if !ok || e.After(end) {
			start, end, ok = s, e, true
		}
	}
	return start, end, ok
}

// Next returns the earliest occurrence that starts after after, looking up
// to 8 local days ahead.
func (m Maintenance) Next(after time.Time) (start, end time.Time, ok bool) {
	if m.Repeat == nil {
		if m.Start == nil || m.End == nil || !m.Start.After(after) {
			return time.Time{}, time.Time{}, false
		}
		return m.Start.Time, m.End.Time, true
	}
	return m.Repeat.Next(after)
}

// Next returns the earliest occurrence of the repeat that starts after
// after, looking up to 8 local days ahead. An invalid repeat has none.
func (rp Repeat) Next(after time.Time) (start, end time.Time, ok bool) {
	r, valid := rp.compile()
	if !valid {
		return time.Time{}, time.Time{}, false
	}
	y, mo, d := after.In(r.loc).Date()
	for i := 0; i <= 8; i++ {
		s, e, on := r.occurrence(y, mo, d+i)
		if on && s.After(after) && (!ok || s.Before(start)) {
			start, end, ok = s, e, true
		}
	}
	return start, end, ok
}

// repeat is a parsed Repeat.
type repeat struct {
	days   map[time.Weekday]bool // nil = every day
	hh, mm int
	dur    time.Duration
	loc    *time.Location
}

func (r Repeat) compile() (repeat, bool) {
	hh, mm, ok := parseHHMM(r.At)
	if !ok || r.Duration.Duration <= 0 {
		return repeat{}, false
	}
	loc, err := loadLocation(r.Timezone)
	if err != nil {
		return repeat{}, false
	}
	out := repeat{hh: hh, mm: mm, dur: r.Duration.Duration, loc: loc}
	if len(r.Days) > 0 {
		out.days = map[time.Weekday]bool{}
		for _, d := range r.Days {
			if wd, ok := weekdays[d]; ok {
				out.days[wd] = true
			}
		}
	}
	return out, true
}

// occurrence returns the occurrence on local date (y, mo, d), which
// time.Date normalises, and whether that date is scheduled.
func (r repeat) occurrence(y int, mo time.Month, d int) (start, end time.Time, ok bool) {
	if r.days != nil && !r.days[time.Date(y, mo, d, 0, 0, 0, 0, time.UTC).Weekday()] {
		return time.Time{}, time.Time{}, false
	}
	start = time.Date(y, mo, d, r.hh, r.mm, 0, 0, r.loc)
	return start, start.Add(r.dur), true
}

var hhmmRe = regexp.MustCompile(`^([01]\d|2[0-3]):[0-5]\d$`)

var errLocalZone = errors.New(`time zone "Local" is not allowed`)

// parseHHMM parses a 24h "HH:MM".
func parseHHMM(s string) (hh, mm int, ok bool) {
	if !hhmmRe.MatchString(s) {
		return 0, 0, false
	}
	return int(s[0]-'0')*10 + int(s[1]-'0'), int(s[3]-'0')*10 + int(s[4]-'0'), true
}

var locations sync.Map // time zone name -> *time.Location

// loadLocation loads an IANA time zone ("" = UTC), caching the result. It
// rejects "Local", which differs between nodes.
func loadLocation(name string) (*time.Location, error) {
	if name == "" {
		return time.UTC, nil
	}
	if name == "Local" {
		return nil, errLocalZone
	}
	if l, ok := locations.Load(name); ok {
		return l.(*time.Location), nil
	}
	l, err := time.LoadLocation(name)
	if err != nil {
		return nil, err
	}
	locations.Store(name, l)
	return l, nil
}

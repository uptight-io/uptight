package config

import (
	"fmt"
	"slices"
	"time"
)

// DailyDigest schedules a once-a-day summary of every incident still open at
// down (including storm-held, flapping, muted, silenced, and unacknowledged
// incidents) plus open data source and config errors. Configured in the git
// config directory (one file); absent or enabled: false means off.
type DailyDigest struct {
	Enabled  *bool      `yaml:"enabled,omitempty"`  // default true when key is present
	At       string     `yaml:"at,omitempty"`       // HH:MM (24h) in Timezone
	Timezone string     `yaml:"timezone,omitempty"` // IANA; empty = UTC
	Channels StringList `yaml:"channels,omitempty"`
	File     string     `yaml:"-"`
}

// On reports whether the daily digest is configured and enabled.
func (d *DailyDigest) On() bool {
	return d != nil && (d.Enabled == nil || *d.Enabled)
}

// Location loads the digest's IANA time zone (UTC when empty).
func (d *DailyDigest) Location() (*time.Location, error) {
	if d == nil {
		return time.UTC, nil
	}
	return loadLocation(d.Timezone)
}

// ZoneName returns Timezone, or "UTC" when empty.
func (d *DailyDigest) ZoneName() string {
	if d == nil || d.Timezone == "" {
		return "UTC"
	}
	return d.Timezone
}

func (d *DailyDigest) compile() (hh, mm int, loc *time.Location, ok bool) {
	if !d.On() {
		return 0, 0, nil, false
	}
	hh, mm, ok = parseHHMM(d.At)
	if !ok {
		return 0, 0, nil, false
	}
	loc, err := loadLocation(d.Timezone)
	if err != nil {
		return 0, 0, nil, false
	}
	return hh, mm, loc, true
}

// Next returns the earliest scheduled digest time strictly after after,
// or zero and false when the digest is off or invalid.
func (d *DailyDigest) Next(after time.Time) (time.Time, bool) {
	hh, mm, loc, ok := d.compile()
	if !ok {
		return time.Time{}, false
	}
	y, mo, day := after.In(loc).Date()
	for i := 0; i <= 2; i++ {
		s := time.Date(y, mo, day+i, hh, mm, 0, 0, loc)
		if s.After(after) {
			return s, true
		}
	}
	return time.Time{}, false
}

// DueSlot returns the local calendar date ("YYYY-MM-DD" in the digest's
// timezone) and scheduled timestamp if a digest slot is at or before now
// and within grace (grace <= 0 accepts any elapsed time on today/yesterday).
func (d *DailyDigest) DueSlot(now time.Time, grace time.Duration) (date string, scheduled time.Time, ok bool) {
	hh, mm, loc, ok := d.compile()
	if !ok {
		return "", time.Time{}, false
	}
	y, mo, day := now.In(loc).Date()
	for i := 0; i >= -1; i-- {
		s := time.Date(y, mo, day+i, hh, mm, 0, 0, loc)
		if !now.Before(s) && (grace <= 0 || now.Sub(s) <= grace) {
			return s.In(loc).Format("2006-01-02"), s, true
		}
	}
	return "", time.Time{}, false
}

func cloneDailyDigest(d *DailyDigest) *DailyDigest {
	if d == nil {
		return nil
	}
	out := *d
	if d.Enabled != nil {
		out.Enabled = new(*d.Enabled)
	}
	out.Channels = slices.Clone(d.Channels)
	return &out
}

func (v *validator) validateDailyDigest(d *DailyDigest, channelNames map[string]bool) {
	if d == nil {
		return
	}
	p := func(field, msg string) {
		v.problems = append(v.problems, fmt.Sprintf("daily_digest: %s: %s", field, msg))
	}
	if d.Timezone != "" {
		if _, err := loadLocation(d.Timezone); err != nil {
			p("timezone", fmt.Sprintf("unknown time zone %q", d.Timezone))
		}
	}
	if d.At == "" {
		if d.On() {
			p("at", "at is required (HH:MM, 24h)")
		}
	} else if !hhmmRe.MatchString(d.At) {
		p("at", "must be HH:MM (24h)")
	}
	if len(d.Channels) == 0 {
		if d.On() {
			p("channels", "at least one channel is required")
		}
	} else {
		seen := map[string]bool{}
		for _, ch := range d.Channels {
			switch {
			case seen[ch]:
				p("channels", fmt.Sprintf("duplicate channel %q", ch))
			case !v.opts.SkipRefs && !channelNames[ch]:
				p("channels", fmt.Sprintf("unknown channel %q", ch))
			}
			seen[ch] = true
		}
	}
}

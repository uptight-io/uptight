package config

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// EscalationStep is one step of an escalation chain: after After (measured
// from when the incident first reached the chain's levels) notify every
// entry, a channel name or "oncall:<rotation>".
type EscalationStep struct {
	After  Duration   `yaml:"after"`
	Notify StringList `yaml:"notify"`
}

func (s *EscalationStep) UnmarshalYAML(n *yaml.Node) error {
	if err := checkKeys(n, "after", "notify"); err != nil {
		return err
	}
	type plain EscalationStep
	return n.Decode((*plain)(s))
}

// Escalation is a chain of additional notifications sent while an incident
// stays unacknowledged.
type Escalation struct {
	Name            string           `yaml:"name"`
	Levels          StringList       `yaml:"levels,omitempty"` // warning|down; empty = [down]
	Steps           []EscalationStep `yaml:"steps"`
	RepeatLastEvery Duration         `yaml:"repeat_last_every,omitempty"`
	File            string           `yaml:"-"`
}

func (e *Escalation) UnmarshalYAML(n *yaml.Node) error {
	if err := checkKeys(n, "name", "levels", "steps", "repeat_last_every"); err != nil {
		return err
	}
	type plain Escalation
	return n.Decode((*plain)(e))
}

// EffectiveLevels returns the levels that start the chain: [down] when
// Levels is empty.
func (e Escalation) EffectiveLevels() []string {
	if len(e.Levels) == 0 {
		return []string{"down"}
	}
	return slices.Clone([]string(e.Levels))
}

// LowestLevel is the lowest of the chain's effective levels, "warning" or
// "down": levels are a threshold, so a chain with [warning] also runs while
// the incident is down. Unknown entries are ignored; none left is "down".
func (e Escalation) LowestLevel() string {
	lowest := ""
	for _, l := range e.EffectiveLevels() {
		switch l {
		case "warning":
			return "warning"
		case "down":
			lowest = "down"
		}
	}
	if lowest == "" {
		return "down"
	}
	return lowest
}

// Gap is the wait before step k: after[k] - after[k-1], with after[-1] = 0.
// For k past the last step it is RepeatLastEvery.
func (e Escalation) Gap(k int) time.Duration {
	switch {
	case k >= len(e.Steps):
		return e.RepeatLastEvery.Duration
	case k <= 0:
		if len(e.Steps) == 0 {
			return 0
		}
		return e.Steps[0].After.Duration
	}
	return e.Steps[k].After.Duration - e.Steps[k-1].After.Duration
}

// NotifyTarget is one notify entry: a channel, or "oncall:<rotation>".
type NotifyTarget struct{ Channel, Rotation string }

// OnCallPrefix marks a notify entry that names an on-call rotation.
const OnCallPrefix = "oncall:"

// ParseNotify parses a notify entry: "oncall:x" is {Rotation: "x"}, anything
// else {Channel: s}.
func ParseNotify(s string) NotifyTarget {
	if r, ok := strings.CutPrefix(s, OnCallPrefix); ok {
		return NotifyTarget{Rotation: r}
	}
	return NotifyTarget{Channel: s}
}

// Handoff is when one on-call shift hands over to the next.
type Handoff struct {
	Day string `yaml:"day,omitempty"` // monday..sunday or mon..sun; default monday; ignored for 1d
	At  string `yaml:"at,omitempty"`  // HH:MM local; default 09:00
}

func (h *Handoff) UnmarshalYAML(n *yaml.Node) error {
	if err := checkKeys(n, "day", "at"); err != nil {
		return err
	}
	type plain Handoff
	return n.Decode((*plain)(h))
}

// OnCall is a rotation: its members (channel names) take daily or weekly
// turns, starting with Rotation[0] at Start.
type OnCall struct {
	Name     string     `yaml:"name"`
	Timezone string     `yaml:"timezone,omitempty"` // IANA; default UTC
	Every    string     `yaml:"every,omitempty"`    // 1d|1w; default 1w
	Handoff  Handoff    `yaml:"handoff,omitempty"`
	Start    string     `yaml:"start"` // YYYY-MM-DD, the anchor
	Rotation StringList `yaml:"rotation"`
	File     string     `yaml:"-"`
}

func (r *OnCall) UnmarshalYAML(n *yaml.Node) error {
	if err := checkKeys(n, "name", "timezone", "every", "handoff", "start", "rotation"); err != nil {
		return err
	}
	type plain OnCall
	return n.Decode((*plain)(r))
}

// OnCallOverride is a stored override (store.oncall_overrides).
type OnCallOverride struct {
	ID                int64
	Rotation, Channel string
	StartsAt, EndsAt  time.Time
	Reason, CreatedBy string
	CreatedAt         time.Time
}

// Shift is who is on call over [Start, End). OverrideID is 0 for the
// scheduled member; Index is the rotation index (-1 for an override channel
// that is not a member).
type Shift struct {
	Channel    string
	Start, End time.Time
	Index      int
	OverrideID int64
}

const (
	defaultHandoffDay = "monday"
	defaultHandoffAt  = "09:00"
	startLayout       = "2006-01-02"
)

// handoffDays maps the handoff.day names to time.Weekday.
var handoffDays = map[string]time.Weekday{
	"sunday": time.Sunday, "monday": time.Monday, "tuesday": time.Tuesday, "wednesday": time.Wednesday,
	"thursday": time.Thursday, "friday": time.Friday, "saturday": time.Saturday,
	"sun": time.Sunday, "mon": time.Monday, "tue": time.Tuesday, "wed": time.Wednesday,
	"thu": time.Thursday, "fri": time.Friday, "sat": time.Saturday,
}

// periodDays returns the shift length in days for every ("" = 1w).
func periodDays(every string) (int, bool) {
	switch every {
	case "1d":
		return 1, true
	case "", "1w":
		return 7, true
	}
	return 0, false
}

// Location loads the rotation's time zone (UTC when empty).
func (r OnCall) Location() (*time.Location, error) { return loadLocation(r.Timezone) }

// rotation is a compiled OnCall.
type rotation struct {
	loc            *time.Location
	y              int
	m              time.Month
	d              int // anchor date
	hh, mm, period int
	members        []string
}

func (r OnCall) compile() (rotation, error) {
	loc, err := r.Location()
	if err != nil {
		return rotation{}, fmt.Errorf("oncall %q: %w", r.Name, err)
	}
	p, ok := periodDays(r.Every)
	if !ok {
		return rotation{}, fmt.Errorf("oncall %q: every must be 1d or 1w", r.Name)
	}
	at := r.Handoff.At
	if at == "" {
		at = defaultHandoffAt
	}
	hh, mm, ok := parseHHMM(at)
	if !ok {
		return rotation{}, fmt.Errorf("oncall %q: handoff.at must be HH:MM", r.Name)
	}
	start, err := time.Parse(startLayout, r.Start)
	if err != nil {
		return rotation{}, fmt.Errorf("oncall %q: start must be a date like 2026-11-16", r.Name)
	}
	if len(r.Rotation) == 0 {
		return rotation{}, fmt.Errorf("oncall %q: rotation is empty", r.Name)
	}
	y, m, d := start.Date()
	return rotation{loc: loc, y: y, m: m, d: d, hh: hh, mm: mm, period: p, members: r.Rotation}, nil
}

// boundary is the start of shift k (shift 0 starts at the anchor).
func (c rotation) boundary(k int) time.Time {
	return time.Date(c.y, c.m, c.d+k*c.period, c.hh, c.mm, 0, 0, c.loc)
}

// shiftIndex returns k such that boundary(k) <= at < boundary(k+1).
func (c rotation) shiftIndex(at time.Time) int {
	y, m, d := at.In(c.loc).Date()
	days := int(time.Date(y, m, d, 0, 0, 0, 0, time.UTC).Sub(time.Date(c.y, c.m, c.d, 0, 0, 0, 0, time.UTC)) / (24 * time.Hour))
	k := floorDiv(days, c.period)
	for c.boundary(k).After(at) {
		k--
	}
	for !c.boundary(k + 1).After(at) {
		k++
	}
	return k
}

func (c rotation) shift(k int) Shift {
	i := floorMod(k, len(c.members))
	return Shift{Channel: c.members[i], Start: c.boundary(k), End: c.boundary(k + 1), Index: i}
}

func floorDiv(a, b int) int {
	q := a / b
	if a%b != 0 && (a < 0) != (b < 0) {
		q--
	}
	return q
}

func floorMod(a, b int) int { return a - floorDiv(a, b)*b }

// ShiftAt returns the scheduled shift (no overrides) containing at.
func (r OnCall) ShiftAt(at time.Time) (Shift, error) {
	c, err := r.compile()
	if err != nil {
		return Shift{}, err
	}
	return c.shift(c.shiftIndex(at)), nil
}

// Handoffs returns the scheduled shift boundaries in (from, to].
func (r OnCall) Handoffs(from, to time.Time) ([]time.Time, error) {
	c, err := r.compile()
	if err != nil {
		return nil, err
	}
	var out []time.Time
	for k := c.shiftIndex(from) + 1; ; k++ {
		b := c.boundary(k)
		if b.After(to) {
			return out, nil
		}
		out = append(out, b)
	}
}

// Effective is who is on call at `at` after overrides: among overrides of
// this rotation covering at (StartsAt <= at < EndsAt) whose Channel is in
// channels (nil: no filter), the one with the latest CreatedAt (then the
// highest ID) wins, with OverrideID set. Otherwise the scheduled shift.
// Only Channel, Index and OverrideID are authoritative: Start/End ignore
// other overrides (the sweep uses Channel; "until" comes from Schedule).
func (r OnCall) Effective(overrides []OnCallOverride, channels map[string]bool, at time.Time) (Shift, error) {
	c, err := r.compile()
	if err != nil {
		return Shift{}, err
	}
	return r.effective(c, overrides, channels, at), nil
}

func (r OnCall) effective(c rotation, overrides []OnCallOverride, channels map[string]bool, at time.Time) Shift {
	var best *OnCallOverride
	for i := range overrides {
		o := &overrides[i]
		if !r.applies(o, channels) || at.Before(o.StartsAt) || !at.Before(o.EndsAt) {
			continue
		}
		if best == nil || o.CreatedAt.After(best.CreatedAt) || (o.CreatedAt.Equal(best.CreatedAt) && o.ID > best.ID) {
			best = o
		}
	}
	if best == nil {
		return c.shift(c.shiftIndex(at))
	}
	return Shift{Channel: best.Channel, Start: best.StartsAt, End: best.EndsAt,
		Index: slices.Index(c.members, best.Channel), OverrideID: best.ID}
}

// applies reports whether o is an override of this rotation whose channel
// passes the filter.
func (r OnCall) applies(o *OnCallOverride, channels map[string]bool) bool {
	return o.Rotation == r.Name && (channels == nil || channels[o.Channel])
}

// Schedule cuts [from, to) into consecutive segments at every handoff and
// every override start/end, each segment's Shift from Effective at its
// start; adjacent segments with the same Channel and OverrideID merge.
func (r OnCall) Schedule(overrides []OnCallOverride, channels map[string]bool, from, to time.Time) ([]Shift, error) {
	c, err := r.compile()
	if err != nil {
		return nil, err
	}
	if !from.Before(to) {
		return nil, nil
	}
	cuts := []time.Time{from, to}
	for k := c.shiftIndex(from) + 1; c.boundary(k).Before(to); k++ {
		cuts = append(cuts, c.boundary(k))
	}
	for i := range overrides {
		o := &overrides[i]
		if !r.applies(o, channels) {
			continue
		}
		for _, t := range []time.Time{o.StartsAt, o.EndsAt} {
			if t.After(from) && t.Before(to) {
				cuts = append(cuts, t)
			}
		}
	}
	slices.SortFunc(cuts, func(a, b time.Time) int { return a.Compare(b) })
	cuts = slices.CompactFunc(cuts, func(a, b time.Time) bool { return a.Equal(b) })
	var out []Shift
	for i := 0; i+1 < len(cuts); i++ {
		s := r.effective(c, overrides, channels, cuts[i])
		s.Start, s.End = cuts[i], cuts[i+1]
		if n := len(out); n > 0 && out[n-1].Channel == s.Channel && out[n-1].OverrideID == s.OverrideID {
			out[n-1].End = s.End
			continue
		}
		out = append(out, s)
	}
	return out, nil
}

// validateEscalation checks one escalation. channels and rotations are the
// configured names; reference checks are skipped under SkipRefs.
func (v *validator) validateEscalation(it item, e Escalation, channels, rotations map[string]bool) {
	for i, l := range e.Levels {
		if !slices.Contains(alertLevels, l) {
			hint := ""
			if l == "critical" {
				hint = "; " + criticalLevelHint
			}
			v.problem(it, fmt.Sprintf("levels[%d]", i), fmt.Sprintf("%q is not a level (warning or down%s)", l, hint))
		}
	}
	if len(e.Steps) == 0 {
		v.problem(it, "steps", "at least one step is required")
	}
	for i, s := range e.Steps {
		switch {
		case s.After.Duration < 0:
			v.problem(it, fmt.Sprintf("steps[%d].after", i), "must be >= 0")
		case i > 0 && s.After.Duration <= e.Steps[i-1].After.Duration:
			v.problem(it, fmt.Sprintf("steps[%d].after", i), fmt.Sprintf("must be greater than steps[%d].after", i-1))
		}
		if len(s.Notify) == 0 {
			v.problem(it, fmt.Sprintf("steps[%d].notify", i), "at least one entry is required")
		}
		if v.opts.SkipRefs {
			continue
		}
		for j, entry := range s.Notify {
			field := fmt.Sprintf("steps[%d].notify[%d]", i, j)
			switch t := ParseNotify(entry); {
			case strings.HasPrefix(entry, OnCallPrefix):
				if !rotations[t.Rotation] {
					v.problem(it, field, fmt.Sprintf("unknown on-call rotation %q", t.Rotation))
				}
			case !channels[t.Channel]:
				v.problem(it, field, fmt.Sprintf("unknown channel %q", t.Channel))
			}
		}
	}
	if d := e.RepeatLastEvery.Duration; d != 0 && d < time.Minute {
		v.problem(it, "repeat_last_every", "must be at least 1m")
	}
}

// validateOnCall checks one rotation.
func (v *validator) validateOnCall(it item, r OnCall, channels map[string]bool) {
	if _, err := loadLocation(r.Timezone); err != nil {
		v.problem(it, "timezone", fmt.Sprintf("unknown time zone %q", r.Timezone))
	}
	p, everyOK := periodDays(r.Every)
	if !everyOK {
		v.problem(it, "every", "must be 1d or 1w")
	}
	day := r.Handoff.Day
	if day == "" {
		day = defaultHandoffDay
	}
	wd, dayOK := handoffDays[day]
	if !dayOK && p != 1 {
		v.problem(it, "handoff.day", "must be a weekday such as monday")
	}
	if r.Handoff.At != "" {
		if _, _, ok := parseHHMM(r.Handoff.At); !ok {
			v.problem(it, "handoff.at", "must be HH:MM")
		}
	}
	start, err := time.Parse(startLayout, r.Start)
	if err != nil {
		v.problem(it, "start", "must be a date like 2026-11-16")
	} else if everyOK && p == 7 && dayOK && start.Weekday() != wd {
		v.problem(it, "start", fmt.Sprintf("must be a %s (handoff.day) for every: 1w", strings.ToLower(wd.String())))
	}
	if len(r.Rotation) == 0 {
		v.problem(it, "rotation", "at least one channel is required")
	}
	if !v.opts.SkipRefs {
		for i, ch := range r.Rotation {
			if !channels[ch] {
				v.problem(it, fmt.Sprintf("rotation[%d]", i), fmt.Sprintf("unknown channel %q", ch))
			}
		}
	}
}

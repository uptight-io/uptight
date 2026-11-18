package config

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const escalationExample = `channels:
  - {name: slack-prod, type: slack, webhook_url: https://hooks.example.com/a}
  - {name: email-managers, type: webhook, url: https://hooks.example.com/m}
  - {name: pushover-alice, type: webhook, url: https://hooks.example.com/alice}
  - {name: pushover-bob, type: webhook, url: https://hooks.example.com/bob}
  - {name: pushover-carol, type: webhook, url: https://hooks.example.com/carol}
alert_rules:
  - name: prod
    match: {env: prod}
    channels: [slack-prod]
    escalation: prod-critical
escalations:
  - name: prod-critical
    steps:
      - after: 0m
        notify: [slack-prod, oncall:sre-primary]
      - after: 15m
        notify: [oncall:sre-secondary]
      - after: 30m
        notify: [email-managers]
    repeat_last_every: 30m
oncall:
  - name: sre-primary
    timezone: America/Los_Angeles
    every: 1w
    handoff: {day: monday, at: "10:00"}
    start: 2026-11-16
    rotation: [pushover-alice, pushover-bob, pushover-carol]
  - name: sre-secondary
    timezone: America/Los_Angeles
    handoff: {day: monday, at: "10:00"}
    start: 2026-11-16
    rotation: [pushover-bob, pushover-carol, pushover-alice]
`

func TestLoadEscalationsAndOnCall(t *testing.T) {
	cfg, _, _, err := LoadBytes([]byte(escalationExample), "esc.yaml")
	require.NoError(t, err)
	require.Len(t, cfg.Escalations, 1)
	e := cfg.Escalations[0]
	require.Equal(t, "prod-critical", e.Name)
	require.Equal(t, 15*time.Minute, e.Steps[1].After.Duration)
	require.Equal(t, StringList{"slack-prod", "oncall:sre-primary"}, e.Steps[0].Notify)
	require.Equal(t, 30*time.Minute, e.RepeatLastEvery.Duration)
	require.Equal(t, []string{"down"}, e.EffectiveLevels())
	require.Len(t, cfg.OnCall, 2)
	require.Equal(t, Handoff{Day: "monday", At: "10:00"}, cfg.OnCall[0].Handoff)
	require.Equal(t, "2026-11-16", cfg.OnCall[0].Start)
	require.Equal(t, "prod-critical", cfg.AlertRules[0].Escalation)
	require.Equal(t, "esc.yaml", e.File)
	for _, r := range cfg.OnCall {
		require.Equal(t, "esc.yaml", r.File)
	}
	_, err = Validate(cfg, ValidateOptions{})
	require.NoError(t, err)

	for _, bad := range []string{
		"escalations: [{name: x, stepz: []}]\n",
		"escalations: [{name: x, steps: [{after: 0s, notify: [a], whom: b}]}]\n",
		"oncall: [{name: x, start: 2026-11-16, rotation: [a], shift: 1w}]\n",
		"oncall: [{name: x, start: 2026-11-16, rotation: [a], handoff: {hour: 9}}]\n",
	} {
		_, _, _, err = LoadBytes([]byte(bad), "x.yaml")
		require.Error(t, err, bad)
	}
	_, _, _, err = LoadBytes([]byte("escalations: [{name: x, stepz: []}]\n"), "x.yaml")
	require.ErrorContains(t, err, "stepz")

	dir := writeDir(t, map[string]string{"a.yaml": escalationExample,
		"b.yaml": "escalations: [{name: other, steps: [{after: 0s, notify: [slack-prod]}]}]\noncall: [{name: third, start: 2026-11-16, rotation: [pushover-bob]}]\n"})
	cfg, err = LoadDir(dir)
	require.NoError(t, err)
	require.Len(t, cfg.Escalations, 2)
	require.Equal(t, "b.yaml", cfg.Escalations[1].File)
	require.Len(t, cfg.OnCall, 3)
	require.Equal(t, "b.yaml", cfg.OnCall[2].File)
}

func TestParseNotify(t *testing.T) {
	require.Equal(t, NotifyTarget{Rotation: "sre"}, ParseNotify("oncall:sre"))
	require.Equal(t, NotifyTarget{Channel: "slack"}, ParseNotify("slack"))
	require.Equal(t, NotifyTarget{Rotation: ""}, ParseNotify("oncall:"))
}

func TestEscalationGap(t *testing.T) {
	e := Escalation{Steps: []EscalationStep{
		{After: Duration{0}}, {After: Duration{15 * time.Minute}}, {After: Duration{30 * time.Minute}},
	}, RepeatLastEvery: Duration{20 * time.Minute}}
	require.Equal(t, time.Duration(0), e.Gap(0))
	require.Equal(t, 15*time.Minute, e.Gap(1))
	require.Equal(t, 15*time.Minute, e.Gap(2))
	require.Equal(t, 20*time.Minute, e.Gap(3))
	require.Equal(t, 20*time.Minute, e.Gap(7))
	require.Equal(t, []string{"warning", "down"}, Escalation{Levels: StringList{"warning", "down"}}.EffectiveLevels())
}

// escBase is a valid config: channels a and b, rotation r, escalation e and
// a catch-all rule x using it.
func escBase() *Config {
	return &Config{
		Channels: []Channel{
			{Name: "a", Type: "webhook", URL: "https://x/a", File: "a.yaml"},
			{Name: "b", Type: "webhook", URL: "https://x/b", File: "a.yaml"},
		},
		AlertRules: []AlertRule{{Name: "x", Channels: []string{"a"}, Escalation: "e", File: "a.yaml"}},
		Escalations: []Escalation{{Name: "e", Steps: []EscalationStep{
			{After: Duration{0}, Notify: StringList{"a"}},
			{After: Duration{15 * time.Minute}, Notify: StringList{"oncall:r", "b"}},
		}, File: "a.yaml"}},
		OnCall: []OnCall{{Name: "r", Timezone: "America/Los_Angeles", Every: "1w",
			Handoff: Handoff{Day: "monday", At: "10:00"}, Start: "2026-11-16", Rotation: StringList{"a", "b"}, File: "a.yaml"}},
	}
}

func validateProblems(t *testing.T, cfg *Config, opts ValidateOptions) []string {
	t.Helper()
	_, err := Validate(cfg, opts)
	if err == nil {
		return nil
	}
	var ve *ValidationError
	require.ErrorAs(t, err, &ve)
	return ve.Problems
}

func TestValidateEscalation(t *testing.T) {
	require.Empty(t, validateProblems(t, escBase(), ValidateOptions{}))
	const p = `a.yaml: escalation "e": `
	for _, tc := range []struct {
		name   string
		mutate func(c *Config)
		want   string
		ref    bool
	}{
		{"empty steps", func(c *Config) { c.Escalations[0].Steps = nil }, p + "steps: at least one step is required", false},
		{"negative after", func(c *Config) { c.Escalations[0].Steps[0].After = Duration{-time.Minute} }, p + "steps[0].after: must be >= 0", false},
		{"equal afters", func(c *Config) { c.Escalations[0].Steps[1].After = Duration{0} }, p + "steps[1].after: must be greater than steps[0].after", false},
		{"decreasing afters", func(c *Config) {
			c.Escalations[0].Steps[0].After = Duration{20 * time.Minute}
		}, p + "steps[1].after: must be greater than steps[0].after", false},
		{"empty notify", func(c *Config) { c.Escalations[0].Steps[1].Notify = nil }, p + "steps[1].notify: at least one entry is required", false},
		{"unknown channel", func(c *Config) { c.Escalations[0].Steps[1].Notify[1] = "zz" }, p + `steps[1].notify[1]: unknown channel "zz"`, true},
		{"unknown rotation", func(c *Config) { c.Escalations[0].Steps[1].Notify[0] = "oncall:nope" }, p + `steps[1].notify[0]: unknown on-call rotation "nope"`, true},
		{"bad level", func(c *Config) { c.Escalations[0].Levels = StringList{"fatal"} }, p + `levels[0]: "fatal" is not a level (warning or down)`, false},
		{"short repeat", func(c *Config) { c.Escalations[0].RepeatLastEvery = Duration{30 * time.Second} }, p + "repeat_last_every: must be at least 1m", false},
		{"duplicate name", func(c *Config) {
			c.Escalations = append(c.Escalations, Escalation{Name: "e", Steps: []EscalationStep{{Notify: StringList{"a"}}}, File: "b.yaml"})
		}, `b.yaml: escalation "e": name: duplicate name (also in a.yaml)`, false},
		{"unknown escalation", func(c *Config) { c.AlertRules[0].Escalation = "nope" }, `a.yaml: rule "x": escalation: unknown escalation "nope"`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := escBase()
			tc.mutate(c)
			require.Equal(t, []string{tc.want}, validateProblems(t, c, ValidateOptions{}))
			c = escBase()
			tc.mutate(c)
			got := validateProblems(t, c, ValidateOptions{SkipRefs: true})
			if tc.ref {
				require.Empty(t, got)
			} else {
				require.Equal(t, []string{tc.want}, got)
			}
		})
	}
	c := escBase()
	c.Escalations[0].Levels = StringList{"warning", "down"}
	c.Escalations[0].RepeatLastEvery = Duration{time.Minute}
	require.Empty(t, validateProblems(t, c, ValidateOptions{}))
}

func TestEscalationLevelCriticalHint(t *testing.T) {
	c := escBase()
	c.Escalations[0].Levels = StringList{"critical"}
	want := `a.yaml: escalation "e": levels[0]: "critical" is not a level (warning or down; ` +
		`disk, cpu, memory and io checks show their down level as critical, so use down)`
	require.Equal(t, []string{want}, validateProblems(t, c, ValidateOptions{}))
}

func TestValidateOnCall(t *testing.T) {
	const p = `a.yaml: oncall "r": `
	for _, tc := range []struct {
		name   string
		mutate func(r *OnCall)
		want   string
		ref    bool
	}{
		{"timezone", func(r *OnCall) { r.Timezone = "Mars/Base" }, p + `timezone: unknown time zone "Mars/Base"`, false},
		{"local timezone", func(r *OnCall) { r.Timezone = "Local" }, p + `timezone: unknown time zone "Local"`, false},
		{"every", func(r *OnCall) { r.Every = "2w" }, p + "every: must be 1d or 1w", false},
		{"day", func(r *OnCall) { r.Handoff.Day = "funday" }, p + "handoff.day: must be a weekday such as monday", false},
		{"at", func(r *OnCall) { r.Handoff.At = "25:00" }, p + "handoff.at: must be HH:MM", false},
		{"start format", func(r *OnCall) { r.Start = "16/11/2026" }, p + "start: must be a date like 2026-11-16", false},
		{"start missing", func(r *OnCall) { r.Start = "" }, p + "start: must be a date like 2026-11-16", false},
		{"start not handoff day", func(r *OnCall) { r.Start = "2026-11-18" }, p + "start: must be a monday (handoff.day) for every: 1w", false},
		{"start not short handoff day", func(r *OnCall) { r.Handoff.Day = "tue" }, p + "start: must be a tuesday (handoff.day) for every: 1w", false},
		{"empty rotation", func(r *OnCall) { r.Rotation = nil }, p + "rotation: at least one channel is required", false},
		{"unknown member", func(r *OnCall) { r.Rotation = StringList{"a", "nope"} }, p + `rotation[1]: unknown channel "nope"`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := escBase()
			tc.mutate(&c.OnCall[0])
			require.Equal(t, []string{tc.want}, validateProblems(t, c, ValidateOptions{}))
			c = escBase()
			tc.mutate(&c.OnCall[0])
			got := validateProblems(t, c, ValidateOptions{SkipRefs: true})
			if tc.ref {
				require.Empty(t, got)
			} else {
				require.Equal(t, []string{tc.want}, got)
			}
		})
	}
	c := escBase()
	c.OnCall = append(c.OnCall, OnCall{Name: "r", Start: "2026-11-16", Rotation: StringList{"a"}, File: "b.yaml"})
	require.Equal(t, []string{`b.yaml: oncall "r": name: duplicate name (also in a.yaml)`}, validateProblems(t, c, ValidateOptions{}))

	// every: 1d ignores handoff.day, so any start date is fine.
	c = escBase()
	c.OnCall[0].Every, c.OnCall[0].Handoff.Day, c.OnCall[0].Start = "1d", "funday", "2026-11-18"
	require.Empty(t, validateProblems(t, c, ValidateOptions{}))

	// Defaults: UTC, 1w, monday 09:00; 2026-11-16 is a Monday.
	c = escBase()
	c.OnCall[0] = OnCall{Name: "r", Start: "2026-11-16", Rotation: StringList{"a"}, File: "a.yaml"}
	require.Empty(t, validateProblems(t, c, ValidateOptions{}))
}

func requireShift(t *testing.T, s Shift, channel string, index int, start, end time.Time) {
	t.Helper()
	require.Equal(t, channel, s.Channel)
	require.Equal(t, index, s.Index)
	require.True(t, start.Equal(s.Start), "start %s, want %s", s.Start, start)
	require.True(t, end.Equal(s.End), "end %s, want %s", s.End, end)
}

func TestOnCallShiftAtWeekly(t *testing.T) {
	la := mustLoc(t, "America/Los_Angeles")
	r := OnCall{Name: "sre", Timezone: "America/Los_Angeles", Every: "1w", Handoff: Handoff{Day: "monday", At: "10:00"},
		Start: "2026-11-16", Rotation: StringList{"alice", "bob", "carol"}}
	at := func(y int, m time.Month, d, hh, mm int) time.Time { return time.Date(y, m, d, hh, mm, 0, 0, la) }

	s, err := r.ShiftAt(at(2026, 11, 16, 10, 0))
	require.NoError(t, err)
	requireShift(t, s, "alice", 0, at(2026, 11, 16, 10, 0), at(2026, 11, 23, 10, 0))
	require.Equal(t, int64(0), s.OverrideID)

	s, err = r.ShiftAt(at(2026, 11, 16, 9, 59))
	require.NoError(t, err)
	requireShift(t, s, "carol", 2, at(2026, 11, 9, 10, 0), at(2026, 11, 16, 10, 0))

	s, err = r.ShiftAt(at(2026, 11, 30, 10, 0))
	require.NoError(t, err)
	require.Equal(t, "carol", s.Channel)

	s, err = r.ShiftAt(at(2026, 12, 7, 10, 0))
	require.NoError(t, err)
	require.Equal(t, "alice", s.Channel)

	s, err = r.ShiftAt(at(2027, 3, 15, 9, 59))
	require.NoError(t, err)
	requireShift(t, s, s.Channel, s.Index, at(2027, 3, 8, 10, 0), at(2027, 3, 15, 10, 0))
	require.Equal(t, 167*time.Hour, s.End.Sub(s.Start))
	name, _ := s.Start.Zone()
	require.Equal(t, "PST", name)
	name, _ = s.End.Zone()
	require.Equal(t, "PDT", name)

	s, err = r.ShiftAt(at(2027, 3, 15, 10, 0))
	require.NoError(t, err)
	requireShift(t, s, s.Channel, s.Index, at(2027, 3, 15, 10, 0), at(2027, 3, 22, 10, 0))
	require.Equal(t, 168*time.Hour, s.End.Sub(s.Start))

	// Far in the past and future the rotation stays periodic.
	for k := -200; k <= 200; k += 7 {
		s, err = r.ShiftAt(at(2026, 11, 16+7*k, 10, 0))
		require.NoError(t, err)
		require.Equal(t, r.Rotation[((k%3)+3)%3], s.Channel, k)
	}

	_, err = OnCall{Name: "x", Timezone: "Mars/Base", Start: "2026-11-16", Rotation: StringList{"a"}}.ShiftAt(time.Now())
	require.Error(t, err)
	_, err = OnCall{Name: "x", Start: "2026-11-16"}.ShiftAt(time.Now())
	require.Error(t, err)
}

func TestOnCallShiftAtDailyDST(t *testing.T) {
	la := mustLoc(t, "America/Los_Angeles")
	r := OnCall{Name: "d", Timezone: "America/Los_Angeles", Every: "1d", Handoff: Handoff{At: "09:00"},
		Start: "2027-03-13", Rotation: StringList{"a", "b"}}
	s, err := r.ShiftAt(time.Date(2027, 3, 13, 12, 0, 0, 0, la))
	require.NoError(t, err)
	requireShift(t, s, "a", 0, time.Date(2027, 3, 13, 9, 0, 0, 0, la), time.Date(2027, 3, 14, 9, 0, 0, 0, la))
	require.Equal(t, 23*time.Hour, s.End.Sub(s.Start))

	s, err = r.ShiftAt(time.Date(2027, 3, 14, 9, 0, 0, 0, la))
	require.NoError(t, err)
	require.Equal(t, "b", s.Channel)
	require.Equal(t, 1, s.Index)
}

func TestOnCallStartAnchor(t *testing.T) {
	u := func(m time.Month, d, hh int) time.Time { return time.Date(2026, m, d, hh, 0, 0, 0, time.UTC) }
	r := OnCall{Name: "w", Handoff: Handoff{Day: "monday", At: "10:00"}, Start: "2026-11-16", Rotation: StringList{"m0", "m1"}}
	s, err := r.ShiftAt(u(11, 16, 10))
	require.NoError(t, err)
	requireShift(t, s, "m0", 0, u(11, 16, 10), u(11, 23, 10))
	s, err = r.ShiftAt(u(11, 23, 10))
	require.NoError(t, err)
	requireShift(t, s, "m1", 1, u(11, 23, 10), u(11, 30, 10))

	r = OnCall{Name: "d", Every: "1d", Handoff: Handoff{At: "10:00"}, Start: "2026-11-18", Rotation: StringList{"m0", "m1"}}
	s, err = r.ShiftAt(u(11, 18, 12))
	require.NoError(t, err)
	requireShift(t, s, "m0", 0, u(11, 18, 10), u(11, 19, 10))
}

func TestOnCallHandoffs(t *testing.T) {
	la := mustLoc(t, "America/Los_Angeles")
	r := OnCall{Name: "sre", Timezone: "America/Los_Angeles", Every: "1w", Handoff: Handoff{Day: "monday", At: "10:00"},
		Start: "2026-11-16", Rotation: StringList{"alice", "bob", "carol"}}
	from := time.Date(2026, 11, 16, 18, 0, 0, 0, time.UTC)
	hs, err := r.Handoffs(from, from.Add(28*24*time.Hour))
	require.NoError(t, err)
	require.Len(t, hs, 4)
	for i, h := range hs {
		l := h.In(la)
		require.Equal(t, time.Monday, l.Weekday())
		require.Equal(t, 10, l.Hour())
		require.Equal(t, 0, l.Minute())
		require.True(t, h.Equal(time.Date(2026, 11, 23+7*i, 10, 0, 0, 0, la)))
	}
	// (from, to]: a boundary at to is included, one at from is not.
	b := time.Date(2026, 11, 23, 10, 0, 0, 0, la)
	hs, err = r.Handoffs(b, b.Add(7*24*time.Hour))
	require.NoError(t, err)
	require.Len(t, hs, 1)
	require.True(t, hs[0].Equal(time.Date(2026, 11, 30, 10, 0, 0, 0, la)))
	hs, err = r.Handoffs(b, b)
	require.NoError(t, err)
	require.Empty(t, hs)
}

func overrideFixture() (OnCall, []OnCallOverride, map[string]bool) {
	u := func(d, hh int) time.Time { return time.Date(2026, 11, d, hh, 0, 0, 0, time.UTC) }
	r := OnCall{Name: "r", Handoff: Handoff{Day: "monday", At: "09:00"}, Start: "2026-11-16", Rotation: StringList{"a", "b"}}
	ovs := []OnCallOverride{
		{ID: 1, Rotation: "r", Channel: "c", StartsAt: u(17, 0), EndsAt: u(19, 0), CreatedAt: u(10, 0)},
		{ID: 2, Rotation: "r", Channel: "d", StartsAt: u(18, 0), EndsAt: u(18, 12), CreatedAt: u(11, 0)},
		{ID: 3, Rotation: "r", Channel: "gone", StartsAt: u(20, 0), EndsAt: u(21, 0), CreatedAt: u(11, 0)},
		{ID: 4, Rotation: "other", Channel: "c", StartsAt: u(16, 0), EndsAt: u(30, 0), CreatedAt: u(12, 0)},
	}
	return r, ovs, map[string]bool{"a": true, "b": true, "c": true, "d": true}
}

func TestOnCallEffectiveOverrides(t *testing.T) {
	r, ovs, chans := overrideFixture()
	u := func(d, hh int) time.Time { return time.Date(2026, 11, d, hh, 0, 0, 0, time.UTC) }
	for _, tc := range []struct {
		at       time.Time
		channel  string
		override int64
		index    int
	}{
		{u(17, 6), "c", 1, -1},
		{u(18, 6), "d", 2, -1},
		{u(18, 13), "c", 1, -1},
		{u(20, 6), "a", 0, 0},
		{u(16, 8), "b", 0, 1},
		{u(19, 0), "a", 0, 0}, // o1 ends exclusive
	} {
		s, err := r.Effective(ovs, chans, tc.at)
		require.NoError(t, err)
		require.Equal(t, tc.channel, s.Channel, tc.at)
		require.Equal(t, tc.override, s.OverrideID, tc.at)
		require.Equal(t, tc.index, s.Index, tc.at)
	}
	// nil channels: no filter, so o3's channel wins.
	s, err := r.Effective(ovs, nil, u(20, 6))
	require.NoError(t, err)
	require.Equal(t, "gone", s.Channel)
	// Equal created_at: the higher ID wins.
	tie := append(ovs, OnCallOverride{ID: 9, Rotation: "r", Channel: "b", StartsAt: u(18, 0), EndsAt: u(18, 12), CreatedAt: u(11, 0)})
	s, err = r.Effective(tie, chans, u(18, 6))
	require.NoError(t, err)
	require.Equal(t, "b", s.Channel)
	require.Equal(t, int64(9), s.OverrideID)
	require.Equal(t, 1, s.Index)
}

func TestOnCallSchedule(t *testing.T) {
	r, ovs, chans := overrideFixture()
	u := func(d, hh int) time.Time { return time.Date(2026, 11, d, hh, 0, 0, 0, time.UTC) }
	got, err := r.Schedule(ovs, chans, u(16, 9), u(30, 9))
	require.NoError(t, err)
	want := []Shift{
		{Channel: "a", Start: u(16, 9), End: u(17, 0), Index: 0},
		{Channel: "c", Start: u(17, 0), End: u(18, 0), Index: -1, OverrideID: 1},
		{Channel: "d", Start: u(18, 0), End: u(18, 12), Index: -1, OverrideID: 2},
		{Channel: "c", Start: u(18, 12), End: u(19, 0), Index: -1, OverrideID: 1},
		{Channel: "a", Start: u(19, 0), End: u(23, 9), Index: 0},
		{Channel: "b", Start: u(23, 9), End: u(30, 9), Index: 1},
	}
	require.Len(t, got, len(want))
	for i := range want {
		require.Equal(t, want[i].Channel, got[i].Channel, i)
		require.Equal(t, want[i].OverrideID, got[i].OverrideID, i)
		require.Equal(t, want[i].Index, got[i].Index, i)
		require.True(t, want[i].Start.Equal(got[i].Start), "%d start %s", i, got[i].Start)
		require.True(t, want[i].End.Equal(got[i].End), "%d end %s", i, got[i].End)
	}

	// A window starting mid-shift begins at from.
	got, err = r.Schedule(ovs, chans, u(24, 0), u(25, 0))
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, "b", got[0].Channel)
	require.True(t, got[0].Start.Equal(u(24, 0)) && got[0].End.Equal(u(25, 0)))

	got, err = r.Schedule(ovs, chans, u(25, 0), u(25, 0))
	require.NoError(t, err)
	require.Empty(t, got)
}

func TestEscalationLowestLevel(t *testing.T) {
	for _, tc := range []struct {
		levels StringList
		want   string
	}{
		{nil, "down"}, {StringList{"down"}, "down"}, {StringList{"warning"}, "warning"},
		{StringList{"down", "warning"}, "warning"}, {StringList{"bogus"}, "down"},
	} {
		require.Equal(t, tc.want, Escalation{Levels: tc.levels}.LowestLevel(), tc.levels)
	}
}

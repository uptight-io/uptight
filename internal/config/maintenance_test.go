package config

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func utc(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

func ts(s string) *Timestamp { return &Timestamp{utc(s)} }

func mustLoc(t *testing.T, name string) *time.Location {
	l, err := time.LoadLocation(name)
	require.NoError(t, err)
	return l
}

func requireActive(t *testing.T, m Maintenance, at, wantStart, wantEnd string) {
	t.Helper()
	s, e, ok := m.Active(utc(at))
	require.True(t, ok, "Active(%s)", at)
	require.True(t, s.Equal(utc(wantStart)), "start %s, want %s", s.UTC(), wantStart)
	require.True(t, e.Equal(utc(wantEnd)), "end %s, want %s", e.UTC(), wantEnd)
}

func requireInactive(t *testing.T, m Maintenance, at string) {
	t.Helper()
	s, e, ok := m.Active(utc(at))
	require.False(t, ok, "Active(%s) = %s..%s", at, s.UTC(), e.UTC())
}

func requireNext(t *testing.T, m Maintenance, after, wantStart string) (time.Time, time.Time) {
	t.Helper()
	s, e, ok := m.Next(utc(after))
	require.True(t, ok, "Next(%s)", after)
	require.True(t, s.Equal(utc(wantStart)), "Next(%s) start %s, want %s", after, s.UTC(), wantStart)
	return s, e
}

func TestMaintenanceOneOff(t *testing.T) {
	m := Maintenance{Name: "w", Start: ts("2026-11-20T02:00:00Z"), End: ts("2026-11-20T04:00:00Z")}
	requireInactive(t, m, "2026-11-20T01:59:00Z")
	requireActive(t, m, "2026-11-20T02:00:00Z", "2026-11-20T02:00:00Z", "2026-11-20T04:00:00Z")
	requireInactive(t, m, "2026-11-20T04:00:00Z")
	_, e := requireNext(t, m, "2026-11-20T01:00:00Z", "2026-11-20T02:00:00Z")
	require.True(t, e.Equal(utc("2026-11-20T04:00:00Z")))
	_, _, ok := m.Next(utc("2026-11-20T02:00:00Z"))
	require.False(t, ok)
}

func TestMaintenanceWeeklyCrossesMidnight(t *testing.T) {
	m := Maintenance{Name: "w", Repeat: &Repeat{Days: StringList{"sun"}, At: "23:00", Duration: Duration{2 * time.Hour}}}
	// 2026-11-15 is a Sunday.
	requireActive(t, m, "2026-11-16T00:30:00Z", "2026-11-15T23:00:00Z", "2026-11-16T01:00:00Z")
	requireInactive(t, m, "2026-11-16T01:00:00Z")
	requireInactive(t, m, "2026-11-16T23:30:00Z") // Monday is not listed
}

func TestMaintenanceDaily(t *testing.T) {
	m := Maintenance{Name: "w", Repeat: &Repeat{At: "02:00", Duration: Duration{time.Hour}}}
	_, e := requireNext(t, m, "2026-11-10T03:00:00Z", "2026-11-11T02:00:00Z")
	require.True(t, e.Equal(utc("2026-11-11T03:00:00Z")))
	requireActive(t, m, "2026-11-10T02:30:00Z", "2026-11-10T02:00:00Z", "2026-11-10T03:00:00Z")
}

func TestMaintenanceDSTLondonSpringForward(t *testing.T) {
	m := Maintenance{Name: "w", Repeat: &Repeat{Days: StringList{"sun"}, At: "03:00",
		Duration: Duration{2 * time.Hour}, Timezone: "Europe/London"}}
	// BST starts on 2026-03-29: 03:00 local is 02:00Z.
	requireNext(t, m, "2026-03-28T12:00:00Z", "2026-03-29T02:00:00Z")
	requireActive(t, m, "2026-03-29T03:59:00Z", "2026-03-29T02:00:00Z", "2026-03-29T04:00:00Z")
	// A week earlier, still GMT: 03:00 local is 03:00Z.
	requireNext(t, m, "2026-03-21T12:00:00Z", "2026-03-22T03:00:00Z")
}

func TestMaintenanceDSTLondonGap(t *testing.T) {
	lon := mustLoc(t, "Europe/London")
	m := Maintenance{Name: "w", Repeat: &Repeat{At: "01:30", Duration: Duration{time.Hour}, Timezone: "Europe/London"}}
	// 01:30 does not exist in London on 2026-03-29.
	s, _, ok := m.Next(utc("2026-03-28T12:00:00Z"))
	require.True(t, ok)
	y, mo, d := s.In(lon).Date()
	require.Equal(t, []int{2026, 3, 29}, []int{y, int(mo), d})
	require.False(t, s.Before(utc("2026-03-29T00:30:00Z")), s.UTC())
	require.False(t, s.After(utc("2026-03-29T02:00:00Z")), s.UTC())
	// Exactly one occurrence that day: the next one is on 2026-03-30.
	s2, _, ok := m.Next(s)
	require.True(t, ok)
	require.True(t, s2.Equal(utc("2026-03-30T00:30:00Z")), s2.UTC())
}

func TestMaintenanceDSTLosAngelesFallBack(t *testing.T) {
	m := Maintenance{Name: "w", Repeat: &Repeat{At: "01:30", Duration: Duration{2 * time.Hour},
		Timezone: "America/Los_Angeles"}}
	// 01:30 happens twice in Los Angeles on 2026-11-01 (PDT, then PST).
	s, _, ok := m.Next(utc("2026-10-31T12:00:00Z"))
	require.True(t, ok)
	require.True(t, s.Equal(utc("2026-11-01T08:30:00Z")) || s.Equal(utc("2026-11-01T09:30:00Z")), s.UTC())
	// One occurrence that day: the next one is 01:30 PST on 2026-11-02.
	requireNext(t, m, s.Format(time.RFC3339), "2026-11-02T09:30:00Z")
}

func TestMaintenanceDurationIsAbsoluteAcrossDST(t *testing.T) {
	m := Maintenance{Name: "w", Repeat: &Repeat{At: "00:30", Duration: Duration{3 * time.Hour}, Timezone: "Europe/London"}}
	// 00:30 GMT on 2026-03-29, three real hours later is 03:30Z (04:30 BST).
	requireActive(t, m, "2026-03-29T03:15:00Z", "2026-03-29T00:30:00Z", "2026-03-29T03:30:00Z")
	requireInactive(t, m, "2026-03-29T03:31:00Z")
}

func TestMaintenanceLongestOccurrenceWins(t *testing.T) {
	// A 30h daily window overlaps the next day's: at 2026-11-11T03:00Z both the
	// 11-10 occurrence (ends 11-11T08:00Z) and the 11-11 one (ends 11-12T08:00Z)
	// are active, and the later end wins.
	m := Maintenance{Name: "w", Repeat: &Repeat{At: "02:00", Duration: Duration{30 * time.Hour}}}
	requireActive(t, m, "2026-11-11T03:00:00Z", "2026-11-11T02:00:00Z", "2026-11-12T08:00:00Z")
	requireActive(t, m, "2026-11-11T01:00:00Z", "2026-11-10T02:00:00Z", "2026-11-11T08:00:00Z")
}

func TestMaintenanceMatches(t *testing.T) {
	byCheck := Maintenance{Targets: []MaintenanceTarget{{Check: "pg-*"}}}
	require.True(t, byCheck.Matches("pg-main", Check{}, nil))
	require.False(t, byCheck.Matches("api", Check{}, nil))

	byServer := Maintenance{Targets: []MaintenanceTarget{{Server: "db-0?"}}}
	require.True(t, byServer.Matches("x", Check{Tags: map[string]string{"host": "db-01"}}, nil))
	require.False(t, byServer.Matches("x", Check{}, nil))
	require.False(t, byServer.Matches("x", Check{Tags: map[string]string{"host": "web-01"}}, nil))

	bySvc := Maintenance{Targets: []MaintenanceTarget{{Service: "billing"}}}
	require.True(t, bySvc.Matches("x", Check{}, []string{"api", "billing"}))
	require.False(t, bySvc.Matches("x", Check{}, []string{"api"}))

	byTags := Maintenance{Targets: []MaintenanceTarget{{Tags: map[string]StringList{"dc": {"east"}, "role": {"db", "cache"}}}}}
	require.True(t, byTags.Matches("x", Check{Tags: map[string]string{"dc": "east", "role": "cache"}}, nil))
	require.False(t, byTags.Matches("x", Check{Tags: map[string]string{"dc": "east"}}, nil))
	require.False(t, byTags.Matches("x", Check{Tags: map[string]string{"dc": "west", "role": "db"}}, nil))

	either := Maintenance{Targets: []MaintenanceTarget{{Check: "pg-*"}, {Service: "billing"}}}
	require.True(t, either.Matches("api", Check{}, []string{"billing"}))
	require.False(t, either.Matches("api", Check{}, nil))
}

func TestTimestampYAML(t *testing.T) {
	doc := "maintenance:\n  - name: w\n    targets: [{check: x}]\n    start: 2026-11-20T02:00:00+01:00\n    end: 2026-11-20T03:00:00Z\n"
	cfg, _, _, err := LoadBytes([]byte(doc), "m.yaml")
	require.NoError(t, err)
	require.Len(t, cfg.Maintenance, 1)
	m := cfg.Maintenance[0]
	require.Equal(t, "m.yaml", m.File)
	require.True(t, m.Start.Equal(utc("2026-11-20T01:00:00Z")), m.Start.UTC())
	v, err := m.Start.MarshalYAML()
	require.NoError(t, err)
	require.Equal(t, "2026-11-20T01:00:00Z", v)
	b, err := ObjectYAML(m)
	require.NoError(t, err)
	require.Contains(t, string(b), "2026-11-20T01:00:00Z")
	require.NotContains(t, string(b), "+01:00")

	_, _, _, err = LoadBytes([]byte("maintenance:\n  - name: w\n    start: tomorrow\n"), "m.yaml")
	require.ErrorContains(t, err, "RFC 3339")
	require.ErrorContains(t, err, "line 3: timestamp must be RFC 3339, like 2026-11-20T02:00:00Z")

	_, _, _, err = LoadBytes([]byte("maintenance:\n  - name: w\n    start: [1]\n"), "m.yaml")
	require.ErrorContains(t, err, "RFC 3339")

	_, _, _, err = LoadBytes([]byte("maintenance:\n  - name: w\n    repeat: {at: \"02:00\", duration: 1h, nope: 1}\n"), "m.yaml")
	require.ErrorContains(t, err, "field nope not found")
}

func TestRepeatActiveNext(t *testing.T) {
	r := Repeat{Days: StringList{"tue"}, At: "14:00", Duration: Duration{2 * time.Hour}}
	s, e, ok := r.Active(utc("2026-11-10T15:00:00Z"))
	require.True(t, ok)
	require.True(t, s.Equal(utc("2026-11-10T14:00:00Z")), s)
	require.True(t, e.Equal(utc("2026-11-10T16:00:00Z")), e)

	_, _, ok = r.Active(utc("2026-11-10T16:00:00Z"))
	require.False(t, ok, "the end is exclusive")
	_, _, ok = r.Active(utc("2026-11-10T17:00:00Z"))
	require.False(t, ok)
	s, e, ok = r.Next(utc("2026-11-10T17:00:00Z"))
	require.True(t, ok)
	require.True(t, s.Equal(utc("2026-11-17T14:00:00Z")), s)
	require.True(t, e.Equal(utc("2026-11-17T16:00:00Z")), e)

	ny := Repeat{Days: StringList{"tue"}, At: "09:00", Duration: Duration{2 * time.Hour}, Timezone: "America/New_York"}
	s, _, ok = ny.Active(utc("2026-11-10T15:00:00Z"))
	require.True(t, ok)
	require.True(t, s.Equal(utc("2026-11-10T14:00:00Z")), s)

	_, _, ok = Repeat{At: "25:00", Duration: Duration{time.Hour}}.Active(utc("2026-11-10T15:00:00Z"))
	require.False(t, ok, "an invalid repeat is never active")
	_, _, ok = Repeat{At: "25:00", Duration: Duration{time.Hour}}.Next(utc("2026-11-10T15:00:00Z"))
	require.False(t, ok)
}

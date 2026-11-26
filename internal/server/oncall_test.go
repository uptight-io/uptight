package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/edition"
	"uptight.io/uptight/internal/edition/editiontest"
)

// oncallStart is the Monday on or before now-28d, so a weekly rotation
// anchored there passes the handoff-day validation and is past its start.
func oncallStart() string {
	d := time.Now().UTC().AddDate(0, 0, -28)
	for d.Weekday() != time.Monday {
		d = d.AddDate(0, 0, -1)
	}
	return d.Format("2006-01-02")
}

// oncallYAML is channels a, b and c (unless withoutC) and the weekly
// rotation primary [a, b] in tz ("" for the UTC default).
func oncallYAML(tz string, withoutC bool) string {
	var b strings.Builder
	b.WriteString("channels:\n")
	for _, ch := range []string{"a", "b", "c"} {
		if ch == "c" && withoutC {
			continue
		}
		fmt.Fprintf(&b, "  - name: %s\n    type: webhook\n    url: http://127.0.0.1:1/%s\n", ch, ch)
	}
	b.WriteString("oncall:\n  - name: primary\n")
	if tz != "" {
		fmt.Fprintf(&b, "    timezone: %s\n", tz)
	}
	fmt.Fprintf(&b, "    start: %s\n    rotation: [a, b]\n", oncallStart())
	return b.String()
}

func newOnCallEnv(t *testing.T, tz string) *cfgEnv {
	t.Helper()
	return newConfigEnvYAML(t, func(string) string { return oncallYAML(tz, false) })
}

// primary is the rotation of oncallYAML.
func primary(tz string) config.OnCall {
	return config.OnCall{Name: "primary", Timezone: tz, Start: oncallStart(), Rotation: config.StringList{"a", "b"}}
}

// onCall GETs /api/v1/oncall.
func (e *cfgEnv) onCall(t *testing.T) []OnCallView {
	t.Helper()
	code, body := e.do(t, http.MethodGet, "/api/v1/oncall", "")
	require.Equal(t, http.StatusOK, code, body)
	var l struct {
		Items []OnCallView `json:"items"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &l), body)
	require.NotNil(t, l.Items, body)
	return l.Items
}

// postOverride POSTs an override of rotation as alice.
func (e *cfgEnv) postOverride(t *testing.T, rotation string, body map[string]string) (int, string) {
	t.Helper()
	return e.do(t, http.MethodPost, "/api/v1/oncall/"+rotation+"/overrides", string(mustJSON(t, body)))
}

func rfc(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func TestOnCallAPI(t *testing.T) {
	e := newOnCallEnv(t, "")
	items := e.onCall(t)
	now := time.Now()
	require.Len(t, items, 1)
	v := items[0]
	require.Equal(t, "primary", v.Name)
	require.Equal(t, "UTC", v.Timezone)
	require.Equal(t, "1w", v.Every)
	require.Equal(t, HandoffView{Day: "monday", At: "09:00"}, v.Handoff)
	require.Equal(t, []string{"a", "b"}, v.Rotation)
	require.Equal(t, "config.yaml", v.File)
	require.Empty(t, v.Overrides)
	require.NotNil(t, v.Overrides)

	sh, err := primary("").ShiftAt(now)
	require.NoError(t, err)
	require.Equal(t, sh.Channel, v.Current.Channel)
	require.Zero(t, v.Current.OverrideID)
	require.True(t, strings.HasSuffix(v.Current.StartLocal, " UTC"), v.Current.StartLocal)
	require.True(t, strings.HasSuffix(v.Current.EndLocal, " UTC"), v.Current.EndLocal)

	require.NotEmpty(t, v.Shifts)
	require.Equal(t, v.Current, v.Shifts[0])
	require.WithinDuration(t, now, v.Shifts[0].Start, 5*time.Second)
	for i := 1; i < len(v.Shifts); i++ {
		require.True(t, v.Shifts[i].Start.Equal(v.Shifts[i-1].End), "no gaps at %d", i)
		require.NotEqual(t, v.Shifts[i].Channel, v.Shifts[i-1].Channel, "weekly members alternate")
	}
	last := v.Shifts[len(v.Shifts)-1]
	require.WithinDuration(t, v.Shifts[0].Start.Add(28*24*time.Hour), last.End, time.Second)
	require.GreaterOrEqual(t, len(v.Shifts), 4)
}

func TestOnCallOverrideCreateDelete(t *testing.T) {
	editiontest.With(t, edition.Escalations)
	e := newOnCallEnv(t, "")
	ctx := context.Background()
	now := time.Now()
	scheduled := func() string {
		sh, err := primary("").ShiftAt(time.Now())
		require.NoError(t, err)
		return sh.Channel
	}

	code, body := e.postOverride(t, "primary", map[string]string{"channel": "c",
		"starts_at": rfc(now.Add(-time.Minute)), "ends_at": rfc(now.Add(time.Hour)), "reason": "swap"})
	require.Equal(t, http.StatusCreated, code, body)
	var o OverrideView
	require.NoError(t, json.Unmarshal([]byte(body), &o), body)
	require.NotZero(t, o.ID)
	require.Equal(t, "c", o.Channel)
	require.Equal(t, "swap", o.Reason)
	require.Equal(t, "alice", o.CreatedBy)
	require.True(t, o.Active)
	require.False(t, o.Stale)

	v := e.onCall(t)[0]
	require.Equal(t, "c", v.Current.Channel)
	require.Equal(t, o.ID, v.Current.OverrideID)
	require.True(t, v.Current.End.Equal(o.EndsAt), "until the override ends")
	require.Len(t, v.Overrides, 1)
	require.Equal(t, o.ID, v.Overrides[0].ID)
	rows := auditRows(t, e.st, "oncall.override.create")
	require.Len(t, rows, 1)
	require.Equal(t, "primary", rows[0].Target)
	require.Equal(t, "oncall", rows[0].TargetKind)
	require.Equal(t, "alice", rows[0].Actor)

	del := fmt.Sprintf("/api/v1/oncall/primary/overrides/%d", o.ID)
	code, body = e.do(t, http.MethodDelete, del, "")
	require.Equal(t, http.StatusNoContent, code, body)
	v = e.onCall(t)[0]
	require.Equal(t, scheduled(), v.Current.Channel)
	require.Zero(t, v.Current.OverrideID)
	require.Empty(t, v.Overrides)
	require.Len(t, auditRows(t, e.st, "oncall.override.delete"), 1)

	code, body = e.do(t, http.MethodDelete, del, "")
	require.Equal(t, http.StatusNotFound, code, body)
	require.JSONEq(t, `{"error":"override not found"}`, body)
	code, body = e.do(t, http.MethodDelete, "/api/v1/oncall/primary/overrides/x", "")
	require.Equal(t, http.StatusBadRequest, code, body)
	require.JSONEq(t, `{"error":"invalid id"}`, body)
	code, body = e.do(t, http.MethodDelete, "/api/v1/oncall/nope/overrides/1", "")
	require.Equal(t, http.StatusNotFound, code, body)
	require.JSONEq(t, `{"error":"unknown rotation"}`, body)

	// An upcoming override: current ends when it starts (or at an earlier
	// handoff), not at the weekly handoff.
	now = time.Now()
	starts := now.Add(time.Hour).Truncate(time.Second)
	code, body = e.postOverride(t, "primary", map[string]string{"channel": "c",
		"starts_at": rfc(starts), "ends_at": rfc(now.Add(2 * time.Hour))})
	require.Equal(t, http.StatusCreated, code, body)
	require.NoError(t, json.Unmarshal([]byte(body), &o), body)
	require.False(t, o.Active)
	v = e.onCall(t)[0]
	sh, err := primary("").ShiftAt(time.Now())
	require.NoError(t, err)
	require.Equal(t, sh.Channel, v.Current.Channel)
	want := starts
	if sh.End.Before(want) {
		want = sh.End
	}
	require.True(t, v.Current.End.Equal(want), "current ends %s, want %s", v.Current.End, want)
	require.Len(t, v.Overrides, 1)

	stored, err := e.st.OnCallOverrides(ctx, time.Now())
	require.NoError(t, err)
	require.Len(t, stored, 1)
	require.True(t, stored[0].StartsAt.Equal(starts))
}

func TestOnCallOverrideValidation(t *testing.T) {
	editiontest.With(t, edition.Escalations)
	e := newOnCallEnv(t, "")
	now := time.Now()
	ok := map[string]string{"channel": "c", "starts_at": rfc(now), "ends_at": rfc(now.Add(time.Hour))}
	with := func(kv ...string) map[string]string {
		m := map[string]string{}
		for k, v := range ok {
			m[k] = v
		}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	for _, c := range []struct {
		body map[string]string
		want string
	}{
		{with("channel", "x"), `channel: unknown channel "x"`},
		{with("channel", ""), `channel: unknown channel ""`},
		{with("starts_at", "tomorrow"), "starts_at: invalid time"},
		{with("starts_at", ""), "starts_at: invalid time"},
		{with("ends_at", "2026-13-01T10:00"), "ends_at: invalid time"},
		{with("ends_at", rfc(now.Add(-time.Minute))), "ends_at must be after starts_at"},
		{with("ends_at", rfc(now)), "ends_at must be after starts_at"},
		{with("starts_at", rfc(now.Add(-2*time.Hour)), "ends_at", rfc(now.Add(-time.Hour))), "ends_at must be in the future"},
		{with("ends_at", rfc(now.Add(91*24*time.Hour))), "an override may span at most 90 days"},
		{with("reason", strings.Repeat("r", 501)), "reason: at most 500 bytes"},
	} {
		code, body := e.postOverride(t, "primary", c.body)
		require.Equal(t, http.StatusBadRequest, code, "%v: %s", c.body, body)
		require.JSONEq(t, `{"error":`+string(mustJSON(t, c.want))+`}`, body, c.want)
	}
	code, body := e.postOverride(t, "nope", ok)
	require.Equal(t, http.StatusNotFound, code, body)
	require.JSONEq(t, `{"error":"unknown rotation"}`, body)
	code, body = e.do(t, http.MethodPost, "/api/v1/oncall/primary/overrides", "{")
	require.Equal(t, http.StatusBadRequest, code, body)

	// The limits themselves pass: 90 days, 500 bytes, a member channel.
	code, body = e.postOverride(t, "primary", with("channel", "a",
		"ends_at", rfc(now.Add(90*24*time.Hour)), "reason", strings.Repeat("r", 500)))
	require.Equal(t, http.StatusCreated, code, body)
	require.Empty(t, auditRows(t, e.st, "oncall.override.delete"))
	require.Len(t, auditRows(t, e.st, "oncall.override.create"), 1, "rejected requests are not audited")
}

func TestOnCallOverrideLocalTime(t *testing.T) {
	editiontest.With(t, edition.Escalations)
	const tz = "America/Los_Angeles"
	e := newOnCallEnv(t, tz)
	la, err := time.LoadLocation(tz)
	require.NoError(t, err)
	for _, months := range []int{1, 4, 7} { // either side of a DST change
		d := time.Now().In(la).AddDate(0, months, 0)
		next := d.AddDate(0, 0, 1)
		code, body := e.postOverride(t, "primary", map[string]string{"channel": "c",
			"starts_at": d.Format("2006-01-02") + "T10:00", "ends_at": next.Format("2006-01-02") + "T10:00"})
		require.Equal(t, http.StatusCreated, code, body)
		var o OverrideView
		require.NoError(t, json.Unmarshal([]byte(body), &o), body)
		require.True(t, o.StartsAt.Equal(time.Date(d.Year(), d.Month(), d.Day(), 10, 0, 0, 0, la)), "%s", o.StartsAt)
		require.True(t, o.EndsAt.Equal(time.Date(next.Year(), next.Month(), next.Day(), 10, 0, 0, 0, la)), "%s", o.EndsAt)
	}
	v := e.onCall(t)[0]
	require.Equal(t, tz, v.Timezone)
	require.Regexp(t, ` P[DS]T$`, v.Current.StartLocal)
	require.Len(t, v.Overrides, 3)
	for i := 1; i < len(v.Overrides); i++ {
		require.True(t, v.Overrides[i].StartsAt.After(v.Overrides[i-1].StartsAt), "sorted by start")
	}
}

func TestOnCallStaleOverride(t *testing.T) {
	editiontest.With(t, edition.Escalations)
	e := newOnCallEnv(t, "")
	now := time.Now()
	code, body := e.postOverride(t, "primary", map[string]string{"channel": "c",
		"starts_at": rfc(now.Add(-time.Minute)), "ends_at": rfc(now.Add(time.Hour))})
	require.Equal(t, http.StatusCreated, code, body)
	require.Equal(t, "c", e.onCall(t)[0].Current.Channel)

	writeConfig(t, e.dir, oncallYAML("", true))
	res := e.s.Reload(context.Background(), true)
	require.True(t, res.Applied, res.Problems)
	v := e.onCall(t)[0]
	require.Len(t, v.Overrides, 1)
	require.True(t, v.Overrides[0].Stale)
	sh, err := primary("").ShiftAt(time.Now())
	require.NoError(t, err)
	require.Equal(t, sh.Channel, v.Current.Channel)
	require.Zero(t, v.Current.OverrideID)

	code, body = e.postOverride(t, "primary", map[string]string{"channel": "c",
		"starts_at": rfc(now), "ends_at": rfc(now.Add(time.Hour))})
	require.Equal(t, http.StatusBadRequest, code, body)
	require.JSONEq(t, `{"error":"channel: unknown channel \"c\""}`, body)
}

func TestOnCallAndEscalationsEmpty(t *testing.T) {
	e := newConfigEnv(t)
	require.Empty(t, e.onCall(t))
	code, body := e.do(t, http.MethodGet, "/api/v1/escalations", "")
	require.Equal(t, http.StatusOK, code, body)
	require.JSONEq(t, `{"items":[],"next_cursor":null}`, body)
}

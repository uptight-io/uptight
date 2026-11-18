package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/alert"
	"github.com/brandonmc21/uptight/internal/config"
)

// rfc3339 is t in UTC at second precision, as a maintenance start or end.
func rfc3339(t time.Time) string { return t.UTC().Truncate(time.Second).Format(time.RFC3339) }

// oneOffSpec is a one-off maintenance window named name on check from start
// to end.
func oneOffSpec(name, check string, start, end time.Time) string {
	return fmt.Sprintf("name: %s\nreason: patching\ntargets:\n  - check: %s\nstart: %s\nend: %s\n",
		name, check, rfc3339(start), rfc3339(end))
}

// createWindow POSTs a maintenance spec as alice and expects 201.
func createWindow(t *testing.T, base, spec string) ConfigObjectView {
	t.Helper()
	code, body := admin(t, http.MethodPost, base+"/api/v1/config/maintenance", specBody(t, spec),
		"X-Forwarded-User", "alice")
	require.Equal(t, http.StatusCreated, code, body)
	return view(t, body)
}

// getJSON GETs path from base and decodes the 200 answer into v.
func getJSON(t *testing.T, base, path string, v any) {
	t.Helper()
	code, body := admin(t, http.MethodGet, base+path, "")
	require.Equal(t, http.StatusOK, code, body)
	require.NoError(t, json.Unmarshal([]byte(body), v), body)
}

func TestMaintenanceHoldsAndReleasesAtEnd(t *testing.T) {
	m := newMuteEnv(t, catchAll, nil)
	now := time.Now()
	end := now.Add(5 * time.Second).Truncate(time.Second)
	createWindow(t, m.url, oneOffSpec("w1", "site", now.Add(-time.Minute), end))
	m.tg.code.Store(http.StatusInternalServerError)
	require.Eventually(t, func() bool { ev, ok := heldEvent(t, m.st, "site"); return ok && ev == "opened" },
		waitFor, tick)
	// Several sweep ticks pass inside the window: the hold is not released.
	time.Sleep(settle)
	require.True(t, time.Now().Before(end), "the hold was checked inside the window")
	ev, open := heldEvent(t, m.st, "site")
	require.True(t, open)
	require.Equal(t, "opened", ev, "still held inside the window")
	require.Empty(t, outboxEvents(t, m.st, "site", alert.EventOpened), "a maintained open is held")

	opened := func() int { return len(outboxEvents(t, m.st, "site", alert.EventOpened)) }
	time.Sleep(time.Until(end))
	require.Eventually(t, func() bool { return opened() >= 1 }, 2*m.s.SweepInterval+500*time.Millisecond, 10*time.Millisecond,
		"released within 2 sweep ticks of the end")
	time.Sleep(settle)
	require.Equal(t, 1, opened())
	ev, open = heldEvent(t, m.st, "site")
	require.True(t, open)
	require.Empty(t, ev)
}

func TestMaintenanceRecoveredInsideWindowSendsNothing(t *testing.T) {
	m := newMuteEnv(t, catchAll, nil)
	now := time.Now()
	createWindow(t, m.url, oneOffSpec("w1", "site", now.Add(-time.Minute), now.Add(time.Hour)))
	m.tg.code.Store(http.StatusInternalServerError)
	require.Eventually(t, func() bool { ev, ok := heldEvent(t, m.st, "site"); return ok && ev == "opened" },
		waitFor, tick)
	m.tg.code.Store(http.StatusOK)
	require.Eventually(t, func() bool { _, open := heldEvent(t, m.st, "site"); return !open }, waitFor, tick)

	time.Sleep(settle)
	var n int
	require.NoError(t, m.st.Pool().QueryRow(t.Context(),
		`SELECT count(*) FROM outbox WHERE payload->>'check' = 'site'`).Scan(&n))
	require.Zero(t, n, "no outbox row for site")
	require.Zero(t, m.rc.count("site", alert.EventOpened))
	require.Zero(t, m.rc.count("site", alert.EventResolved))
}

func TestMaintenanceSkipsReminders(t *testing.T) {
	m := newMuteEnv(t, reminderRule, func(s *Server) { s.ReminderInterval = 100 * time.Millisecond })
	reminders := func() int { return len(outboxEvents(t, m.st, "site", alert.EventReminder)) }
	m.tg.code.Store(http.StatusInternalServerError)
	require.Eventually(t, func() bool { return m.rc.count("site", alert.EventOpened) == 1 }, waitFor, tick)
	require.Eventually(t, func() bool { return reminders() >= 1 }, waitFor, tick)
	require.False(t, m.s.skipReminder("site"))

	now := time.Now()
	createWindow(t, m.url, oneOffSpec("w1", "site", now.Add(-time.Minute), now.Add(time.Hour)))
	require.True(t, m.s.skipReminder("site"))
	// One reminder may already be inside EnqueueReminders' transaction.
	time.Sleep(settle)
	n := reminders()
	time.Sleep(2500 * time.Millisecond)
	require.Equal(t, n, reminders(), "no reminder during maintenance")
}

func TestMaintenanceMutedFlagEverywhere(t *testing.T) {
	m := newMuteEnv(t, catchAll, nil)
	m.tg.code.Store(http.StatusInternalServerError)
	require.Eventually(t, func() bool { _, ok := heldEvent(t, m.st, "site"); return ok }, waitFor, tick)

	var sum SummaryView
	getJSON(t, m.url, "/api/v1/summary", &sum)
	require.Zero(t, sum.Muted)

	now := time.Now()
	end := now.Add(time.Hour).Truncate(time.Second)
	createWindow(t, m.url, oneOffSpec("w1", "site", now.Add(-time.Minute), end))

	var d CheckDetail
	getJSON(t, m.url, "/api/v1/checks/site", &d)
	require.True(t, d.Check.Muted)
	require.Equal(t, []MaintenanceRef{{Name: "w1", Source: "config", Reason: "patching", EndsAt: end.UTC()}},
		normaliseRefs(d.Maintenance))
	require.Empty(t, d.Mutes)

	var dash DashboardView
	getJSON(t, m.url, "/api/v1/dashboard", &dash)
	found := false
	for _, g := range dash.Groups {
		for _, r := range g.Rows {
			if r.Name == "site" {
				found = true
				require.True(t, r.Muted, "dashboard row")
			}
		}
	}
	require.True(t, found, "site is on the dashboard")

	var incs listResponse[IncidentView]
	getJSON(t, m.url, "/api/v1/incidents?state=open", &incs)
	require.Len(t, incs.Items, 1)
	require.Equal(t, "site", incs.Items[0].Check)
	require.True(t, incs.Items[0].Muted, "open incident")

	getJSON(t, m.url, "/api/v1/summary", &sum)
	require.Equal(t, 1, sum.Muted)

	// A check no window matches is not muted and has an empty list.
	var other CheckDetail
	getJSON(t, m.url, "/api/v1/checks/uptight-config", &other)
	require.False(t, other.Check.Muted)
	require.NotNil(t, other.Maintenance)
	require.Empty(t, other.Maintenance)
}

// normaliseRefs puts every EndsAt in UTC, so refs compare with require.Equal.
func normaliseRefs(refs []MaintenanceRef) []MaintenanceRef {
	for i := range refs {
		refs[i].EndsAt = refs[i].EndsAt.UTC()
	}
	return refs
}

func TestMaintenanceServerTargetUsesHost(t *testing.T) {
	now := time.Now()
	window := func(server string) config.Maintenance {
		return config.Maintenance{Name: "w", Targets: []config.MaintenanceTarget{{Server: server}},
			Start: &config.Timestamp{Time: now.Add(-time.Minute)}, End: &config.Timestamp{Time: now.Add(time.Hour)}}
	}
	c := config.Check{Type: "disk", Tags: map[string]string{"host": "db-01", "agent": "a1"}}
	rt := &Runtime{Maintenance: []config.Maintenance{window("db-0?")}}
	require.Len(t, activeMaintenance(rt, "db-01:disk", c, nil, now), 1)
	rt = &Runtime{Maintenance: []config.Maintenance{window("a1")}}
	require.Empty(t, activeMaintenance(rt, "db-01:disk", c, nil, now))
	require.Empty(t, activeMaintenance(nil, "db-01:disk", c, nil, now), "a nil runtime has no windows")

	s := &Server{}
	require.False(t, s.muted("db-01:disk", c, nil, now), "no runtime, no mutes")
	s.rt.Store(&Runtime{Maintenance: []config.Maintenance{window("a1"), window("db-0?")}})
	require.True(t, s.muted("db-01:disk", c, nil, now))
	require.False(t, s.muted("db-01:disk", c, nil, now.Add(2*time.Hour)), "after the window")
}

func TestMaintenanceAPI(t *testing.T) {
	now := time.Now()
	gitEnd := now.Add(time.Hour).Truncate(time.Second)
	e := newConfigEnvYAML(t, func(tgURL string) string {
		return configYAML([]string{checkYAML("site", tgURL)}, "http://127.0.0.1:1", catchAll) +
			"maintenance:\n  - name: w-git\n    reason: db upgrade\n    targets:\n      - check: site\n" +
			"    start: " + rfc3339(now.Add(-time.Hour)) + "\n    end: " + rfc3339(gitEnd) + "\n"
	})
	v := createWindow(t, e.url, "name: w-ui\ntargets:\n  - server: web-*\nrepeat:\n  days: [sun]\n  at: \"02:00\"\n  duration: 2h\n")
	require.Equal(t, "weekly Sun 02:00 UTC for 2h · 1 target", v.Summary)

	var list listResponse[MaintenanceView]
	code, body := e.do(t, http.MethodGet, "/api/v1/maintenance", "")
	require.Equal(t, http.StatusOK, code, body)
	require.Contains(t, body, `"next_cursor":null`)
	require.NoError(t, json.Unmarshal([]byte(body), &list))
	require.Len(t, list.Items, 2)

	g := list.Items[0]
	require.Equal(t, "w-git", g.Name)
	require.Equal(t, "config", g.Source)
	require.Equal(t, "git", g.Owner)
	require.Equal(t, "config.yaml", g.File)
	require.Equal(t, "db upgrade", g.Reason)
	require.True(t, g.Active)
	require.NotNil(t, g.CurrentEnd)
	require.True(t, gitEnd.Equal(*g.CurrentEnd))
	require.Nil(t, g.NextStart, "a one-off window that has started has no next occurrence")
	require.Nil(t, g.NextEnd)
	require.Contains(t, g.Summary, "once ")

	u := list.Items[1]
	require.Equal(t, "w-ui", u.Name)
	require.Equal(t, "config", u.Source)
	require.Equal(t, "ui", u.Owner)
	require.Equal(t, config.UIFile, u.File)
	require.NotNil(t, u.NextStart)
	require.NotNil(t, u.NextEnd)
	require.Equal(t, time.Sunday, u.NextStart.UTC().Weekday())
	require.Equal(t, 2*time.Hour, u.NextEnd.Sub(*u.NextStart))
	require.True(t, u.NextStart.After(now))
	require.Equal(t, u.Active, u.CurrentEnd != nil)
	require.Equal(t, "weekly Sun 02:00 UTC for 2h · 1 target", u.Summary)
}

func TestMaintenanceSummary(t *testing.T) {
	ts := func(s string) *config.Timestamp {
		v, err := time.Parse(time.RFC3339, s)
		require.NoError(t, err)
		return &config.Timestamp{Time: v}
	}
	targets := func(n int) []config.MaintenanceTarget {
		out := make([]config.MaintenanceTarget, n)
		for i := range out {
			out[i] = config.MaintenanceTarget{Check: fmt.Sprint("c", i)}
		}
		return out
	}
	twoH := config.Duration{Duration: 2 * time.Hour}
	for _, tc := range []struct {
		m    config.Maintenance
		want string
	}{
		{config.Maintenance{Targets: targets(1), Start: ts("2026-11-20T02:00:00Z"), End: ts("2026-11-20T04:00:00Z")},
			"once 2026-11-20 02:00 → 2026-11-20 04:00 UTC · 1 target"},
		{config.Maintenance{Targets: targets(1), Start: ts("2026-11-20T03:00:00+01:00"), End: ts("2026-11-20T05:00:00+01:00")},
			"once 2026-11-20 02:00 → 2026-11-20 04:00 UTC · 1 target"},
		{config.Maintenance{Targets: targets(2), Repeat: &config.Repeat{At: "02:00", Duration: twoH}},
			"daily 02:00 UTC for 2h · 2 targets"},
		{config.Maintenance{Targets: targets(3), Repeat: &config.Repeat{Days: config.StringList{"sun", "wed"},
			At: "02:00", Duration: twoH, Timezone: "Europe/London"}},
			"weekly Sun,Wed 02:00 Europe/London for 2h · 3 targets"},
	} {
		require.Equal(t, tc.want, maintenanceSummary(tc.m))
		require.Equal(t, tc.want, objectSummary("maintenance", tc.m))
	}
}

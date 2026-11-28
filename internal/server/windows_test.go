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

	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/authz"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/edition"
	"uptight.io/uptight/internal/edition/editiontest"
	"uptight.io/uptight/internal/store"
)

const windowsPath = "/api/v1/maintenance/windows"

// fclWindow is a 30m window over service shop.
const fclWindow = `{"targets":[{"service":"shop"}],"duration":"30m","reason":"Deploy shop #482"}`

// decodeWindow decodes a WindowView.
func decodeWindow(t *testing.T, body string) WindowView {
	t.Helper()
	var v WindowView
	require.NoError(t, json.Unmarshal([]byte(body), &v), body)
	return v
}

// windowURL is the URL of window id under base.
func windowURL(base string, id int64) string { return fmt.Sprintf("%s%s/%d", base, windowsPath, id) }

// openWindowAs POSTs body with send and expects 201.
func openWindowAs(t *testing.T, send func(t *testing.T, method, url, body string, headers ...string) (int, string),
	base, body string, headers ...string) WindowView {
	t.Helper()
	code, resp := send(t, http.MethodPost, base+windowsPath, body, headers...)
	require.Equal(t, http.StatusCreated, code, resp)
	return decodeWindow(t, resp)
}

// getWindow GETs window id with the jenkins token.
func getWindow(t *testing.T, base string, id int64) (WindowView, string) {
	t.Helper()
	code, body := jenkins(t, http.MethodGet, windowURL(base, id), "")
	require.Equal(t, http.StatusOK, code, body)
	return decodeWindow(t, body), body
}

// endWindowAs DELETEs window id with send and expects 200.
func endWindowAs(t *testing.T, send func(t *testing.T, method, url, body string, headers ...string) (int, string),
	base string, id int64) (WindowView, string) {
	t.Helper()
	code, body := send(t, http.MethodDelete, windowURL(base, id), "")
	require.Equal(t, http.StatusOK, code, body)
	return decodeWindow(t, body), body
}

// maint is the maintenance notifications rc received in phase.
func (rc *receiver) maint(phase string) []alert.Notification {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	var out []alert.Notification
	for _, n := range rc.got {
		if n.Event == alert.EventMaintenance && n.Maintenance != nil && n.Maintenance.Phase == phase {
			out = append(out, n)
		}
	}
	return out
}

// windowRow is one maintenance outbox row.
type windowRow struct {
	Channel string
	N       alert.Notification
}

// windowOutbox is every maintenance outbox row in id order.
func windowOutbox(t *testing.T, st *store.Store) []windowRow {
	t.Helper()
	rows, err := st.Pool().Query(context.Background(),
		`SELECT channel, payload FROM outbox WHERE event = 'maintenance' ORDER BY id`)
	require.NoError(t, err)
	defer rows.Close()
	var out []windowRow
	for rows.Next() {
		var r windowRow
		var p []byte
		require.NoError(t, rows.Scan(&r.Channel, &p))
		require.NoError(t, json.Unmarshal(p, &r.N))
		out = append(out, r)
	}
	require.NoError(t, rows.Err())
	return out
}

// phaseRows is the rows of rs in phase.
func phaseRows(rs []windowRow, phase string) []windowRow {
	var out []windowRow
	for _, r := range rs {
		if r.N.Maintenance != nil && r.N.Maintenance.Phase == phase {
			out = append(out, r)
		}
	}
	return out
}

// holdSite fails site and waits until its incident is open and held.
func (e *windowEnv) holdSite(t *testing.T) {
	t.Helper()
	e.tg.code.Store(http.StatusInternalServerError)
	require.Eventually(t, func() bool { ev, ok := heldEvent(t, e.st, "site"); return ok && ev == "opened" },
		waitFor, tick)
}

func TestWindowSetMatching(t *testing.T) {
	now := time.Now()
	win := func(tg config.MaintenanceTarget) store.MaintenanceWindow {
		return store.MaintenanceWindow{ID: 1, Targets: []config.MaintenanceTarget{tg},
			StartsAt: now.Add(-time.Minute), EndsAt: now.Add(time.Hour)}
	}
	ended := win(config.MaintenanceTarget{Check: "a"})
	ended.EndedAt = new(now.Add(-time.Second))
	tags := win(config.MaintenanceTarget{Tags: map[string]config.StringList{"env": {"prod", "stg"}, "role": {"web"}}})
	plain := config.Check{}
	for _, tc := range []struct {
		name     string
		w        store.MaintenanceWindow
		check    string
		c        config.Check
		services []string
		at       time.Time
		want     bool
	}{
		{"check glob", win(config.MaintenanceTarget{Check: "web-*"}), "web-1", plain, nil, now, true},
		{"check other", win(config.MaintenanceTarget{Check: "web-*"}), "db-1", plain, nil, now, false},
		{"server on host tag", win(config.MaintenanceTarget{Server: "app-*"}), "x",
			config.Check{Tags: map[string]string{"host": "app-1"}}, nil, now, true},
		{"server not on agent tag", win(config.MaintenanceTarget{Server: "app-*"}), "x",
			config.Check{Tags: map[string]string{"agent": "app-1"}}, nil, now, false},
		{"server covers heartbeat", win(config.MaintenanceTarget{Server: "db-0?"}), "db-01:agent",
			config.Check{Type: "agent", Tags: map[string]string{"host": "db-01"}}, nil, now, true},
		{"service member", win(config.MaintenanceTarget{Service: "shop"}), "x", plain, []string{"shop"}, now, true},
		{"service non-member", win(config.MaintenanceTarget{Service: "shop"}), "x", plain, []string{"b"}, now, false},
		{"tags all keys", tags, "x", config.Check{Tags: map[string]string{"env": "prod", "role": "web"}}, nil, now, true},
		{"tags or within key", tags, "x", config.Check{Tags: map[string]string{"env": "stg", "role": "web"}}, nil, now, true},
		{"tags missing key", tags, "x", config.Check{Tags: map[string]string{"env": "prod"}}, nil, now, false},
		{"ended", ended, "a", plain, nil, now, false},
		{"at ends_at", win(config.MaintenanceTarget{Check: "a"}), "a", plain, nil, now.Add(time.Hour), false},
		{"not started", win(config.MaintenanceTarget{Check: "a"}), "a", plain, nil, now.Add(-2 * time.Minute), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ws := NewWindowSet([]store.MaintenanceWindow{tc.w})
			require.Equal(t, tc.want, len(ws.Matching(tc.check, tc.c, tc.services, tc.at)) == 1)
		})
	}
	var nilSet *WindowSet
	require.Empty(t, nilSet.Matching("a", plain, nil, now))
}

func TestMaintenanceTokenScope(t *testing.T) {
	e := newWindowEnv(t, windowOpts{})
	mux := e.s.apiMux()
	for _, r := range adminAPIRoutes {
		if r.path == "/mcp" {
			code, body := jenkins(t, r.method, e.url+r.path, "")
			require.Equal(t, http.StatusUnauthorized, code, "%s %s: %s", r.method, r.path, body)
			continue
		}
		req, err := http.NewRequest(r.method, e.url+r.path, nil)
		require.NoError(t, err)
		_, pat := mux.Handler(req)
		code, body := jenkins(t, r.method, e.url+r.path, "")
		if pat == "" {
			// Not served by this edition: the mux's 404, after authentication.
			require.Equal(t, http.StatusNotFound, code, "%s %s: %s", r.method, r.path, body)
			continue
		}
		perm, ok := authz.Required(pat)
		require.True(t, ok, pat)
		if authz.MaintenanceTokenPerms().Has(perm) {
			require.NotContains(t, []int{http.StatusUnauthorized, http.StatusForbidden}, code,
				"%s %s: %s", r.method, r.path, body)
			continue
		}
		require.Equal(t, http.StatusForbidden, code, "%s %s: %s", r.method, r.path, body)
		require.JSONEq(t, fmt.Sprintf(`{"error":"forbidden","needs_permission":%q}`, perm), body, r.path)
	}

	code, body := bearer(t, strings.Repeat("x", 40), http.MethodGet, e.url+"/api/v1/maintenance", "")
	require.Equal(t, http.StatusUnauthorized, code, body)
	require.JSONEq(t, `{"error":"unauthorized","reason":"no_credentials"}`, body)
	code, body = bearer(t, testMCPToken, http.MethodPost, e.url+windowsPath, fclWindow)
	require.Equal(t, http.StatusUnauthorized, code, body)

	// The api_token works on the window routes too; jenkins cannot change
	// alice's window.
	alice := openWindowAs(t, admin, e.url, fclWindow, "X-Forwarded-User", "alice")
	code, body = jenkins(t, http.MethodPatch, windowURL(e.url, alice.ID), `{"duration":"2h"}`)
	require.Equal(t, http.StatusForbidden, code, body)
	want := fmt.Sprintf(`{"error":"maintenance window #%d was opened by alice"}`, alice.ID)
	require.JSONEq(t, want, body)
	code, body = jenkins(t, http.MethodDelete, windowURL(e.url, alice.ID), "")
	require.Equal(t, http.StatusForbidden, code, body)
	require.JSONEq(t, want, body)
	got, _ := getWindow(t, e.url, alice.ID)
	require.True(t, got.Active)
	require.Nil(t, got.EndedAt)
	require.True(t, alice.EndsAt.Equal(got.EndsAt))
	require.Empty(t, auditRows(t, e.st, "maintenance.window.extend"))
	require.Empty(t, auditRows(t, e.st, "maintenance.window.end"))

	own := openWindowAs(t, jenkins, e.url, fclWindow)
	code, body = jenkins(t, http.MethodPatch, windowURL(e.url, own.ID), `{"duration":"1h"}`)
	require.Equal(t, http.StatusOK, code, body)
	endWindowAs(t, jenkins, e.url, own.ID)
	other := openWindowAs(t, jenkins, e.url, fclWindow)
	v, _ := endWindowAs(t, admin, e.url, other.ID)
	require.Equal(t, "api", v.EndedBy)
}

func TestWindowActorAndSource(t *testing.T) {
	e := newWindowEnv(t, windowOpts{})
	for _, tc := range []struct {
		send          func(t *testing.T, method, url, body string, headers ...string) (int, string)
		headers       []string
		actor, source string
	}{
		{jenkins, []string{"X-Forwarded-User", "mallory"}, "jenkins", "api"},
		{admin, []string{"X-Forwarded-User", "alice"}, "alice", "ui"},
		{admin, nil, "api", "api"},
	} {
		v := openWindowAs(t, tc.send, e.url, fclWindow, tc.headers...)
		require.Equal(t, tc.actor, v.CreatedBy)
		require.Equal(t, tc.source, v.Source)
		var row *store.AuditEntry
		for _, a := range auditRows(t, e.st, "maintenance.window.create") {
			if a.Target == fmt.Sprint(v.ID) {
				row = &a
			}
		}
		require.NotNil(t, row)
		require.Equal(t, tc.actor, row.Actor)
		require.Equal(t, "maintenance_window", row.TargetKind)
	}
}

func TestWindowAPIValidation(t *testing.T) {
	e := newWindowEnv(t, windowOpts{})
	many := make([]string, 21)
	for i := range many {
		many[i] = `{"check":"a"}`
	}
	site := `"targets":[{"check":"site"}]`
	for _, tc := range []struct {
		name, body, want string
	}{
		{"no targets", `{}`, "targets: at least one target is required"},
		{"too many targets", `{"targets":[` + strings.Join(many, ",") + `],"duration":"30m"}`, "targets: at most 20"},
		{"two kinds", `{"targets":[{"check":"a","service":"shop"}],"duration":"30m"}`,
			"targets[0]: set exactly one of check, server, service or tags"},
		{"typo", `{"targets":[{"servce":"shop"}],"duration":"30m"}`, `malformed request: json: unknown field "servce"`},
		{"top-level typo", `{` + site + `,"durations":"30m"}`, `malformed request: json: unknown field "durations"`},
		{"unknown service", `{"targets":[{"service":"nope"}],"duration":"30m"}`,
			`targets[0].service: unknown service "nope"`},
		{"bad glob", `{"targets":[{"check":"["}],"duration":"30m"}`, "targets[0].check: invalid glob"},
		{"no duration", `{` + site + `}`, `duration is required (1s to 24h, e.g. "30m")`},
		{"bad duration", `{` + site + `,"duration":"30 minutes"}`, `duration: invalid duration "30 minutes"`},
		{"too long", `{` + site + `,"duration":"25h"}`, "duration must be between 1s and 24h"},
		{"too short", `{` + site + `,"duration":"500ms"}`, "duration must be between 1s and 24h"},
		{"long reason", `{` + site + `,"duration":"30m","reason":"` + strings.Repeat("r", 501) + `"}`,
			"reason: at most 500 bytes"},
		{"unknown channel", `{` + site + `,"duration":"30m","announce":["slack-deplys"]}`,
			`announce: unknown channel "slack-deplys"`},
		{"newline in check", `{"targets":[{"check":"a\nb"}],"duration":"30m"}`,
			"targets[0].check: control characters are not allowed"},
		{"cr in tag", `{"targets":[{"tags":{"role":"web\r"}}],"duration":"30m"}`,
			"targets[0].tags: control characters are not allowed"},
		{"token silences default", `{` + site + `,"duration":"30m","announce":[]}`,
			"announce: a maintenance token cannot turn off the default channels (maintenance_announce)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, body := jenkins(t, http.MethodPost, e.url+windowsPath, tc.body)
			require.Equal(t, http.StatusBadRequest, code, body)
			require.JSONEq(t, fmt.Sprintf(`{"error":%q}`, tc.want), body)
		})
	}
	n, err := e.st.ActiveMaintenanceWindows(t.Context(), time.Now())
	require.NoError(t, err)
	require.Empty(t, n, "no 400 creates a window")

	openWindowAs(t, admin, e.url, `{`+site+`,"duration":"30m","announce":[]}`)
	openWindowAs(t, jenkins, e.url, `{"targets":[{"tags":{"env":"prod"}}],"duration":"30m"}`)
	openWindowAs(t, jenkins, e.url, `{"targets":[{"tags":{"env":["prod","stg"]}}],"duration":"30m"}`)

	none := openWindowAs(t, jenkins, e.url, `{"targets":[{"check":"zzz-*"}],"duration":"30m"}`)
	require.NotNil(t, none.CoveredChecks)
	require.Zero(t, *none.CoveredChecks)
	require.Equal(t, []string{"targets cover no live check right now"}, none.Warnings)
	all := openWindowAs(t, jenkins, e.url, `{"targets":[{"check":"*"}],"duration":"30m"}`)
	require.NotNil(t, all.CoveredChecks)
	require.Greater(t, *all.CoveredChecks, 1)
	require.Equal(t, []string{fmt.Sprintf("targets cover every live check (%d)", *all.CoveredChecks)}, all.Warnings)
	one := openWindowAs(t, jenkins, e.url, fclWindow)
	require.Empty(t, one.Warnings)

	active, err := e.st.ActiveMaintenanceWindows(t.Context(), time.Now())
	require.NoError(t, err)
	for range maxActiveWindows - len(active) {
		openWindowAs(t, jenkins, e.url, fclWindow)
	}
	code, body := jenkins(t, http.MethodPost, e.url+windowsPath, fclWindow)
	require.Equal(t, http.StatusConflict, code, body)
	require.JSONEq(t, `{"error":"too many active maintenance windows (50); end one first"}`, body)

	// The low bound prints MinWindow: 1m by default.
	d := newWindowEnv(t, windowOpts{DefaultMinWindow: true})
	code, body = jenkins(t, http.MethodPost, d.url+windowsPath, `{`+site+`,"duration":"30s"}`)
	require.Equal(t, http.StatusBadRequest, code, body)
	require.JSONEq(t, `{"error":"duration must be between 1m and 24h"}`, body)
	code, body = jenkins(t, http.MethodPost, d.url+windowsPath, `{`+site+`}`)
	require.Equal(t, http.StatusBadRequest, code, body)
	require.JSONEq(t, `{"error":"duration is required (1m to 24h, e.g. \"30m\")"}`, body)
}

func TestWindowCreateHoldsAndEndReleases(t *testing.T) {
	e := newWindowEnv(t, windowOpts{})
	code, body := jenkins(t, http.MethodPost, e.url+windowsPath, fclWindow)
	require.Equal(t, http.StatusCreated, code, body)
	require.NotContains(t, body, "open_incidents")
	v := decodeWindow(t, body)
	require.Equal(t, 1, *v.CoveredChecks)
	require.True(t, v.Active)
	require.Equal(t, "jenkins", v.CreatedBy)
	require.Equal(t, []string{"deploys"}, v.Announce)

	require.Eventually(t, func() bool { return len(e.deploys.maint("started")) == 1 }, waitFor, tick)
	started := e.deploys.maint("started")[0]
	require.True(t, strings.HasPrefix(started.Message,
		"Maintenance started: service shop — Deploy shop #482 (by jenkins) until "), started.Message)
	require.Equal(t, "https://uptight.example.com/settings?tab=maintenance", started.Link)

	g, _ := getWindow(t, e.url, v.ID)
	require.NotNil(t, g.OpenIncidents)
	require.Zero(t, *g.OpenIncidents)

	e.holdSite(t)
	time.Sleep(settle)
	require.Empty(t, outboxEvents(t, e.st, "site", alert.EventOpened), "held during the window")
	g, _ = getWindow(t, e.url, v.ID)
	require.Equal(t, 1, *g.OpenIncidents)

	code, body = jenkins(t, http.MethodPatch, windowURL(e.url, v.ID), `{"duration":"20m"}`)
	require.Equal(t, http.StatusOK, code, body)
	require.NotContains(t, body, "open_incidents")

	ended, raw := endWindowAs(t, jenkins, e.url, v.ID)
	require.NotContains(t, raw, "open_incidents")
	require.Equal(t, "jenkins", ended.EndedBy)
	require.False(t, ended.Active)
	require.NotNil(t, ended.EndedAt)

	require.Eventually(t, func() bool { return len(e.deploys.maint("ended")) == 1 }, waitFor, tick)
	end := e.deploys.maint("ended")[0]
	require.True(t, strings.HasSuffix(end.Message,
		"(ended early by jenkins). 1 incident opened during the window; 1 still open and now alerting."), end.Message)
	require.Equal(t, 1, end.Maintenance.Opened)
	require.Equal(t, 1, end.Maintenance.StillOpen)
	require.Eventually(t, func() bool { return e.rc.count("site", alert.EventOpened) >= 1 },
		2*e.s.SweepInterval+time.Second, tick, "released within 2 sweep ticks")
	requireExactlyOne(t, func() int { return e.rc.count("site", alert.EventOpened) }, "released opened")
	require.Zero(t, e.rc.count("", alert.EventMaintenance), "hook gets no announcement")

	e.tg.code.Store(http.StatusOK)
	require.Eventually(t, func() bool { _, open := heldEvent(t, e.st, "site"); return !open }, waitFor, tick)
	next := openWindowAs(t, jenkins, e.url, fclWindow)
	g, _ = getWindow(t, e.url, next.ID)
	require.Zero(t, *g.OpenIncidents)
}

func TestWindowExpiryEndsOnceAndReleases(t *testing.T) {
	e := newWindowEnv(t, windowOpts{})
	v := openWindowAs(t, jenkins, e.url, `{"targets":[{"service":"shop"}],"duration":"2s"}`)
	e.holdSite(t)
	require.True(t, time.Now().Before(v.EndsAt), "held inside the window")

	time.Sleep(time.Until(v.EndsAt))
	require.Eventually(t, func() bool { return len(phaseRows(windowOutbox(t, e.st), "ended")) >= 1 },
		2*e.s.SweepInterval+time.Second, 10*time.Millisecond, "ended within 2 sweep ticks")
	require.Eventually(t, func() bool { return len(e.deploys.maint("ended")) == 1 }, waitFor, tick)
	end := e.deploys.maint("ended")[0]
	require.True(t, end.Maintenance.Expired)
	require.Contains(t, end.Message, "(expired)")
	require.True(t, strings.HasSuffix(end.Message,
		"1 incident opened during the window; 1 still open and now alerting."), end.Message)

	g, raw := getWindow(t, e.url, v.ID)
	require.True(t, g.Expired)
	require.False(t, g.Active)
	require.Contains(t, raw, `"ended_by":""`)
	require.NotNil(t, g.EndedAt)
	require.True(t, g.EndedAt.Equal(g.EndsAt))
	rows := auditRows(t, e.st, "maintenance.window.end")
	require.Len(t, rows, 1)
	require.Equal(t, "expiry", rows[0].Actor)

	requireExactlyOne(t, func() int { return e.rc.count("site", alert.EventOpened) }, "released opened")
	time.Sleep(settle)
	require.Len(t, phaseRows(windowOutbox(t, e.st), "ended"), 1, "one end announcement")
	require.Len(t, e.deploys.maint("ended"), 1)
}

func TestWindowPatchExtendsShortensAndCaps(t *testing.T) {
	e := newWindowEnv(t, windowOpts{})
	v := openWindowAs(t, jenkins, e.url, fclWindow)
	u := windowURL(e.url, v.ID)

	code, body := jenkins(t, http.MethodPatch, u, `{"duration":"2h"}`)
	require.Equal(t, http.StatusOK, code, body)
	p := decodeWindow(t, body)
	require.WithinDuration(t, time.Now().Add(2*time.Hour), p.EndsAt, 5*time.Second)
	require.True(t, p.Active)
	require.Eventually(t, func() bool { return len(e.deploys.maint("extended")) == 1 }, waitFor, tick)
	msg := e.deploys.maint("extended")[0].Message
	require.True(t, strings.HasPrefix(msg, "Maintenance extended: service shop until "), msg)
	require.True(t, strings.HasSuffix(msg, " (by jenkins)"), msg)
	ext := auditRows(t, e.st, "maintenance.window.extend")
	require.Len(t, ext, 1)
	require.Equal(t, "jenkins", ext[0].Actor)

	code, body = jenkins(t, http.MethodPatch, u, `{"duration":"5m"}`)
	require.Equal(t, http.StatusOK, code, body)
	require.Eventually(t, func() bool { return len(e.deploys.maint("shortened")) == 1 }, waitFor, tick)
	require.True(t, strings.HasPrefix(e.deploys.maint("shortened")[0].Message,
		"Maintenance shortened: service shop until "))

	bad := func(body, want string) {
		t.Helper()
		code, resp := jenkins(t, http.MethodPatch, u, body)
		require.Equal(t, http.StatusBadRequest, code, resp)
		require.JSONEq(t, fmt.Sprintf(`{"error":%q}`, want), resp)
	}
	tooLate := v.StartsAt.Add(24*time.Hour + time.Minute).Format(time.RFC3339Nano)
	bad(`{"ends_at":"`+tooLate+`"}`,
		"a window lasts at most 24h in total (started "+v.StartsAt.UTC().Format(time.RFC3339)+")")
	bad(`{"duration":"1h","ends_at":"`+tooLate+`"}`, "set exactly one of duration or ends_at")
	bad(`{}`, "set exactly one of duration or ends_at")
	bad(`{"ends_at":"`+time.Now().Add(500*time.Millisecond).Format(time.RFC3339Nano)+`"}`,
		"the new end must be at least 1s from now; DELETE ends a window now")
	bad(`{"duration":"soon"}`, `duration: invalid duration "soon"`)
	bad(`{"duraton":"1h"}`, `malformed request: json: unknown field "duraton"`)

	endWindowAs(t, jenkins, e.url, v.ID)
	code, body = jenkins(t, http.MethodPatch, u, `{"duration":"1h"}`)
	require.Equal(t, http.StatusConflict, code, body)
	require.JSONEq(t, `{"error":"maintenance window has ended"}`, body)

	code, body = jenkins(t, http.MethodPatch, e.url+windowsPath+"/abc", `{"duration":"1h"}`)
	require.Equal(t, http.StatusBadRequest, code, body)
	require.JSONEq(t, `{"error":"invalid id"}`, body)
	code, body = jenkins(t, http.MethodPatch, windowURL(e.url, 999), `{"duration":"1h"}`)
	require.Equal(t, http.StatusNotFound, code, body)
	require.JSONEq(t, `{"error":"maintenance window not found"}`, body)
	require.Len(t, auditRows(t, e.st, "maintenance.window.extend"), 2)
}

func TestWindowDeleteIdempotent(t *testing.T) {
	e := newWindowEnv(t, windowOpts{})
	v := openWindowAs(t, jenkins, e.url, fclWindow)
	first, _ := endWindowAs(t, jenkins, e.url, v.ID)
	second, _ := endWindowAs(t, jenkins, e.url, v.ID)
	require.NotNil(t, first.EndedAt)
	require.NotNil(t, second.EndedAt)
	require.True(t, first.EndedAt.Equal(*second.EndedAt))
	require.Equal(t, "jenkins", second.EndedBy)
	time.Sleep(settle)
	require.Len(t, phaseRows(windowOutbox(t, e.st), "ended"), 1)
	require.Len(t, auditRows(t, e.st, "maintenance.window.end"), 1)

	code, body := jenkins(t, http.MethodDelete, windowURL(e.url, 999), "")
	require.Equal(t, http.StatusNotFound, code, body)
	require.JSONEq(t, `{"error":"maintenance window not found"}`, body)
}

func TestWindowOverlappingKeepsHold(t *testing.T) {
	e := newWindowEnv(t, windowOpts{})
	const tail = "1 incident opened during the window; 0 still open and now alerting. " +
		"1 still muted by another mute or window."
	opened := func() int { return e.rc.count("site", alert.EventOpened) }
	lastEnd := func(id int64) string {
		var msg string
		require.Eventually(t, func() bool {
			for _, n := range e.deploys.maint("ended") {
				if n.Maintenance.ID == id {
					msg = n.Message
					return true
				}
			}
			return false
		}, waitFor, tick)
		return msg
	}

	a := openWindowAs(t, jenkins, e.url, fclWindow)
	b := openWindowAs(t, jenkins, e.url, fclWindow)
	e.holdSite(t)
	endWindowAs(t, jenkins, e.url, a.ID)
	require.True(t, strings.HasSuffix(lastEnd(a.ID), tail), lastEnd(a.ID))
	time.Sleep(settle)
	ev, open := heldEvent(t, e.st, "site")
	require.True(t, open)
	require.Equal(t, "opened", ev, "B still holds it")
	require.Zero(t, opened())
	endWindowAs(t, jenkins, e.url, b.ID)
	requireExactlyOne(t, opened, "released after B")

	// The same with a check mute in place of B.
	e.tg.code.Store(http.StatusOK)
	require.Eventually(t, func() bool { _, open := heldEvent(t, e.st, "site"); return !open }, waitFor, tick)
	c := openWindowAs(t, jenkins, e.url, fclWindow)
	m := createMute(t, e.url, `{"kind":"check","target":"site","duration":"1h"}`)
	e.holdSite(t)
	endWindowAs(t, jenkins, e.url, c.ID)
	require.True(t, strings.HasSuffix(lastEnd(c.ID), tail), lastEnd(c.ID))
	time.Sleep(settle)
	ev, open = heldEvent(t, e.st, "site")
	require.True(t, open)
	require.Equal(t, "opened", ev, "the mute still holds it")
	require.Equal(t, 1, opened())
	endMute(t, e.url, m.ID)
	require.Eventually(t, func() bool { return opened() == 2 }, waitFor, tick)
}

func TestWindowAnnounceOverride(t *testing.T) {
	e := newWindowEnv(t, windowOpts{})
	site := `"targets":[{"check":"site"}],"duration":"30m"`

	quiet := openWindowAs(t, admin, e.url, `{`+site+`,"announce":[]}`)
	require.Equal(t, []string{}, quiet.Announce)
	endWindowAs(t, admin, e.url, quiet.ID)
	time.Sleep(settle)
	require.Empty(t, windowOutbox(t, e.st))

	code, body := jenkins(t, http.MethodPost, e.url+windowsPath, `{`+site+`,"announce":[]}`)
	require.Equal(t, http.StatusBadRequest, code, body)
	all, err := e.st.ListMaintenanceWindows(t.Context(), time.Now().Add(-time.Hour), time.Now(), 100)
	require.NoError(t, err)
	require.Len(t, all, 1, "the refused request created no window")

	hook := openWindowAs(t, jenkins, e.url, `{`+site+`,"announce":["hook"]}`)
	require.Equal(t, []string{"hook"}, hook.Announce)
	endWindowAs(t, jenkins, e.url, hook.ID)
	rows := windowOutbox(t, e.st)
	require.Len(t, rows, 2)
	for _, r := range rows {
		require.Equal(t, "hook", r.Channel)
	}

	n := newWindowEnv(t, windowOpts{NoDefaultAnnounce: true})
	v := openWindowAs(t, jenkins, n.url, `{`+site+`}`)
	require.Equal(t, []string{}, v.Announce)
	_, raw := getWindow(t, n.url, v.ID)
	require.Contains(t, raw, `"announce":[]`)
	endWindowAs(t, jenkins, n.url, v.ID)
	v = openWindowAs(t, jenkins, n.url, `{`+site+`,"announce":[]}`)
	endWindowAs(t, jenkins, n.url, v.ID)
	time.Sleep(settle)
	require.Empty(t, windowOutbox(t, n.st))
}

func TestWindowMutedEverywhere(t *testing.T) {
	e := newWindowEnv(t, windowOpts{})
	v := openWindowAs(t, jenkins, e.url, `{"targets":[{"check":"site"}],"duration":"1h","reason":"deploy"}`)
	e.holdSite(t)

	state := func() (row, detail, dash, inc bool, summary int, refs []MaintenanceRef) {
		var rows []CheckStatus
		getJSON(t, e.url, "/api/v1/checks", &rows)
		for _, r := range rows {
			if r.Name == "site" {
				row = r.Muted
			}
		}
		var d CheckDetail
		getJSON(t, e.url, "/api/v1/checks/site", &d)
		detail, refs = d.Check.Muted, normaliseRefs(d.Maintenance)
		var sum SummaryView
		getJSON(t, e.url, "/api/v1/summary", &sum)
		var db DashboardView
		getJSON(t, e.url, "/api/v1/dashboard", &db)
		for _, g := range db.Groups {
			for _, r := range g.Rows {
				if r.Name == "site" {
					dash = r.Muted
				}
			}
		}
		var incs listResponse[IncidentView]
		getJSON(t, e.url, "/api/v1/incidents?state=open", &incs)
		require.Len(t, incs.Items, 1)
		return row, detail, dash, incs.Items[0].Muted, sum.Muted, refs
	}
	row, detail, dash, inc, summary, refs := state()
	require.True(t, row, "checks row")
	require.True(t, detail, "check detail")
	require.True(t, dash, "dashboard row")
	require.True(t, inc, "open incident")
	require.Equal(t, 1, summary)
	require.Equal(t, []MaintenanceRef{{Name: fmt.Sprintf("#%d", v.ID), ID: v.ID, Source: "api", CreatedBy: "jenkins",
		Reason: "deploy", EndsAt: v.EndsAt.UTC()}}, refs)

	endWindowAs(t, jenkins, e.url, v.ID)
	row, detail, dash, inc, summary, refs = state()
	require.False(t, row)
	require.False(t, detail)
	require.False(t, dash)
	require.False(t, inc)
	require.Zero(t, summary)
	require.Empty(t, refs)
	require.NotNil(t, refs)
}

func TestWindowSkipsReminders(t *testing.T) {
	e := newWindowEnv(t, windowOpts{RemindEvery: "1s"})
	reminders := func() int { return len(outboxEvents(t, e.st, "site", alert.EventReminder)) }
	v := openWindowAs(t, jenkins, e.url, fclWindow)
	e.holdSite(t)
	require.True(t, e.s.skipReminder("site"))
	time.Sleep(2500 * time.Millisecond)
	require.Zero(t, reminders(), "no reminder during the window")

	endWindowAs(t, jenkins, e.url, v.ID)
	require.False(t, e.s.skipReminder("site"))
	require.Eventually(t, func() bool { return reminders() >= 1 }, 4*time.Second, tick)
}

func TestWindowPausesEscalations(t *testing.T) {
	editiontest.With(t, edition.Escalations)
	e := newEscEnv(t)
	ctx := context.Background()
	v := openWindowAs(t, jenkins, e.url, `{"targets":[{"check":"site"}],"duration":"30m"}`)
	id := e.openIncident(t, e.tg, "site")
	require.True(t, e.s.skipReminder("site"))

	stepRows := func() int {
		var n int
		require.NoError(t, e.st.Pool().QueryRow(ctx, `SELECT count(*) FROM outbox
			WHERE incident_id = $1 AND channel IN ('slack', 'pager-a', 'pager-b')`, id).Scan(&n))
		return n
	}
	_, err := e.s.enqueueEscalations(ctx, time.Now(), nil)
	require.NoError(t, err)
	time.Sleep(settle)
	_, err = e.s.enqueueEscalations(ctx, time.Now(), nil)
	require.NoError(t, err)
	require.Zero(t, stepRows(), "the escalation waits while the window covers site")

	endWindowAs(t, jenkins, e.url, v.ID)
	require.False(t, e.s.skipReminder("site"))
	require.Eventually(t, func() bool {
		_, err := e.s.enqueueEscalations(ctx, time.Now(), nil)
		require.NoError(t, err)
		var n int
		require.NoError(t, e.st.Pool().QueryRow(ctx,
			`SELECT count(*) FROM outbox WHERE incident_id = $1 AND channel = 'slack'`, id).Scan(&n))
		return n > 0
	}, waitFor, 100*time.Millisecond)
}

func TestMaintenanceListIncludesWindows(t *testing.T) {
	now := time.Now()
	e := newWindowEnv(t, windowOpts{ExtraYAML: "maintenance:\n  - name: w1\n    reason: patching\n" +
		"    targets:\n      - check: site\n    start: " + rfc3339(now.Add(-time.Minute)) +
		"\n    end: " + rfc3339(now.Add(time.Hour)) + "\n"})
	a := openWindowAs(t, jenkins, e.url, fclWindow)
	endWindowAs(t, jenkins, e.url, a.ID)
	b := openWindowAs(t, jenkins, e.url, fclWindow)
	old := now.Add(-9 * 24 * time.Hour)
	c, err := e.st.CreateMaintenanceWindow(t.Context(), store.MaintenanceWindow{
		Targets: []config.MaintenanceTarget{{Check: "site"}}, Reason: "old", StartsAt: old,
		EndsAt: old.Add(24 * time.Hour), CreatedBy: "jenkins", Source: "api", CreatedAt: old}, maxActiveWindows, nil, nil)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		w, err := e.st.MaintenanceWindowByID(t.Context(), c.ID)
		require.NoError(t, err)
		return w.Expired
	}, waitFor, tick, "the sweep expires C")

	code, body := admin(t, http.MethodGet, e.url+"/api/v1/maintenance", "")
	require.Equal(t, http.StatusOK, code, body)
	var raw struct {
		Items []map[string]json.RawMessage `json:"items"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &raw), body)
	require.Len(t, raw.Items, 3, body)
	require.NotContains(t, raw.Items[0], "created_by")
	require.NotContains(t, raw.Items[0], "window")

	var list listResponse[MaintenanceView]
	require.NoError(t, json.Unmarshal([]byte(body), &list), body)
	w1, wb, wa := list.Items[0], list.Items[1], list.Items[2]
	require.Equal(t, "w1", w1.Name)
	require.Equal(t, "config", w1.Source)
	require.True(t, w1.Active)

	require.Equal(t, fmt.Sprintf("#%d", b.ID), wb.Name)
	require.Equal(t, "adhoc", wb.Owner)
	require.Equal(t, "api", wb.Source)
	require.Equal(t, "jenkins", wb.CreatedBy)
	require.True(t, wb.Active)
	require.NotNil(t, wb.CurrentEnd)
	require.Equal(t, "service shop", wb.Summary)
	require.Equal(t, "Deploy shop #482", wb.Reason)
	require.NotNil(t, wb.Window)
	require.Equal(t, "jenkins", wb.Window.CreatedBy)
	require.Equal(t, b.ID, wb.Window.ID)

	require.Equal(t, fmt.Sprintf("#%d", a.ID), wa.Name)
	require.False(t, wa.Active)
	require.Nil(t, wa.CurrentEnd)
	require.Equal(t, "jenkins", wa.CreatedBy)
	require.NotNil(t, wa.Window)
	require.Equal(t, "jenkins", wa.Window.EndedBy)
	require.NotContains(t, body, fmt.Sprintf(`"#%d"`, c.ID))
}

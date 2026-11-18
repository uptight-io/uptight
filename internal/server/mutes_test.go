package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/alert"
	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/config"
	"github.com/brandonmc21/uptight/internal/configsrc"
	"github.com/brandonmc21/uptight/internal/store"
	"github.com/brandonmc21/uptight/internal/testutil"
)

func TestMuteSetMatching(t *testing.T) {
	now := time.Now()
	mute := func(kind, target string, tags map[string][]string) store.Mute {
		return store.Mute{ID: 1, Kind: kind, Target: target, Tags: tags,
			StartsAt: now.Add(-time.Minute), EndsAt: now.Add(time.Hour)}
	}
	ended := mute("check", "a", nil)
	endedAt := now.Add(-time.Second)
	ended.EndedAt = &endedAt
	sel := mute("tag", "", map[string][]string{"env": {"prod", "stg"}, "role": {"web"}})
	plain := config.Check{}
	for _, tc := range []struct {
		name     string
		mute     store.Mute
		check    string
		c        config.Check
		services []string
		at       time.Time
		want     bool
	}{
		{"check matches", mute("check", "a", nil), "a", plain, nil, now, true},
		{"check other", mute("check", "a", nil), "b", plain, nil, now, false},
		{"server covers heartbeat", mute("server", "id1", nil), "web1:agent",
			config.Check{Tags: map[string]string{"agent": "id1"}}, nil, now, true},
		{"server other agent", mute("server", "id1", nil), "web2:agent",
			config.Check{Tags: map[string]string{"agent": "id2"}}, nil, now, false},
		{"service member", mute("service", "orders", nil), "x", plain, []string{"orders"}, now, true},
		{"service non-member", mute("service", "orders", nil), "x", plain, []string{"billing"}, now, false},
		{"tag all keys", sel, "x", config.Check{Tags: map[string]string{"env": "prod", "role": "web"}}, nil, now, true},
		{"tag or within key", sel, "x", config.Check{Tags: map[string]string{"env": "stg", "role": "web"}}, nil, now, true},
		{"tag missing key", sel, "x", config.Check{Tags: map[string]string{"env": "prod"}}, nil, now, false},
		{"expired", mute("check", "a", nil), "a", plain, nil, now.Add(time.Hour), false},
		{"not started", mute("check", "a", nil), "a", plain, nil, now.Add(-2 * time.Minute), false},
		{"ended", ended, "a", plain, nil, now, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ms := NewMuteSet([]store.Mute{tc.mute})
			require.Equal(t, tc.want, ms.Muted(tc.check, tc.c, tc.services, tc.at))
			require.Equal(t, tc.want, len(ms.Matching(tc.check, tc.c, tc.services, tc.at)) == 1)
		})
	}
	var nilSet *MuteSet
	require.False(t, nilSet.Muted("a", plain, nil, now))
	require.Empty(t, nilSet.Matching("a", plain, nil, now))
}

// muteEnv is a running server with one http check "site" against tg, a
// webhook receiver rc and an HTTP front end at url.
type muteEnv struct {
	s   *Server
	st  *store.Store
	tg  *target
	rc  *receiver
	url string
}

// newMuteEnv starts a full server whose site target answers 200. setup, when
// non-nil, adjusts the Server before Run.
func newMuteEnv(t *testing.T, rules string, setup func(s *Server)) *muteEnv {
	t.Helper()
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusOK)
	rc := newReceiver(t)
	dir := t.TempDir()
	writeConfig(t, dir, configYAML([]string{checkYAML("site", tg.URL)}, rc.URL, rules))
	s := New(serverConfig(), st, configsrc.Dir{Path: dir})
	s.DispatchInterval = 50 * time.Millisecond
	s.SweepInterval = 100 * time.Millisecond
	if setup != nil {
		setup(s)
	}
	startRun(t, s)
	require.Eventually(t, s.serving, waitFor, tick)
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)
	return &muteEnv{s: s, st: st, tg: tg, rc: rc, url: hs.URL}
}

// createMute POSTs body as alice to the server at base and returns the 201 view.
func createMute(t *testing.T, base, body string) MuteView {
	t.Helper()
	code, resp := admin(t, http.MethodPost, base+"/api/v1/mutes", body, "X-Forwarded-User", "alice")
	require.Equal(t, http.StatusCreated, code, resp)
	var v MuteView
	require.NoError(t, json.Unmarshal([]byte(resp), &v))
	return v
}

// endMute DELETEs mute id as alice and expects 204.
func endMute(t *testing.T, base string, id int64) {
	t.Helper()
	code, resp := admin(t, http.MethodDelete, fmt.Sprintf("%s/api/v1/mutes/%d", base, id), "",
		"X-Forwarded-User", "alice")
	require.Equal(t, http.StatusNoContent, code, resp)
}

// heldEvent is the held event of check's open incident; ok is false when it
// has none open.
func heldEvent(t *testing.T, st *store.Store, name string) (string, bool) {
	t.Helper()
	open, err := st.OpenIncidents(context.Background())
	require.NoError(t, err)
	inc, ok := open[name]
	return inc.HeldEvent, ok
}

// holdSite mutes site, then makes it fail and waits until its incident is
// open and held.
func (m *muteEnv) holdSite(t *testing.T, duration string) MuteView {
	t.Helper()
	v := createMute(t, m.url, `{"kind":"check","target":"site","duration":"`+duration+`"}`)
	m.tg.code.Store(http.StatusInternalServerError)
	require.Eventually(t, func() bool { ev, ok := heldEvent(t, m.st, "site"); return ok && ev == "opened" },
		waitFor, tick)
	return v
}

func TestMutedCheckHoldsThenReleases(t *testing.T) {
	m := newMuteEnv(t, catchAll, nil)
	v := m.holdSite(t, "1h")
	require.Equal(t, "alice", v.CreatedBy)
	require.True(t, v.Active)

	time.Sleep(settle)
	require.Zero(t, m.rc.count("site", alert.EventOpened), "a muted open is held")

	endMute(t, m.url, v.ID)
	requireExactlyOne(t, func() int { return m.rc.count("site", alert.EventOpened) }, "released opened")
	n, _ := m.rc.find("site", alert.EventOpened)
	require.Equal(t, check.StatusDown, n.Level)
	ev, open := heldEvent(t, m.st, "site")
	require.True(t, open)
	require.Empty(t, ev)

	for _, action := range []string{"mute.create", "mute.end"} {
		rows := auditRows(t, m.st, action)
		require.Len(t, rows, 1, action)
		require.Equal(t, "alice", rows[0].Actor, action)
		require.Equal(t, "mute", rows[0].TargetKind, action)
		require.Equal(t, fmt.Sprint(v.ID), rows[0].Target, action)
	}
}

func TestMuteExpiryReleases(t *testing.T) {
	m := newMuteEnv(t, catchAll, nil)
	ctx := context.Background()
	m.holdSite(t, "1m")
	require.Empty(t, outboxEvents(t, m.st, "site", alert.EventOpened))

	m.s.releaseHeld(ctx, time.Now().Add(2*time.Minute))
	require.Len(t, outboxEvents(t, m.st, "site", alert.EventOpened), 1)
	open, err := m.st.OpenIncidents(ctx)
	require.NoError(t, err)
	require.Equal(t, "", open["site"].HeldEvent)
}

func TestMuteReloadRetriesAfterFailure(t *testing.T) {
	m := newMuteEnv(t, catchAll, nil)
	ctx := context.Background()
	m.holdSite(t, "1h")

	// The mute set cannot be read: the sweep's reloads fail, the set stays
	// stale and nothing is released although the mute has ended.
	_, err := m.st.Pool().Exec(ctx, `ALTER TABLE mutes RENAME TO mutes_off`)
	require.NoError(t, err)
	restored := false
	restore := func() {
		if !restored {
			restored = true
			_, err := m.st.Pool().Exec(ctx, `ALTER TABLE mutes_off RENAME TO mutes`)
			require.NoError(t, err)
		}
	}
	t.Cleanup(restore)
	_, err = m.st.Pool().Exec(ctx, `UPDATE mutes_off SET ended_at = now()`)
	require.NoError(t, err)
	require.Eventually(t, m.s.mutesStale.Load, waitFor, tick)
	time.Sleep(3 * m.s.SweepInterval)
	require.True(t, m.s.mutesStale.Load())
	require.Zero(t, m.rc.count("site", alert.EventOpened), "nothing released while the mute set is stale")

	// The next sweep after the table is back reloads the set and releases
	// the held notification once.
	restore()
	requireExactlyOne(t, func() int { return m.rc.count("site", alert.EventOpened) }, "released opened")
	require.False(t, m.s.mutesStale.Load())
}

func TestMutedOpenResolvedDuringMuteSendsNothing(t *testing.T) {
	m := newMuteEnv(t, catchAll, nil)
	v := m.holdSite(t, "1h")
	m.tg.code.Store(http.StatusOK)
	require.Eventually(t, func() bool { _, open := heldEvent(t, m.st, "site"); return !open }, waitFor, tick)

	endMute(t, m.url, v.ID)
	time.Sleep(settle)
	require.Zero(t, m.rc.count("site", alert.EventOpened))
	require.Zero(t, m.rc.count("site", alert.EventResolved))
	require.Empty(t, outboxEvents(t, m.st, "site", alert.EventOpened))
	require.Empty(t, outboxEvents(t, m.st, "site", alert.EventResolved))
}

func TestServerMuteCoversHeartbeat(t *testing.T) {
	clk := newFakeClock()
	e := newAgentEnvExtra(t, "", clk.Now)
	ctx := context.Background()
	const hb = "web1:agent"
	key := e.enroll(t, agentID(1), "web1")
	e.push(t, key, clockReq(clk, agentID(1), "web1", nil))
	v := createMute(t, e.url, `{"kind":"server","target":"`+agentID(1)+`","duration":"1h"}`)
	require.Equal(t, "web1", v.TargetDisplay)

	clk.Advance(60 * time.Second)
	e.s.manager.Sweep(ctx)
	require.Eventually(t, func() bool { ev, ok := heldEvent(t, e.st, hb); return ok && ev == "opened" }, waitFor, tick)
	require.Empty(t, outboxEvents(t, e.st, hb, alert.EventOpened))

	endMute(t, e.url, v.ID)
	opened := outboxEvents(t, e.st, hb, alert.EventOpened)
	require.Len(t, opened, 1)
	require.Equal(t, check.StatusDown, opened[0].Level)
}

// reminderRule is a catch-all rule reminding every second.
const reminderRule = `  - name: all
    channels: [hook]
    remind_every: 1s
`

func TestRemindersSkippedWhileMuted(t *testing.T) {
	m := newMuteEnv(t, reminderRule, func(s *Server) { s.ReminderInterval = 100 * time.Millisecond })
	reminders := func() int { return len(outboxEvents(t, m.st, "site", alert.EventReminder)) }
	m.tg.code.Store(http.StatusInternalServerError)
	require.Eventually(t, func() bool { return m.rc.count("site", alert.EventOpened) == 1 }, waitFor, tick)
	require.Eventually(t, func() bool { return reminders() >= 1 }, waitFor, tick)

	v := createMute(t, m.url, `{"kind":"check","target":"site","duration":"1h"}`)
	require.True(t, m.s.skipReminder("site"))
	// One reminder may already be inside EnqueueReminders' transaction.
	time.Sleep(settle)
	n := reminders()
	time.Sleep(2500 * time.Millisecond)
	require.Equal(t, n, reminders(), "no reminder while muted")

	endMute(t, m.url, v.ID)
	require.False(t, m.s.skipReminder("site"))
	require.Eventually(t, func() bool { return reminders() > n }, 3*time.Second, tick)
	require.False(t, m.s.skipReminder("nope"), "an unknown check is never muted")
}

// newMuteAPIEnv is an agent server with check "site", service "orders" and
// one enrolled agent web1 (agentID(1)).
func newMuteAPIEnv(t *testing.T) *agentEnv {
	t.Helper()
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusOK)
	dir := t.TempDir()
	writeConfig(t, dir, configYAML([]string{checkYAML("site", tg.URL)}, "http://127.0.0.1:1", catchAll)+`services:
  - name: orders
    display: Orders
    members:
      checks: [site]
`)
	e := startAgentServer(t, st, dir)
	key := e.enroll(t, agentID(1), "web1")
	e.push(t, key, pushReq(agentID(1), "web1", nil))
	return e
}

func TestMuteAPIValidation(t *testing.T) {
	e := newMuteAPIEnv(t)
	future := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	for _, tc := range []struct{ body, want string }{
		{`{"kind":`, "malformed request"},
		{`{"kind":"bogus","target":"site","duration":"1h"}`, "invalid kind"},
		{`{"kind":"check","target":"site"}`, "invalid duration"},
		{`{"kind":"check","target":"site","duration":"1h","ends_at":"` + future + `"}`, "invalid duration"},
		{`{"kind":"check","target":"site","duration":"59s"}`, "invalid duration"},
		{`{"kind":"check","target":"site","duration":"721h"}`, "invalid duration"},
		{`{"kind":"check","target":"site","duration":"1d"}`, "invalid duration"},
		{`{"kind":"check","target":"site","ends_at":"` + time.Now().Add(-time.Hour).UTC().Format(time.RFC3339) + `"}`,
			"invalid duration"},
		{`{"kind":"check","target":"","duration":"1h"}`, "invalid target"},
		{`{"kind":"server","duration":"1h"}`, "invalid target"},
		{`{"kind":"check","target":"site","tags":{"env":["prod"]},"duration":"1h"}`, "invalid target"},
		{`{"kind":"tag","target":"site","tags":{"env":["prod"]},"duration":"1h"}`, "invalid target"},
		{`{"kind":"tag","duration":"1h"}`, "tags required"},
		{`{"kind":"tag","tags":{"env":[]},"duration":"1h"}`, "tags required"},
		{`{"kind":"server","target":"` + agentID(9) + `","duration":"1h"}`, "unknown target"},
		{`{"kind":"service","target":"billing","duration":"1h"}`, "unknown target"},
		{`{"kind":"check","target":"nope","duration":"1h"}`, "unknown target"},
	} {
		code, body := admin(t, http.MethodPost, e.url+"/api/v1/mutes", tc.body)
		require.Equal(t, http.StatusBadRequest, code, tc.body)
		require.JSONEq(t, `{"error":"`+tc.want+`"}`, body, tc.body)
	}

	code, body := admin(t, http.MethodDelete, e.url+"/api/v1/mutes/999", "")
	require.Equal(t, http.StatusNotFound, code)
	require.JSONEq(t, `{"error":"mute not found"}`, body)
	code, body = admin(t, http.MethodDelete, e.url+"/api/v1/mutes/abc", "")
	require.Equal(t, http.StatusBadRequest, code)
	require.JSONEq(t, `{"error":"invalid id"}`, body)

	server := createMute(t, e.url, `{"kind":"server","target":"`+agentID(1)+`","duration":"24h","reason":"patching"}`)
	require.Equal(t, "server", server.Kind)
	require.Equal(t, agentID(1), server.Target)
	require.Equal(t, "web1", server.TargetDisplay)
	require.Equal(t, "patching", server.Reason)
	require.Equal(t, 24*time.Hour, server.EndsAt.Sub(server.StartsAt))
	require.Equal(t, map[string][]string{}, server.Tags)

	ends := time.Now().Add(2 * time.Hour).UTC().Truncate(time.Second)
	long := "a\x00b" + strings.Repeat("é", 300)
	svc := createMute(t, e.url, `{"kind":"service","target":"orders","ends_at":"`+ends.Format(time.RFC3339)+
		`","reason":`+string(mustJSON(t, long))+`}`)
	require.True(t, svc.EndsAt.Equal(ends))
	require.Equal(t, "orders", svc.TargetDisplay)
	require.LessOrEqual(t, len(svc.Reason), maxMuteReason)
	require.True(t, strings.HasPrefix(svc.Reason, "a�b"), svc.Reason)
	createMute(t, e.url, `{"kind":"check","target":"site","duration":"1m"}`)
	tag := createMute(t, e.url, `{"kind":"tag","tags":{"env":["prod","stg"]},"duration":"168h"}`)
	require.Equal(t, map[string][]string{"env": {"prod", "stg"}}, tag.Tags)
	require.Equal(t, "", tag.TargetDisplay)
	endMute(t, e.url, svc.ID)
	endMute(t, e.url, tag.ID)
	code, body = admin(t, http.MethodDelete, fmt.Sprintf("%s/api/v1/mutes/%d", e.url, svc.ID), "")
	require.Equal(t, http.StatusNotFound, code, "an ended mute cannot end again")
	require.JSONEq(t, `{"error":"mute not found"}`, body)

	var active listResponse[MuteView]
	e.adminGet(t, "/api/v1/mutes?active=1", &active)
	require.Nil(t, active.NextCursor)
	require.Len(t, active.Items, 2, "newest first")
	require.Equal(t, "check", active.Items[0].Kind)
	require.Equal(t, server.ID, active.Items[1].ID)
	require.Equal(t, "web1", active.Items[1].TargetDisplay)
	require.True(t, active.Items[1].Active)

	var all listResponse[MuteView]
	e.adminGet(t, "/api/v1/mutes", &all)
	require.Nil(t, all.NextCursor)
	require.Len(t, all.Items, 4)
	require.Equal(t, tag.ID, all.Items[0].ID, "newest first")
	require.False(t, all.Items[0].Active)
	require.NotNil(t, all.Items[0].EndedAt)
	require.Equal(t, "alice", all.Items[0].EndedBy)
	require.Equal(t, "alice", all.Items[0].CreatedBy)
}

// A check that started flapping inside a mute and is still down when the
// mute ends is announced by the release sweep, once.
func TestMuteExpiryAnnouncesFlapping(t *testing.T) {
	m := newMuteEnv(t, catchAll, nil)
	ctx := context.Background()
	m.holdSite(t, "1m")
	now := time.Now()
	var gid int64
	require.NoError(t, m.st.Pool().QueryRow(ctx, `INSERT INTO alert_groups (kind, check_type, check_name, level,
		channels, opened_at, last_member_at, announced) VALUES ('flapping', 'http', 'site', 3, '{}', $1, $1, false)
		RETURNING id`, now).Scan(&gid))
	_, err := m.st.Pool().Exec(ctx, `UPDATE incidents SET group_id = $1 WHERE check_name = 'site' AND resolved_at IS NULL`, gid)
	require.NoError(t, err)
	m.s.engine.mu.Lock()
	st := m.s.engine.states["site"]
	st.FlappingSince = now
	m.s.engine.states["site"] = st
	m.s.engine.mu.Unlock()

	count := func(owner, event string) int {
		return countRows(t, m.st, `SELECT count(*) FROM outbox WHERE event = '`+event+`' AND `+owner+` IS NOT NULL`)
	}
	m.s.releaseHeld(ctx, now.Add(2*time.Minute))
	require.Equal(t, 1, count("group_id", "flapping"))
	require.Zero(t, count("incident_id", "opened"), "the flapping group speaks for the member")
	m.s.releaseHeld(ctx, now.Add(3*time.Minute))
	require.Equal(t, 1, count("group_id", "flapping"), "announced once")
}

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/configsrc"
	"uptight.io/uptight/internal/notify"
	"uptight.io/uptight/internal/store"
)

func TestServiceAlertGroupingEndToEnd(t *testing.T) {
	ctx := context.Background()
	st := openDigestStore(t)
	rc := newReceiver(t)
	dir := t.TempDir()

	yaml := noQuiet + `
checks:
  - name: dsa-api
    type: http
    env: prod
    severity: critical
    fail_threshold: 1
    recovery_threshold: 1
    url: http://127.0.0.1:9/api
  - name: dsa-db
    type: tcp
    env: prod
    severity: critical
    fail_threshold: 1
    recovery_threshold: 1
    host: 127.0.0.1
    port: 9
  - name: dsa-web
    type: http
    env: prod
    severity: warning
    fail_threshold: 1
    recovery_threshold: 1
    url: http://127.0.0.1:9/web
services:
  - name: dsa
    display: DSA
    group_alerts: true
    members:
      checks: [dsa-api, dsa-db, dsa-web]
channels:
  - name: hook
    type: webhook
    url: ` + rc.URL + `
alert_rules:
  - name: all
    channels: [hook]
`
	writeConfig(t, dir, yaml)
	cfg, err := config.LoadDir(dir)
	require.NoError(t, err)
	_, err = config.Validate(cfg, config.ValidateOptions{})
	require.NoError(t, err)

	s := New(serverConfig(), st, configsrc.Dir{Path: dir})
	require.NoError(t, s.Apply(ctx, cfg, "rev1"))

	t0 := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	now := t0
	disp := &notify.Dispatcher{
		Store:   st,
		Senders: func() map[string]alert.Sender { return s.runtime().Senders },
		Now:     func() time.Time { return now },
	}

	// All 3 checks fail in one sweep before Dispatcher runs -> coalesced into one DSA DOWN alert.
	for i, name := range []string{"dsa-api", "dsa-db", "dsa-web"} {
		s.engine.HandleResult(ctx, name, check.Result{
			Status:  check.StatusDown,
			At:      t0.Add(time.Duration(i) * time.Second),
			Message: "connection refused",
		})
	}
	nSent, nFail, err := disp.RunOnce(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, nSent)
	require.Zero(t, nFail)

	require.Eventually(t, func() bool {
		rc.mu.Lock()
		defer rc.mu.Unlock()
		return len(rc.got) == 1
	}, waitFor, tick)

	rc.mu.Lock()
	first := rc.got[0]
	rc.mu.Unlock()
	require.Equal(t, alert.EventGrouped, first.Event)
	require.Equal(t, "DSA DOWN: 3 of 3 checks failing", alert.Title(first))
	require.NotNil(t, first.Group)
	require.Equal(t, "service", first.Group.Kind)
	require.Equal(t, "dsa", first.Group.Service)
	require.Equal(t, "DSA", first.Group.Display)
	require.Equal(t, 3, first.Group.Count)
	require.Equal(t, 3, first.Group.Total)

	// GET /api/v1/incidents exposes service group metadata cleanly.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/incidents?state=open", nil)
	req.Header.Set("Authorization", "Bearer "+testToken)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var list IncidentList
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &list))
	require.Len(t, list.Items, 3)
	for _, it := range list.Items {
		require.NotNil(t, it.Group)
		require.Equal(t, "service", it.Group.Kind)
		require.Equal(t, "dsa", it.Group.Service)
		require.Equal(t, "DSA", it.Group.Display)
	}

	// Recover dsa-web while dsa-api & dsa-db remain failing -> update: DSA DEGRADED: 2 of 3 checks failing.
	now = t0.Add(time.Minute)
	s.engine.HandleResult(ctx, "dsa-web", check.Result{Status: check.StatusUp, At: now, Message: "200 ok"})
	nSent, nFail, err = disp.RunOnce(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, nSent)
	require.Zero(t, nFail)
	require.Eventually(t, func() bool {
		rc.mu.Lock()
		defer rc.mu.Unlock()
		return len(rc.got) == 2
	}, waitFor, tick)
	rc.mu.Lock()
	second := rc.got[1]
	rc.mu.Unlock()
	require.Equal(t, alert.EventUpdated, second.Event)
	require.Equal(t, "DSA DEGRADED: 2 of 3 checks failing", alert.Title(second))

	// Recover dsa-api and dsa-db -> one RESOLVED at the end.
	now = t0.Add(5 * time.Minute)
	s.engine.HandleResult(ctx, "dsa-api", check.Result{Status: check.StatusUp, At: now, Message: "200 ok"})
	s.engine.HandleResult(ctx, "dsa-db", check.Result{Status: check.StatusUp, At: now.Add(time.Second), Message: "connected"})
	now = t0.Add(5*time.Minute + 2*time.Second)
	nSent, nFail, err = disp.RunOnce(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, nSent)
	require.Zero(t, nFail)
	require.Eventually(t, func() bool {
		rc.mu.Lock()
		defer rc.mu.Unlock()
		return len(rc.got) == 3
	}, waitFor, tick)
	rc.mu.Lock()
	third := rc.got[2]
	rc.mu.Unlock()
	require.Equal(t, alert.EventResolved, third.Event)
	require.Equal(t, "RESOLVED after 5m: DSA (3 checks)", alert.Title(third))

	// Muted failures are held and coalesce into one service group when the mute ends.
	now = t0.Add(10 * time.Minute)
	_, err = st.CreateMute(ctx, store.Mute{
		Kind: "service", Target: "dsa", Reason: "deploy", CreatedBy: "alice",
		StartsAt: now, EndsAt: now.Add(time.Minute), CreatedAt: now,
	})
	require.NoError(t, err)
	require.NoError(t, s.reloadMutes(ctx))
	for _, name := range []string{"dsa-api", "dsa-db"} {
		s.engine.HandleResult(ctx, name, check.Result{Status: check.StatusDown, At: now.Add(5 * time.Second), Message: "down"})
	}
	nSent, _, err = disp.RunOnce(ctx)
	require.NoError(t, err)
	require.Zero(t, nSent, "muted checks must hold notifications")

	now = now.Add(2 * time.Minute)
	s.releaseHeld(ctx, now)
	nSent, nFail, err = disp.RunOnce(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, nSent)
	require.Zero(t, nFail)
	require.Eventually(t, func() bool {
		rc.mu.Lock()
		defer rc.mu.Unlock()
		return len(rc.got) == 4
	}, waitFor, tick)
	rc.mu.Lock()
	fourth := rc.got[3]
	rc.mu.Unlock()
	require.Equal(t, alert.EventGrouped, fourth.Event)
	require.Equal(t, "DSA DEGRADED: 2 of 3 checks failing", alert.Title(fourth))
}

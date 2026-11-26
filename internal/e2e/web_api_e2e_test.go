package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/configsrc"
	"uptight.io/uptight/internal/edition"
	"uptight.io/uptight/internal/edition/editiontest"
	"uptight.io/uptight/internal/server"
	"uptight.io/uptight/internal/store"
	"uptight.io/uptight/internal/testutil"
)

// webUser is the SSO identity every API call of the web e2e test carries.
const webUser = "e2e"

// webConfig is the git config of the web e2e test: a webhook channel, a
// catch-all rule that reminds every second, fast defaults and the extra
// checks (%[2]s) of a later revision.
const webConfig = `defaults:
  config_quiet: 0s # these tests expect alerts at once after a reload
  interval: 200ms
  fail_threshold: 2
  recovery_threshold: 2
channels:
  - name: hook
    type: webhook
    url: %[1]s
alert_rules:
  - name: all
    channels: [hook]
    remind_every: 1s
%[2]s`

// target is an HTTP endpoint whose status code can be switched.
type target struct {
	*httptest.Server
	code atomic.Int32
}

func newTarget(t *testing.T, code int) *target {
	t.Helper()
	tg := &target{}
	tg.code.Store(int32(code))
	tg.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(int(tg.code.Load()))
	}))
	t.Cleanup(tg.Close)
	return tg
}

// webCentral is a running central server behind a plain HTTP front end,
// configured from a git directory it can rewrite.
type webCentral struct {
	srv     *httptest.Server
	dir     string
	hookURL string
}

func startWebCentral(t *testing.T, hookURL string) *webCentral {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, testutil.NewDB(t))
	require.NoError(t, err)
	t.Cleanup(st.Close)

	c := &webCentral{dir: t.TempDir(), hookURL: hookURL}
	c.writeConfig(t, "")
	sc := &config.ServerConfig{
		Listen:    "127.0.0.1:0",
		APIToken:  apiToken,
		PublicURL: "https://uptight.example.com",
		Config:    config.ConfigSource{Dir: c.dir, Poll: config.Duration{Duration: time.Hour}},
		Retention: config.RetentionConfig{
			Raw:    config.Duration{Duration: 720 * time.Hour},
			Hourly: config.Duration{Duration: 9600 * time.Hour},
		},
	}
	s := server.New(sc, st, configsrc.Dir{Path: c.dir})
	s.DispatchInterval = 50 * time.Millisecond
	s.SweepInterval = 100 * time.Millisecond
	s.ReminderInterval = 100 * time.Millisecond

	rctx, cancel := context.WithCancel(ctx)
	runErr := make(chan error, 1)
	go func() { runErr <- s.Run(rctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-runErr:
			require.NoError(t, err)
		case <-time.After(15 * time.Second):
			t.Error("central did not stop")
		}
	})
	// Serving is true until Run has built its elector; a live lease on this
	// fresh database means it has.
	require.Eventually(t, func() bool {
		l, ok, err := st.LeaseInfo(ctx)
		return err == nil && ok && l.Valid() && s.Serving()
	}, 10*time.Second, 20*time.Millisecond)

	c.srv = httptest.NewServer(s.Handler())
	t.Cleanup(c.srv.Close)
	return c
}

// writeConfig writes the git config.yaml with checks appended.
func (c *webCentral) writeConfig(t *testing.T, checks string) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(c.dir, "config.yaml"),
		[]byte(fmt.Sprintf(webConfig, c.hookURL, checks)), 0o600))
}

// webAPI sends an API request as the SSO user webUser, with body (if not
// nil) as JSON, and returns the status code and the response body.
func (c *webCentral) webAPI(t *testing.T, method, path string, body any) (int, []byte) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		require.NoError(t, err)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.srv.URL+path, rd)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+apiToken)
	req.Header.Set("X-Forwarded-User", webUser)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.srv.Client().Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, out
}

// webGet decodes the 200 response of GET path into v; it reports false on
// any other answer.
func (c *webCentral) webGet(t *testing.T, path string, v any) bool {
	t.Helper()
	code, body := c.webAPI(t, http.MethodGet, path, nil)
	return code == http.StatusOK && json.Unmarshal(body, v) == nil
}

// webList is the envelope of the API's new list endpoints.
type webList[T any] struct {
	Items      []T     `json:"items"`
	NextCursor *string `json:"next_cursor"`
}

// openIncident returns the open incident of check, if there is one.
func (c *webCentral) openIncident(t *testing.T, check string) (server.IncidentView, bool) {
	t.Helper()
	var list webList[server.IncidentView]
	if !c.webGet(t, "/api/v1/incidents?state=open&check="+check, &list) || len(list.Items) != 1 {
		return server.IncidentView{}, false
	}
	return list.Items[0], true
}

func TestUIConfigMuteAckFlow(t *testing.T) {
	editiontest.With(t, edition.AuditLog)
	rc := newReceiver(t)
	bad := newTarget(t, http.StatusInternalServerError)
	good := newTarget(t, http.StatusOK)
	flaky := newTarget(t, http.StatusOK)
	c := startWebCentral(t, rc.URL)
	// The runtime is live once the git channel is listed.
	eventually(t, func() bool {
		var list webList[server.ConfigObjectView]
		return c.webGet(t, "/api/v1/config/channels", &list) && len(list.Items) == 1
	}, "central applies its config")

	// 1. A UI check against bad opens exactly one incident.
	code, body := c.webAPI(t, http.MethodPost, "/api/v1/config/checks",
		map[string]string{"spec": "name: ui-web\ntype: http\nenv: prod\nseverity: critical\nurl: " + bad.URL + "\n"})
	require.Equal(t, http.StatusCreated, code, string(body))
	eventually(t, func() bool { return len(rc.events("ui-web", alert.EventOpened)) == 1 }, "opened for ui-web")
	var detail server.CheckDetail
	eventually(t, func() bool {
		return c.webGet(t, "/api/v1/checks/ui-web", &detail) && detail.Ownership.Owner == "ui"
	}, "ui-web is owned by the UI")
	checkID := detail.Check.ID
	require.NotZero(t, checkID)

	// 2. Reminders arrive until the incident is acknowledged, then stop.
	eventually(t, func() bool { return len(rc.events("ui-web", alert.EventReminder)) >= 1 }, "reminder for ui-web")
	inc, ok := c.openIncident(t, "ui-web")
	require.True(t, ok, "ui-web has an open incident")
	var acked server.IncidentView
	code, body = c.webAPI(t, http.MethodPost, "/api/v1/incidents/"+strconv.FormatInt(inc.ID, 10)+"/ack", nil)
	require.Equal(t, http.StatusOK, code, string(body))
	require.NoError(t, json.Unmarshal(body, &acked))
	require.Equal(t, webUser, acked.AckedBy)
	time.Sleep(500 * time.Millisecond) // one reminder may have been in flight
	reminders := len(rc.events("ui-web", alert.EventReminder))
	time.Sleep(3 * time.Second)
	require.Len(t, rc.events("ui-web", alert.EventReminder), reminders, "no reminder after the ack")

	// 3. Git gains ui-web (now against good) and flaky: git wins.
	c.writeConfig(t, fmt.Sprintf(`checks:
  - name: ui-web
    type: http
    env: prod
    severity: critical
    url: %s
  - name: flaky
    type: http
    env: prod
    severity: critical
    url: %s
`, good.URL, flaky.URL))
	var reload server.ReloadResult
	code, body = c.webAPI(t, http.MethodPost, "/api/v1/config/reload", nil)
	require.Equal(t, http.StatusOK, code, string(body))
	require.NoError(t, json.Unmarshal(body, &reload))
	require.True(t, reload.Applied, string(body))
	eventually(t, func() bool {
		var notices webList[server.NoticeView]
		return c.webGet(t, "/api/v1/config/notices", &notices) && len(notices.Items) == 1 &&
			notices.Items[0].Kind == "checks" && notices.Items[0].Name == "ui-web"
	}, "one notice for ui-web")
	eventually(t, func() bool {
		var d server.CheckDetail
		return c.webGet(t, "/api/v1/checks/ui-web", &d) && d.Ownership.Owner == "git" && d.Check.ID == checkID
	}, "git owns ui-web and keeps its row")
	eventually(t, func() bool { return len(rc.events("ui-web", alert.EventResolved)) == 1 }, "resolved for ui-web")

	// 4. A UI check named like a git check is refused.
	code, body = c.webAPI(t, http.MethodPost, "/api/v1/config/checks",
		map[string]string{"spec": "name: ui-web\ntype: http\nenv: prod\nseverity: critical\nurl: " + bad.URL + "\n"})
	require.Equal(t, http.StatusConflict, code, string(body))
	require.JSONEq(t, `{"error":"name \"ui-web\" is managed in git (config.yaml)"}`, string(body))

	// 5. flaky is up and nothing was sent for it. Muted, it goes down: the
	// incident opens held and is announced only when the mute ends.
	eventually(t, func() bool {
		var d server.CheckDetail
		return c.webGet(t, "/api/v1/checks/flaky", &d) && d.Check.Status == check.StatusUp
	}, "flaky is up")
	require.Empty(t, rc.events("flaky", alert.EventOpened))
	var mute server.MuteView
	code, body = c.webAPI(t, http.MethodPost, "/api/v1/mutes",
		map[string]string{"kind": "check", "target": "flaky", "duration": "1h"})
	require.Equal(t, http.StatusCreated, code, string(body))
	require.NoError(t, json.Unmarshal(body, &mute))
	flaky.code.Store(http.StatusInternalServerError)
	eventually(t, func() bool {
		inc, ok := c.openIncident(t, "flaky")
		return ok && inc.Held
	}, "flaky opens held")
	time.Sleep(time.Second)
	require.Empty(t, rc.events("flaky", alert.EventOpened), "no opened while muted")
	code, body = c.webAPI(t, http.MethodDelete, "/api/v1/mutes/"+strconv.FormatInt(mute.ID, 10), nil)
	require.Equal(t, http.StatusNoContent, code, string(body))
	eventually(t, func() bool { return len(rc.events("flaky", alert.EventOpened)) == 1 }, "opened for flaky at mute end")
	time.Sleep(500 * time.Millisecond)
	require.Len(t, rc.events("flaky", alert.EventOpened), 1, "the held open is sent once")

	// 6. The audit log holds every action with its actor.
	var audit webList[server.AuditView]
	eventually(t, func() bool { return c.webGet(t, "/api/v1/audit?limit=50", &audit) }, "audit log")
	actors := map[string][]string{}
	for _, e := range audit.Items {
		if e.Action == "config.reload" && e.Target != reload.Revision {
			continue // the startup reload
		}
		actors[e.Action] = append(actors[e.Action], e.Actor)
	}
	for _, action := range []string{"config.create", "incident.ack", "config.reload", "mute.create", "mute.end"} {
		require.Equal(t, []string{webUser}, actors[action], action)
	}
	require.Equal(t, []string{"git"}, actors["config.retired_by_git"])
}

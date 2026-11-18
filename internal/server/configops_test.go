package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/agents"
	"github.com/brandonmc21/uptight/internal/alert"
	"github.com/brandonmc21/uptight/internal/config"
	"github.com/brandonmc21/uptight/internal/configsrc"
	"github.com/brandonmc21/uptight/internal/notify"
	"github.com/brandonmc21/uptight/internal/secrets"
	"github.com/brandonmc21/uptight/internal/testutil"
)

func urlCheckSpec(name, severity, url string) string {
	return "name: " + name + "\ntype: http\nenv: prod\nseverity: " + severity + "\nurl: " + url + "\n"
}

func testStatus(t *testing.T, body string) string {
	t.Helper()
	var v struct {
		Status string `json:"status"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &v), body)
	return v.Status
}

func TestTestNowLiveAndDraft(t *testing.T) {
	bad := newTarget(t, http.StatusInternalServerError)
	e := newConfigEnvYAML(t, func(string) string {
		return configYAML([]string{checkYAML("site", bad.URL)}, "http://127.0.0.1:1", catchAll)
	})
	code, body := e.do(t, http.MethodPost, "/api/v1/config/checks", specBody(t, urlCheckSpec("ui-a", "info", e.tg.URL+"/")))
	require.Equal(t, http.StatusCreated, code, body)

	code, body = e.do(t, http.MethodPost, "/api/v1/checks/site/test", "")
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, "down", testStatus(t, body))
	var res map[string]any
	require.NoError(t, json.Unmarshal([]byte(body), &res))
	for _, k := range []string{"status", "message", "latency_ms", "at", "steps", "certs"} {
		require.Contains(t, res, k)
	}

	code, body = e.do(t, http.MethodPost, "/api/v1/config/checks/test", specBody(t, urlCheckSpec("fresh", "info", e.tg.URL+"/")))
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, "up", testStatus(t, body))

	edit := urlCheckSpec("ui-a", "critical", e.tg.URL+"/")
	code, body = e.do(t, http.MethodPost, "/api/v1/config/checks/test",
		string(mustJSON(t, map[string]string{"spec": edit, "replace": "ui-a"})))
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, "up", testStatus(t, body))
	code, body = e.do(t, http.MethodPost, "/api/v1/config/checks/test", specBody(t, edit))
	require.Equal(t, http.StatusUnprocessableEntity, code, body)

	code, body = e.do(t, http.MethodPost, "/api/v1/checks/uptight-config/test", "")
	require.Equal(t, http.StatusConflict, code, body)
	require.JSONEq(t, `{"error":"internal checks cannot be tested"}`, body)
	code, body = e.do(t, http.MethodPost, "/api/v1/checks/nope/test", "")
	require.Equal(t, http.StatusNotFound, code, body)
	require.JSONEq(t, `{"error":"check not found"}`, body)

	rows := auditRows(t, e.st, "check.test")
	require.Len(t, rows, 3)
	for _, r := range rows {
		require.Equal(t, "alice", r.Actor)
		require.Equal(t, "check", r.TargetKind)
	}
	require.Equal(t, "site", rows[0].Target)
	require.Equal(t, map[string]any{"status": "down", "draft": false, "secrets": []any{}}, auditDetail(t, rows[0]))
	require.Equal(t, true, auditDetail(t, rows[1])["draft"])
}

// liveWorker enrolls agent id as host reporting version, pushes pm2 worker
// and waits for its check to be live. It returns the agent key.
func liveWorker(t *testing.T, e *agentEnv, id, host, version string) string {
	t.Helper()
	key := e.enroll(t, id, host)
	req := pushReq(id, host, []agentproto.InventoryItem{pm2("worker")})
	req.Version = version
	e.push(t, key, req)
	require.Eventually(t, func() bool {
		_, ok := e.s.manager.Registry().Get(host + ":pm2:worker")
		return ok
	}, waitFor, tick)
	return key
}

func TestRunNowQueuesAgentCheck(t *testing.T) {
	e := newAgentEnv(t)
	key := liveWorker(t, e, agentID(1), "web1", "1.0.0")

	before := time.Now()
	code, body := admin(t, http.MethodPost, e.url+"/api/v1/checks/web1:pm2:worker/test", "", "X-Forwarded-User", "alice")
	require.Equal(t, http.StatusAccepted, code, body)
	var v RunNowView
	require.NoError(t, json.Unmarshal([]byte(body), &v))
	require.True(t, v.Queued)
	require.Equal(t, "web1", v.Host)
	require.Equal(t, agentID(1), v.AgentID)
	require.Equal(t, "0.3.8", v.RunNowSince)
	require.Equal(t, int64(40000), v.ExpectedWithinMS, "2 x 15s push interval + the 10s default timeout")
	require.False(t, v.QueuedAt.Before(before), v.QueuedAt)
	require.False(t, v.QueuedAt.After(time.Now()), v.QueuedAt)

	rows := auditRows(t, e.st, "check.run_now")
	require.Len(t, rows, 1)
	require.Equal(t, "alice", rows[0].Actor)
	require.Equal(t, "check", rows[0].TargetKind)
	require.Equal(t, "web1:pm2:worker", rows[0].Target)
	require.JSONEq(t, `{"host":"web1","agent_id":"`+agentID(1)+`"}`, string(rows[0].Detail))
	require.Empty(t, auditRows(t, e.st, "check.test"))

	req := pushReq(agentID(1), "web1", []agentproto.InventoryItem{pm2("worker")})
	require.Equal(t, []string{"web1:pm2:worker"}, e.push(t, key, req).RunNow)
	code, body = e.pushRaw(t, key, req)
	require.Equal(t, http.StatusOK, code, body)
	require.NotContains(t, body, `"run_now"`)
}

func TestRunNowRefusals(t *testing.T) {
	post := func(t *testing.T, e *agentEnv, name string) (int, string) {
		t.Helper()
		return admin(t, http.MethodPost, e.url+"/api/v1/checks/"+name+"/test", "", "X-Forwarded-User", "alice")
	}
	conflict := func(t *testing.T, e *agentEnv, name, msg string) {
		t.Helper()
		code, body := post(t, e, name)
		require.Equal(t, http.StatusConflict, code, body)
		require.JSONEq(t, string(mustJSON(t, errorBody(msg))), body)
		require.Empty(t, auditRows(t, e.st, "check.run_now"))
	}

	t.Run("shared", func(t *testing.T) {
		e := newAgentEnv(t)
		liveWorker(t, e, agentID(1), "web1", "1.0.0")
		liveWorker(t, e, agentID(2), "web2", "0.3.7")
		t.Run("heartbeat", func(t *testing.T) {
			conflict(t, e, "web1:agent",
				"the heartbeat check is updated by every push from agent web1; there is nothing to run")
		})
		t.Run("old agent", func(t *testing.T) {
			conflict(t, e, "web2:pm2:worker", "agent web2 runs 0.3.7; Run now needs 0.3.8 or newer")
		})
		t.Run("unknown", func(t *testing.T) {
			code, body := post(t, e, "nope")
			require.Equal(t, http.StatusNotFound, code, body)
			require.JSONEq(t, `{"error":"check not found"}`, body)
		})
	})

	t.Run("silent", func(t *testing.T) {
		clk := newFakeClock()
		e := newAgentEnvExtra(t, "", clk.Now)
		liveWorker(t, e, agentID(1), "web1", "1.0.0")
		clk.Advance(46 * time.Second)
		conflict(t, e, "web1:pm2:worker", "agent web1 is silent (last seen 46s ago); it cannot run checks now")
	})

	t.Run("revoked", func(t *testing.T) {
		e := newAgentEnv(t)
		liveWorker(t, e, agentID(1), "web1", "1.0.0")
		code, body := admin(t, http.MethodPost, e.url+"/api/v1/agents/"+agentID(1)+"/revoke", "")
		require.Less(t, code, 300, body)
		_, live := e.s.manager.Registry().Get("web1:pm2:worker")
		require.False(t, live)
		require.True(t, e.s.manager.Owns("web1:pm2:worker"))
		conflict(t, e, "web1:pm2:worker", "agent web1 is revoked; it cannot run checks now")
	})

	t.Run("retired", func(t *testing.T) {
		e := newAgentEnv(t)
		liveWorker(t, e, agentID(1), "web1", "1.0.0")
		code, body := admin(t, http.MethodDelete, e.url+"/api/v1/agents/"+agentID(1), "")
		require.Less(t, code, 300, body)
		conflict(t, e, "web1:pm2:worker", "agent web1 is retired; it cannot run checks now")
	})
}

func TestChannelSendTest(t *testing.T) {
	t.Setenv("UPTIGHT_SECRET_DEADKEY", "dead-secret-value")
	rc := newReceiver(t)
	e := newConfigEnvYAML(t, func(tgURL string) string {
		return "checks:\n" + checkYAML("site", tgURL) + fmt.Sprintf(`channels:
  - name: hook
    type: webhook
    url: %s
  - name: dead
    type: webhook
    url: http://127.0.0.1:9/${secret:deadkey}
alert_rules:
%s`, rc.URL, catchAll)
	})

	code, body := e.do(t, http.MethodPost, "/api/v1/config/channels/hook/test", "")
	require.Equal(t, http.StatusOK, code, body)
	require.JSONEq(t, `{"ok":true}`, body)
	n, ok := rc.find("uptight-test", alert.EventTest)
	require.True(t, ok)
	require.Equal(t, "Test notification from Uptight (sent by alice)", n.Message)
	require.Equal(t, "info", n.Severity)
	require.Equal(t, "up", n.Level.String())

	code, body = e.do(t, http.MethodPost, "/api/v1/config/channels/dead/test", "")
	require.Equal(t, http.StatusOK, code, body)
	var res struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &res))
	require.False(t, res.OK)
	require.NotEmpty(t, res.Error)
	require.NotContains(t, body, "dead-secret-value")

	code, body = e.do(t, http.MethodPost, "/api/v1/config/channels/nope/test", "")
	require.Equal(t, http.StatusNotFound, code, body)
	require.JSONEq(t, `{"error":"channel not found"}`, body)

	rows := auditRows(t, e.st, "channel.test")
	require.Len(t, rows, 2)
	require.Equal(t, "alice", rows[0].Actor)
	require.Equal(t, "hook", rows[0].Target)
	require.Equal(t, "dead", rows[1].Target)
	require.Equal(t, false, auditDetail(t, rows[1])["ok"])
	require.NotContains(t, string(rows[1].Detail), "dead-secret-value")
}

func TestChannelSendTestScrubsLiterals(t *testing.T) {
	bad := newTarget(t, http.StatusInternalServerError)
	e := newConfigEnvYAML(t, func(string) string {
		return configYAML([]string{checkYAML("site", bad.URL)}, "http://127.0.0.1:9/hook?k=literal", catchAll)
	})
	ctx := context.Background()

	code, body := e.do(t, http.MethodPost, "/api/v1/config/channels/hook/test", "")
	require.Equal(t, http.StatusOK, code, body)
	require.Contains(t, body, `"ok":false`)
	require.NotContains(t, body, "literal")
	rows := auditRows(t, e.st, "channel.test")
	require.Len(t, rows, 1)
	require.NotEmpty(t, auditDetail(t, rows[0])["error"])
	require.NotContains(t, string(rows[0].Detail), "literal")

	// The site check goes down and its notification fails to deliver.
	disp := &notify.Dispatcher{
		Store:    e.st,
		Senders:  func() map[string]alert.Sender { return e.s.runtime().Senders },
		Scrubber: func() *secrets.Scrubber { return e.s.runtime().Scrubber },
	}
	require.Eventually(t, func() bool {
		var n int
		if err := e.st.Pool().QueryRow(ctx, `SELECT count(*) FROM outbox`).Scan(&n); err != nil {
			return false
		}
		return n > 0
	}, waitFor, tick)
	_, _, err := disp.RunOnce(ctx)
	require.NoError(t, err)
	hook := findView(t, e.list(t, "channels"), "hook")
	require.NotNil(t, hook.Health)
	require.NotEmpty(t, hook.Health.LastError)
	require.NotContains(t, hook.Health.LastError, "literal")
}

func TestConfigSecretNamesAudited(t *testing.T) {
	t.Setenv("UPTIGHT_SECRET_TOK", "tok-secret-value")
	e := newConfigEnv(t)
	spec := urlCheckSpec("sec", "info", e.tg.URL+"/?k=${secret:tok}")

	code, body := e.do(t, http.MethodPost, "/api/v1/config/checks", specBody(t, spec))
	require.Equal(t, http.StatusCreated, code, body)
	rows := auditRows(t, e.st, "config.create")
	require.Len(t, rows, 1)
	require.Equal(t, []any{"tok"}, auditDetail(t, rows[0])["secrets"])
	require.NotContains(t, string(rows[0].Detail), "tok-secret-value")

	code, body = e.do(t, http.MethodPost, "/api/v1/config/checks/test",
		string(mustJSON(t, map[string]string{"spec": spec, "replace": "sec"})))
	require.Equal(t, http.StatusOK, code, body)
	require.NotContains(t, body, "tok-secret-value")
	rows = auditRows(t, e.st, "check.test")
	require.Len(t, rows, 1)
	require.Equal(t, []any{"tok"}, auditDetail(t, rows[0])["secrets"])
	require.NotContains(t, string(rows[0].Detail), "tok-secret-value")
}

func TestConfigStatusAndRevisions(t *testing.T) {
	ctx := context.Background()
	tg := newTarget(t, http.StatusOK)
	st := openStore(t, testutil.NewDB(t))
	dir := t.TempDir()
	content := configYAML([]string{checkYAML("site", tg.URL)}, "http://127.0.0.1:1", catchAll)
	writeConfig(t, dir, content)
	src := configsrc.Dir{Path: dir}
	s := newTestServer(t, st, src)
	require.NoError(t, s.Apply(ctx, loadConfig(t, content), "rev1"))
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)
	e := &cfgEnv{s: s, st: st, dir: dir, src: src, tg: tg, url: hs.URL}

	type statusView struct {
		Source struct {
			Type   string `json:"type"`
			URL    string `json:"url"`
			Branch string `json:"branch"`
			Dir    string `json:"dir"`
			PollMS int64  `json:"poll_ms"`
		} `json:"source"`
		Live struct {
			Revision  string  `json:"revision"`
			AppliedAt *string `json:"applied_at"`
		} `json:"live"`
		LastReload struct {
			At            *string  `json:"at"`
			Trigger       string   `json:"trigger"`
			Revision      string   `json:"revision"`
			Applied       bool     `json:"applied"`
			Problems      []string `json:"problems"`
			FetchFailures int      `json:"fetch_failures"`
		} `json:"last_reload"`
		Warnings      []string       `json:"warnings"`
		UptightConfig map[string]any `json:"uptight_config"`
		UIObjects     map[string]int `json:"ui_objects"`
		Notices       int            `json:"notices"`
	}
	getStatus := func() statusView {
		code, body := e.do(t, http.MethodGet, "/api/v1/config/status", "")
		require.Equal(t, http.StatusOK, code, body)
		var v statusView
		require.NoError(t, json.Unmarshal([]byte(body), &v), body)
		return v
	}
	type revView struct {
		ID        int64    `json:"id"`
		Revision  string   `json:"revision"`
		Applied   bool     `json:"applied"`
		Problems  []string `json:"problems"`
		CreatedAt string   `json:"created_at"`
	}
	getRevs := func(q string) (int, []revView, string) {
		code, body := e.do(t, http.MethodGet, "/api/v1/config/revisions"+q, "")
		var l listResponse[revView]
		if code == http.StatusOK {
			require.NoError(t, json.Unmarshal([]byte(body), &l), body)
			require.Contains(t, body, `"next_cursor":null`)
		}
		return code, l.Items, body
	}

	// 1. Apply records no revision row.
	v := getStatus()
	require.Equal(t, "rev1", v.Live.Revision)
	require.Nil(t, v.Live.AppliedAt)
	require.Equal(t, "dir", v.Source.Type)
	require.Contains(t, v.UIObjects, "checks")
	require.Zero(t, v.UIObjects["checks"])
	require.Zero(t, v.Notices)
	require.NotNil(t, v.Warnings)
	require.Contains(t, v.UptightConfig, "status")
	code, items, body := getRevs("")
	require.Equal(t, http.StatusOK, code, body)
	require.Contains(t, body, `"items":[]`)
	require.Empty(t, items)

	// 2. A git check takes over a UI check.
	code, body = e.do(t, http.MethodPost, "/api/v1/config/checks", specBody(t, checkSpec("dup", "info")))
	require.Equal(t, http.StatusCreated, code, body)
	writeConfig(t, dir, configYAML([]string{checkYAML("site", tg.URL), checkYAML("dup", tg.URL)}, "http://127.0.0.1:1", catchAll))
	code, body = e.do(t, http.MethodPost, "/api/v1/config/reload", "")
	require.Equal(t, http.StatusOK, code, body)
	var rr ReloadResult
	require.NoError(t, json.Unmarshal([]byte(body), &rr))
	require.True(t, rr.Applied, body)

	code, items, body = getRevs("")
	require.Equal(t, http.StatusOK, code, body)
	require.NotEmpty(t, items)
	require.True(t, items[0].Applied)
	require.Equal(t, rr.Revision, items[0].Revision)
	require.NotNil(t, items[0].Problems)
	require.NotEmpty(t, items[0].CreatedAt)
	v = getStatus()
	require.Equal(t, rr.Revision, v.Live.Revision)
	require.NotNil(t, v.Live.AppliedAt)
	require.Equal(t, "api", v.LastReload.Trigger)
	require.Equal(t, rr.Revision, v.LastReload.Revision)
	require.True(t, v.LastReload.Applied)
	require.NotNil(t, v.LastReload.At)
	require.Equal(t, 1, v.Notices)
	code, items, body = getRevs("?limit=1")
	require.Equal(t, http.StatusOK, code, body)
	require.Len(t, items, 1)
	code, _, body = getRevs("?limit=0")
	require.Equal(t, http.StatusBadRequest, code, body)
	require.JSONEq(t, `{"error":"invalid limit"}`, body)

	// 3. Notices.
	type noticeView struct {
		ID        int64   `json:"id"`
		Kind      string  `json:"kind"`
		Name      string  `json:"name"`
		File      string  `json:"file"`
		Revision  string  `json:"revision"`
		RetiredAt *string `json:"retired_at"`
	}
	getNotices := func() []noticeView {
		code, body := e.do(t, http.MethodGet, "/api/v1/config/notices", "")
		require.Equal(t, http.StatusOK, code, body)
		require.Contains(t, body, `"next_cursor":null`)
		var l listResponse[noticeView]
		require.NoError(t, json.Unmarshal([]byte(body), &l), body)
		return l.Items
	}
	ns := getNotices()
	require.Len(t, ns, 1)
	require.Equal(t, "checks", ns[0].Kind)
	require.Equal(t, "dup", ns[0].Name)
	require.Equal(t, "config.yaml", ns[0].File)
	require.Equal(t, rr.Revision, ns[0].Revision)
	require.NotNil(t, ns[0].RetiredAt)

	path := fmt.Sprintf("/api/v1/config/notices/%d/dismiss", ns[0].ID)
	code, body = e.do(t, http.MethodPost, path, "")
	require.Equal(t, http.StatusNoContent, code, body)
	code, body = e.do(t, http.MethodPost, path, "")
	require.Equal(t, http.StatusNotFound, code, body)
	require.Empty(t, getNotices())
	require.Contains(t, mustGet(t, e, "/api/v1/config/notices"), `"items":[]`)
	require.Len(t, auditRows(t, st, "notice.dismiss"), 1)
	code, body = e.do(t, http.MethodPost, "/api/v1/config/notices/abc/dismiss", "")
	require.Equal(t, http.StatusBadRequest, code, body)
}

func mustGet(t *testing.T, e *cfgEnv, path string) string {
	t.Helper()
	code, body := e.do(t, http.MethodGet, path, "")
	require.Equal(t, http.StatusOK, code, body)
	return body
}

func TestConfigStatusSourceStripsUserinfo(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	sc := serverConfig()
	sc.Config.Git = &config.GitSource{URL: "https://bob:hunter2@git.example.com/org/repo.git", Branch: "main"}
	s := New(sc, st, configsrc.Dir{Path: t.TempDir()})
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)
	code, body := admin(t, http.MethodGet, hs.URL+"/api/v1/config/status", "")
	require.Equal(t, http.StatusOK, code, body)
	require.NotContains(t, body, "hunter2")
	require.NotContains(t, body, "bob")
	require.Contains(t, body, `"url":"https://git.example.com/org/repo.git"`)
	require.Contains(t, body, `"type":"git"`)
	require.Contains(t, body, `"branch":"main"`)
}

func TestTestDraftWithoutRuntime(t *testing.T) {
	s := New(serverConfig(), openStore(t, testutil.NewDB(t)), configsrc.Dir{Path: t.TempDir()})
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)
	liveCode, liveBody := admin(t, http.MethodPost, hs.URL+"/api/v1/checks/site/test", "")
	require.Equal(t, http.StatusInternalServerError, liveCode, liveBody)
	require.JSONEq(t, `{"error":"internal error"}`, liveBody)
	code, body := admin(t, http.MethodPost, hs.URL+"/api/v1/config/checks/test",
		specBody(t, urlCheckSpec("fresh", "info", "https://example.invalid/")))
	require.Equal(t, liveCode, code, body)
	require.JSONEq(t, liveBody, body)
}

// failingSource is a Dir whose Fetch fails with err while err is set.
type failingSource struct {
	configsrc.Dir
	err error
}

func (f *failingSource) Fetch(ctx context.Context) (string, string, error) {
	if f.err != nil {
		return "", "", f.err
	}
	return f.Dir.Fetch(ctx)
}

func TestFetchErrorHidesCredentials(t *testing.T) {
	tg := newTarget(t, http.StatusOK)
	st := openStore(t, testutil.NewDB(t))
	dir := t.TempDir()
	writeConfig(t, dir, configYAML([]string{checkYAML("site", tg.URL)}, "http://127.0.0.1:1", catchAll))
	src := &failingSource{Dir: configsrc.Dir{Path: dir}}
	s := newTestServer(t, st, src)
	ctx := context.Background()
	require.True(t, s.Reload(ctx, false).Applied)
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)

	src.err = errors.New("fatal: unable to access 'https://u:s3cret@git.example/x.git/': could not resolve host")
	res := s.Reload(ctx, false)
	require.False(t, res.Applied)
	require.Len(t, res.Problems, 1)
	require.NotContains(t, res.Problems[0], "s3cret")
	require.NotContains(t, res.Problems[0], "u:")

	code, body := admin(t, http.MethodGet, hs.URL+"/api/v1/config/status", "")
	require.Equal(t, http.StatusOK, code, body)
	require.NotContains(t, body, "s3cret")
	var v ConfigStatusView
	require.NoError(t, json.Unmarshal([]byte(body), &v), body)
	require.Equal(t, 1, v.LastReload.FetchFailures)
	require.Equal(t, "fatal: unable to access 'https://git.example/x.git/': could not resolve host", v.LastReload.LastFetchError)
	require.NotContains(t, v.LastReload.LastFetchError, "u:")
}

func TestStripUserinfo(t *testing.T) {
	for in, want := range map[string]string{
		"https://u:s3cret@git.example/x.git":      "https://git.example/x.git",
		"ssh://git@host:22/repo and http://a@b/c": "ssh://host:22/repo and http://b/c",
		"git+https://tok:p@ss@host/x 'h://x@y'":   "git+https://host/x 'h://y'",
		"no url here, mail bob@example.com":       "no url here, mail bob@example.com",
		"https://host/path@v1 stays":              "https://host/path@v1 stays",
	} {
		require.Equal(t, want, stripUserinfo(in), in)
	}
}

func TestUIWriteUpdatesStatusWarnings(t *testing.T) {
	const noCatchAll = "  - name: prod\n    match: {env: prod}\n    channels: [hook]\n"
	e := newConfigEnvYAML(t, func(tgURL string) string {
		return configYAML([]string{checkYAML("site", tgURL)}, "http://127.0.0.1:1", noCatchAll)
	})
	const warning = "alert_rules: no rule with an empty match; uptight's own alerts will go to every channel"
	warnings := func() []string {
		var v ConfigStatusView
		require.NoError(t, json.Unmarshal([]byte(mustGet(t, e, "/api/v1/config/status")), &v))
		return v.Warnings
	}
	require.Equal(t, []string{warning}, warnings())

	code, body := e.do(t, http.MethodPost, "/api/v1/config/alert-rules", specBody(t, "name: all\nchannels: [hook]\n"))
	require.Equal(t, http.StatusCreated, code, body)
	require.Equal(t, []string{}, warnings(), "the UI catch-all rule clears the warning")

	code, body = e.do(t, http.MethodDelete, "/api/v1/config/alert-rules/all", "")
	require.Equal(t, http.StatusNoContent, code, body)
	require.Equal(t, []string{warning}, warnings(), "deleting it brings the warning back")
}

// TestConfigStatusMCP: config status names the MCP tokens, never their values.
func TestConfigStatusMCP(t *testing.T) {
	mcpOf := func(body string) string {
		t.Helper()
		var v struct {
			MCP json.RawMessage `json:"mcp"`
		}
		require.NoError(t, json.Unmarshal([]byte(body), &v), body)
		return string(v.MCP)
	}
	e := newConfigEnv(t)
	code, body := get(t, e.url+"/api/v1/config/status", testToken)
	require.Equal(t, http.StatusOK, code, body)
	require.JSONEq(t, `{"enabled":true,"tokens":["test"]}`, mcpOf(body))
	require.NotContains(t, body, testMCPToken)

	off := newConfigEnv(t)
	off.s.sc.MCP = config.MCPConfig{}
	hs := httptest.NewServer(off.s.Handler())
	t.Cleanup(hs.Close)
	code, body = get(t, hs.URL+"/api/v1/config/status", testToken)
	require.Equal(t, http.StatusOK, code, body)
	require.JSONEq(t, `{"enabled":false,"tokens":[]}`, mcpOf(body))
}

// probeTestNow posts a Test now of billing-internal as alice.
func probeTestNow(t *testing.T, e *agentEnv) (int, string) {
	t.Helper()
	return admin(t, http.MethodPost, e.url+"/api/v1/checks/"+probeName+"/test", "", "X-Forwarded-User", "alice")
}

// qaAgent enrolls agent n as host at version 1.0.0 and pushes once, stamped
// with clk.
func qaAgent(t *testing.T, e *agentEnv, clk *fakeClock, n int, host string) {
	t.Helper()
	key := e.enroll(t, agentID(n), host)
	e.push(t, key, clockReq(clk, agentID(n), host, nil))
}

func TestTestNowProbeQueues(t *testing.T) {
	clk := newFakeClock()
	e := startProbeServer(t, []string{probeCheckYAML("http://billing.qa.internal:8080/health", "")}, clk.Now, nil)
	qaAgent(t, e, clk, 2, "app-qa-02")
	clk.Advance(46 * time.Second)
	qaAgent(t, e, clk, 1, "app-qa-01")

	code, body := probeTestNow(t, e)
	require.Equal(t, http.StatusAccepted, code, body)
	var v ProbeRunView
	require.NoError(t, json.Unmarshal([]byte(body), &v))
	require.True(t, v.Probe)
	require.Nil(t, v.Central)
	require.Equal(t, "0.5.0", v.RunNowSince)
	require.Len(t, v.Locations, 2)
	require.Equal(t, ProbeRunLocation{Name: "app-qa-01", Queued: true, ExpectedWithinMS: 40000}, v.Locations[0])
	require.Equal(t, "app-qa-02", v.Locations[1].Name)
	require.False(t, v.Locations[1].Queued)
	require.True(t, strings.HasPrefix(v.Locations[1].Message, "agent app-qa-02 is silent (last seen "),
		v.Locations[1].Message)
	require.Contains(t, body, `"central":null`)

	rows := auditRows(t, e.st, "check.run_now")
	require.Len(t, rows, 1)
	require.Equal(t, "alice", rows[0].Actor)
	require.Equal(t, probeName, rows[0].Target)
	require.JSONEq(t, `{"locations":["app-qa-01"],"refused":["app-qa-02"]}`, string(rows[0].Detail))
}

func TestTestNowProbeCentralInline(t *testing.T) {
	tg := newTarget(t, http.StatusOK)
	e := startProbeServer(t, []string{probeCheckYAML(tg.URL+"/", "      central: true\n")}, nil, nil)
	before := resultCount(t, e.st, probeName)
	code, body := probeTestNow(t, e)
	require.Equal(t, http.StatusAccepted, code, body)
	var v ProbeRunView
	require.NoError(t, json.Unmarshal([]byte(body), &v))
	require.True(t, v.Probe)
	require.Equal(t, []ProbeRunLocation{}, v.Locations)
	require.NotNil(t, v.Central)
	require.Equal(t, "up", v.Central.Status.String())
	require.Equal(t, before, resultCount(t, e.st, probeName))
	rows := auditRows(t, e.st, "check.run_now")
	require.Len(t, rows, 1)
	require.JSONEq(t, `{"locations":[],"refused":[],"central":"up"}`, string(rows[0].Detail))
}

func TestTestNowProbeCentralFailsAfterQueue(t *testing.T) {
	clk := newFakeClock()
	tg := newTarget(t, http.StatusOK)
	e := startProbeServer(t, []string{probeCheckYAML(tg.URL+"/", "      central: true\n")}, clk.Now, nil)
	qaAgent(t, e, clk, 1, "app-qa-01")
	// The central run cannot read its secrets file; app-qa-01 is queued.
	e.s.sc.SecretsFile = filepath.Join(t.TempDir(), "missing.yaml")

	code, body := probeTestNow(t, e)
	require.Equal(t, http.StatusAccepted, code, body)
	var v ProbeRunView
	require.NoError(t, json.Unmarshal([]byte(body), &v))
	require.Nil(t, v.Central)
	require.Equal(t, "the central run failed; see the hub log", v.CentralError)
	require.NotContains(t, body, "missing.yaml")
	require.Equal(t, []ProbeRunLocation{{Name: "app-qa-01", Queued: true, ExpectedWithinMS: 40000}}, v.Locations)
	rows := auditRows(t, e.st, "check.run_now")
	require.Len(t, rows, 1)
	require.JSONEq(t, `{"locations":["app-qa-01"],"refused":[],"central":"error"}`, string(rows[0].Detail))
}

func TestTestNowProbeCentralOnlyFails(t *testing.T) {
	tg := newTarget(t, http.StatusOK)
	e := startProbeServer(t, []string{probeCheckYAML(tg.URL+"/", "      central: true\n")}, nil, nil)
	e.s.sc.SecretsFile = filepath.Join(t.TempDir(), "missing.yaml")
	code, body := probeTestNow(t, e)
	require.Equal(t, http.StatusInternalServerError, code, body)
	require.JSONEq(t, `{"error":"internal error"}`, body)
}

func TestTestNowProbeAllRefused(t *testing.T) {
	clk := newFakeClock()
	e := startProbeServer(t, []string{probeCheckYAML("http://billing.qa.internal:8080/health", "")}, clk.Now, nil)
	qaAgent(t, e, clk, 2, "app-qa-02")
	clk.Advance(46 * time.Second)
	code, body := probeTestNow(t, e)
	require.Equal(t, http.StatusConflict, code, body)
	var v struct {
		Error string `json:"error"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &v))
	require.Equal(t, "agent app-qa-02 is silent (last seen 46s ago); it cannot run checks now", v.Error)
	require.Empty(t, auditRows(t, e.st, "check.run_now"))
}

func TestTestNowProbeCentralOnlyNoAgents(t *testing.T) {
	tg := newTarget(t, http.StatusOK)
	e := startProbeServer(t, []string{probeCheckYAML(tg.URL+"/", "      central: true\n")}, nil, nil)
	code, body := probeTestNow(t, e)
	require.Equal(t, http.StatusAccepted, code, body)
	require.Contains(t, body, `"locations":[]`)
	var v ProbeRunView
	require.NoError(t, json.Unmarshal([]byte(body), &v))
	require.NotNil(t, v.Central)
}

func TestTestNowProbeNotReady(t *testing.T) {
	e := startProbeServer(t, []string{probeCheckYAML("http://billing.qa.internal:8080/health", "")}, nil, nil)
	// A Manager that was never loaded is not ready.
	e.s.manager = agents.NewManager(e.st, e.s.rawConfig, e.s.sc.Agents, e.s.engine, time.Now)
	code, body := probeTestNow(t, e)
	require.Equal(t, http.StatusServiceUnavailable, code, body)
	require.JSONEq(t, `{"error":"agents not loaded yet; try again"}`, body)
}

func TestTestDraftRunFromRefused(t *testing.T) {
	e := startProbeServer(t, nil, nil, nil)
	spec := "name: draft-probe\ntype: http\nenv: qa\nseverity: critical\nurl: http://billing.qa.internal/\n" +
		"run_from:\n  agents: { host: [\"app-qa-*\"] }\n"
	code, body := admin(t, http.MethodPost, e.url+"/api/v1/config/checks/test", specBody(t, spec))
	require.Equal(t, http.StatusConflict, code, body)
	require.JSONEq(t, string(mustJSON(t, errorBody(errProbeDraft))), body)
}

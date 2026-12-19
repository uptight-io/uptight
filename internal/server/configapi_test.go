package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/configsrc"
	"uptight.io/uptight/internal/store"
	"uptight.io/uptight/internal/testutil"
)

// cfgEnv is a server with a git config (check "site", webhook channel "hook"
// and the catch-all rule "all") applied from dir, and its HTTP API.
type cfgEnv struct {
	s   *Server
	st  *store.Store
	dir string
	src configsrc.Dir
	tg  *target
	url string
}

func newConfigEnv(t *testing.T) *cfgEnv {
	t.Helper()
	return newConfigEnvYAML(t, func(tgURL string) string {
		return configYAML([]string{checkYAML("site", tgURL)}, "http://127.0.0.1:1", catchAll)
	})
}

func newConfigEnvYAML(t *testing.T, content func(tgURL string) string) *cfgEnv {
	t.Helper()
	e := &cfgEnv{st: openStore(t, testutil.NewDB(t)), dir: t.TempDir(), tg: newTarget(t, http.StatusOK)}
	writeConfig(t, e.dir, content(e.tg.URL))
	e.src = configsrc.Dir{Path: e.dir}
	e.s = newTestServer(t, e.st, e.src)
	res := e.s.Reload(context.Background(), true)
	require.True(t, res.Applied, res.Problems)
	hs := httptest.NewServer(e.s.Handler())
	t.Cleanup(hs.Close)
	e.url = hs.URL
	return e
}

// do sends an API request as alice.
func (e *cfgEnv) do(t *testing.T, method, path, body string) (int, string) {
	t.Helper()
	return admin(t, method, e.url+path, body, "X-Forwarded-User", "alice")
}

// view decodes a ConfigObjectView.
func view(t *testing.T, body string) ConfigObjectView {
	t.Helper()
	var v ConfigObjectView
	require.NoError(t, json.Unmarshal([]byte(body), &v), body)
	return v
}

// list GETs the config objects of a kind slug.
func (e *cfgEnv) list(t *testing.T, slug string) []ConfigObjectView {
	t.Helper()
	code, body := e.do(t, http.MethodGet, "/api/v1/config/"+slug, "")
	require.Equal(t, http.StatusOK, code, body)
	require.Contains(t, body, `"next_cursor":null`)
	var l listResponse[ConfigObjectView]
	require.NoError(t, json.Unmarshal([]byte(body), &l), body)
	return l.Items
}

func findView(t *testing.T, items []ConfigObjectView, name string) ConfigObjectView {
	t.Helper()
	for _, v := range items {
		if v.Name == name {
			return v
		}
	}
	t.Fatalf("no item %q", name)
	return ConfigObjectView{}
}

func specBody(t *testing.T, spec string) string {
	t.Helper()
	return string(mustJSON(t, map[string]string{"spec": spec}))
}

func putBody(t *testing.T, version int, spec string) string {
	t.Helper()
	return string(mustJSON(t, map[string]any{"version": version, "spec": spec}))
}

// problems decodes a 422 body.
func problems(t *testing.T, body string) []string {
	t.Helper()
	var p struct {
		OK       *bool    `json:"ok"`
		Problems []string `json:"problems"`
		Warnings []string `json:"warnings"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &p), body)
	require.NotNil(t, p.OK, body)
	require.False(t, *p.OK, body)
	require.NotNil(t, p.Warnings, body)
	require.NotEmpty(t, p.Problems, body)
	return p.Problems
}

func checkSpec(name, severity string) string {
	return "name: " + name + "\ntype: http\nenv: prod\nseverity: " + severity + "\nurl: https://example.invalid/\n"
}

// setHooks sets the apply and revert test hooks under applyMu, where the
// handlers read them.
func setHooks(s *Server, apply, revert func() error) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	s.applyHook = apply
	s.revertHook = revert
}

// failTimes returns a hook that fails n times with boom, then succeeds. It
// runs under applyMu.
func failTimes(n int) func() error {
	return func() error {
		if n > 0 {
			n--
			return errors.New("boom")
		}
		return nil
	}
}

func (e *cfgEnv) liveCheck(name string) bool {
	_, ok := e.s.runtime().Checks[name]
	return ok
}

func (e *cfgEnv) uiNames(t *testing.T, kind string) []string {
	t.Helper()
	rows, err := e.st.ListUIObjects(context.Background(), kind)
	require.NoError(t, err)
	out := []string{}
	for _, o := range rows {
		out = append(out, o.Name)
	}
	return out
}

func TestConfigCreateUpdateDeleteCheck(t *testing.T) {
	e := newConfigEnv(t)

	code, body := e.do(t, http.MethodPost, "/api/v1/config/checks", specBody(t, checkSpec("ui-a", "info")))
	require.Equal(t, http.StatusCreated, code, body)
	v := view(t, body)
	require.Equal(t, "ui", v.Owner)
	require.Equal(t, 1, v.Version)
	require.Equal(t, "checks", v.Kind)
	require.True(t, e.liveCheck("ui-a"))

	items := e.list(t, "checks")
	require.Len(t, items, 2)
	require.Equal(t, "site", items[0].Name)
	require.Equal(t, "git", items[0].Owner)
	require.Equal(t, "ui-a", items[1].Name)
	require.Equal(t, "ui", items[1].Owner)

	code, body = e.do(t, http.MethodPut, "/api/v1/config/checks/ui-a", putBody(t, 1, checkSpec("ui-a", "critical")))
	require.Equal(t, http.StatusOK, code, body)
	v = view(t, body)
	require.Equal(t, 2, v.Version)
	require.Contains(t, v.Spec, "severity: critical")
	require.Equal(t, "critical", e.s.runtime().Checks["ui-a"].Severity)

	code, body = e.do(t, http.MethodDelete, "/api/v1/config/checks/ui-a", "")
	require.Equal(t, http.StatusNoContent, code, body)
	require.False(t, e.liveCheck("ui-a"))

	for _, action := range []string{"config.create", "config.update", "config.delete"} {
		rows := auditRows(t, e.st, action)
		require.Len(t, rows, 1, action)
		require.Equal(t, "alice", rows[0].Actor, action)
		require.Equal(t, "ui-a", rows[0].Target, action)
	}
}

func TestConfigGetObject(t *testing.T) {
	e := newConfigEnv(t)
	code, body := e.do(t, http.MethodPost, "/api/v1/config/checks", specBody(t, checkSpec("ui-a", "info")))
	require.Equal(t, http.StatusCreated, code, body)

	code, body = e.do(t, http.MethodGet, "/api/v1/config/checks/ui-a", "")
	require.Equal(t, http.StatusOK, code, body)
	v := view(t, body)
	require.Equal(t, "ui", v.Owner)
	require.Equal(t, config.UIFile, v.File)
	require.Equal(t, 1, v.Version)
	require.Equal(t, "alice", v.UpdatedBy)
	require.Equal(t, "alice", v.CreatedBy)
	require.NotNil(t, v.UpdatedAt)
	require.Contains(t, v.Spec, "name: ui-a")

	code, body = e.do(t, http.MethodGet, "/api/v1/config/checks/site", "")
	require.Equal(t, http.StatusOK, code, body)
	v = view(t, body)
	require.Equal(t, "git", v.Owner)
	require.Equal(t, "config.yaml", v.File)
	require.Equal(t, 0, v.Version)
	require.Equal(t, e.s.runtime().Revision, v.Revision)
	require.Contains(t, v.Spec, "name: site")
	var raw map[string]any
	require.NoError(t, json.Unmarshal([]byte(body), &raw))
	require.NotContains(t, raw, "updated_by")
	require.NotContains(t, raw, "updated_at")

	code, body = e.do(t, http.MethodGet, "/api/v1/config/checks/nope", "")
	require.Equal(t, http.StatusNotFound, code, body)
	require.JSONEq(t, `{"error":"config object not found"}`, body)
	code, body = e.do(t, http.MethodGet, "/api/v1/config/nope/x", "")
	require.Equal(t, http.StatusNotFound, code, body)
	require.JSONEq(t, `{"error":"unknown config kind"}`, body)
}

func TestConfigListSummaries(t *testing.T) {
	e := newConfigEnv(t)
	hook := findView(t, e.list(t, "channels"), "hook")
	require.Equal(t, "webhook", hook.Type)
	require.Equal(t, "127.0.0.1:1", hook.Target)
	require.NotNil(t, hook.Health)
	all := findView(t, e.list(t, "alert-rules"), "all")
	require.Contains(t, all.Summary, "→ hook")
	require.Empty(t, findView(t, e.list(t, "checks"), "site").Summary)
}

func TestObjectSummary(t *testing.T) {
	for _, c := range []struct {
		kind string
		obj  any
		want string
	}{
		{"alert_rule", config.AlertRule{Match: config.Match{Env: []string{"prod"}, Severity: []string{"critical"}},
			Channels: []string{"hook"}}, "env=prod · severity=critical → hook"},
		{"alert_rule", config.AlertRule{Channels: []string{"a", "b"}, Replace: true}, "* → a, b (replace)"},
		{"alert_rule", config.AlertRule{Match: config.Match{Env: []string{"dev"}}, Replace: true}, "env=dev → silence (replace)"},
		{"alert_rule", config.AlertRule{Match: config.Match{Service: []string{"shop"}, Check: []string{"x", "y"},
			Tags: map[string]config.StringList{"team": {"ops"}, "role": {"web", "db"}}, Level: []string{"down"}, Type: []string{"http"}},
			Channels: []string{"hook"}}, "type=http · level=down · check=x,y · service=shop · tag.role=web,db · tag.team=ops → hook"},
		{"discovery_rule", config.DiscoveryRule{Action: "watch", Kind: "systemd", Identity: []string{"redis.*"},
			On: config.Selector{Tags: map[string]config.StringList{"role": {"web"}}}}, "watch systemd redis.* on role=web"},
		{"discovery_rule", config.DiscoveryRule{Action: "ignore", Kind: "pm2", Identity: []string{"a", "b"},
			On: config.Selector{Host: []string{"h1", "h2"}, Tags: map[string]config.StringList{"z": {"1"}, "a": {"2", "3"}}}},
			"ignore pm2 a,b on host=h1,h2 · a=2,3 · z=1"},
		{"discovery_rule", config.DiscoveryRule{Action: "watch", Kind: "node", Identity: []string{"api"}}, "watch node api"},
		{"tag_rule", config.TagRule{Match: config.TagMatch{Host: []string{"web-*"}}, Tags: map[string]string{"role": "web"}},
			"host=web-* → role=web"},
		{"tag_rule", config.TagRule{Match: config.TagMatch{Host: []string{"db-*"}}, Tags: map[string]string{"z": "1", "a": "2"}},
			"host=db-* → a=2, z=1"},
		{"tag_rule", config.TagRule{Match: config.TagMatch{Runs: []string{"pm2", "node", "java"}}, Tags: map[string]string{"role": "app"}},
			"runs=pm2,node,java → role=app"},
		{"tag_rule", config.TagRule{Match: config.TagMatch{Host: []string{"app-*"}, Runs: []string{"java:billing*"}}, Tags: map[string]string{"team": "billing"}},
			"host=app-* · runs=java:billing* → team=billing"},
		{"tag_rule", config.TagRule{Tags: map[string]string{"a": "b"}}, "* → a=b"},
		{"service", config.Service{Members: config.ServiceMembers{Checks: []string{"a", "b"},
			Match: []config.ServiceMatch{{Type: []string{"http"}}}}}, "3 members"},
		{"service", config.Service{GroupAlerts: true, Members: config.ServiceMembers{Checks: []string{"a", "b"},
			Match: []config.ServiceMatch{{Type: []string{"http"}}}}}, "3 members · grouped alerts"},
		{"status_page", config.StatusPage{Title: "Acme Status", Services: []config.StatusPageService{{Service: "a"}}}, "Acme Status · 1 service"},
		{"status_page", config.StatusPage{Title: "Acme Status", Services: []config.StatusPageService{{Service: "a"}, {Service: "b"}}}, "Acme Status · 2 services"},
		{"escalation", config.Escalation{Steps: []config.EscalationStep{
			{After: config.Duration{}, Notify: config.StringList{"slack-prod", "oncall:sre-primary"}},
			{After: config.Duration{Duration: 15 * time.Minute}, Notify: config.StringList{"oncall:sre-secondary"}},
			{After: config.Duration{Duration: 30 * time.Minute}, Notify: config.StringList{"email-managers"}}},
			RepeatLastEvery: config.Duration{Duration: 30 * time.Minute}},
			"down: 0s slack-prod, oncall:sre-primary · 15m oncall:sre-secondary · 30m email-managers · repeat 30m"},
		{"escalation", config.Escalation{Levels: config.StringList{"warning", "down"}, Steps: []config.EscalationStep{
			{After: config.Duration{Duration: 90 * time.Minute}, Notify: config.StringList{"a"}}}}, "warning,down: 1h30m a"},
		{"oncall", config.OnCall{Every: "1w", Handoff: config.Handoff{Day: "monday", At: "10:00"},
			Timezone: "America/Los_Angeles", Rotation: config.StringList{"pushover-alice", "pushover-bob", "pushover-carol"}},
			"1w monday 10:00 America/Los_Angeles: pushover-alice, pushover-bob, pushover-carol"},
		{"oncall", config.OnCall{Every: "1d", Handoff: config.Handoff{Day: "friday"}, Rotation: config.StringList{"a", "b"}},
			"1d 09:00 UTC: a, b"},
		{"oncall", config.OnCall{Rotation: config.StringList{"a"}}, "1w monday 09:00 UTC: a"},
		{"check", config.Check{Name: "x"}, ""},
		{"channel", config.Channel{Name: "x"}, ""},
	} {
		require.Equal(t, c.want, objectSummary(c.kind, c.obj), c.kind)
	}
}

func TestChannelTargetAndRedact(t *testing.T) {
	require.Equal(t, "hooks.slack.com", channelTarget(config.Channel{Type: "slack", WebhookURL: "https://hooks.slack.com/T/abc"}))
	require.Equal(t, "${secret:s}", channelTarget(config.Channel{Type: "slack", WebhookURL: "${secret:s}"}))
	require.Equal(t, "127.0.0.1:9", channelTarget(config.Channel{Type: "webhook", URL: "http://127.0.0.1:9/hook?k=x"}))
	require.Equal(t, "a@x, b@x", channelTarget(config.Channel{Type: "email", To: []string{"a@x", "b@x"}}))
	require.Equal(t, "pushover", channelTarget(config.Channel{Type: "pushover", Token: "t"}))
	require.Equal(t, "ntfy.sh", channelTarget(config.Channel{Type: "ntfy", Topic: "secret-topic"}))
	require.Equal(t, "ntfy.example.com:8443", channelTarget(config.Channel{Type: "ntfy", Server: "https://ntfy.example.com:8443/", Topic: "t"}))
	nt := redactChannel(config.Channel{Type: "ntfy", Topic: "secret-topic", Token: "tk", Username: "u"})
	require.Equal(t, config.Channel{Type: "ntfy", Topic: "[redacted]", Token: "[redacted]", Username: "u"}, nt)
	require.Equal(t, "${secret:t}", redactChannel(config.Channel{Type: "ntfy", Topic: "${secret:t}"}).Topic)

	in := config.Channel{Name: "c", Type: "webhook", WebhookURL: "lit", URL: "${secret:u}", Password: "pw", Token: "",
		UserKey: "uk", Username: "bob", Headers: map[string]string{"A": "${secret:a}", "B": "hv"}}
	out := redactChannel(in)
	require.Equal(t, config.Channel{Name: "c", Type: "webhook", WebhookURL: "[redacted]", URL: "${secret:u}",
		Password: "[redacted]", UserKey: "[redacted]", Username: "bob",
		Headers: map[string]string{"A": "${secret:a}", "B": "[redacted]"}}, out)
	require.Equal(t, "hv", in.Headers["B"], "the input is not changed")
}

func TestConfigCreateClashesAndProblems(t *testing.T) {
	e := newConfigEnv(t)
	post := func(spec string) (int, string) {
		return e.do(t, http.MethodPost, "/api/v1/config/checks", specBody(t, spec))
	}

	code, body := post(checkSpec("site", "info"))
	require.Equal(t, http.StatusConflict, code, body)
	require.JSONEq(t, `{"error":"name \"site\" is managed in git (config.yaml)"}`, body)

	code, body = post(checkSpec("ui-a", "info"))
	require.Equal(t, http.StatusCreated, code, body)
	code, body = post(checkSpec("ui-a", "info"))
	require.Equal(t, http.StatusConflict, code, body)
	require.JSONEq(t, `{"error":"name \"ui-a\" already exists"}`, body)

	code, body = post("name: p\ntype: pm2\nenv: prod\nseverity: info\n")
	require.Equal(t, http.StatusUnprocessableEntity, code, body)
	require.Equal(t, []string{`ui: check "p": type: only outside check types (http, http-flow, tcp, ping, cert, dns) can be created in the UI`},
		problems(t, body))

	code, body = post(checkSpec("b", "info") + "bogus: 1\n")
	require.Equal(t, http.StatusUnprocessableEntity, code, body)
	require.Contains(t, problems(t, body)[0], "bogus")

	code, body = post(checkSpec("ex", "info") + "extra_channels: [nochan]\n")
	require.Equal(t, http.StatusUnprocessableEntity, code, body)
	require.Contains(t, strings.Join(problems(t, body), "\n"), "nochan")

	code, body = post(checkSpec("new", "info"))
	require.Equal(t, http.StatusUnprocessableEntity, code, body)
	require.Equal(t, []string{`ui: check "new": name: "new" is reserved in the UI`}, problems(t, body))

	code, body = e.do(t, http.MethodPost, "/api/v1/config/nope", specBody(t, checkSpec("z", "info")))
	require.Equal(t, http.StatusNotFound, code, body)
	require.JSONEq(t, `{"error":"unknown config kind"}`, body)

	code, body = e.do(t, http.MethodPost, "/api/v1/config/checks", "{")
	require.Equal(t, http.StatusBadRequest, code, body)
	require.JSONEq(t, `{"error":"malformed request"}`, body)

	require.Equal(t, []string{"ui-a"}, e.uiNames(t, "check"))
}

func TestConfigCreateAgentCheckName(t *testing.T) {
	e := newAgentEnv(t)
	key := e.enroll(t, agentID(1), "web1")
	e.push(t, key, pushReq(agentID(1), "web1", []agentproto.InventoryItem{pm2("worker")}))
	_, live := e.s.manager.Registry().Get("web1:pm2:worker")
	require.True(t, live)
	code, body := admin(t, http.MethodPost, e.url+"/api/v1/config/checks", specBody(t, checkSpec("web1:pm2:worker", "info")))
	require.Equal(t, http.StatusConflict, code, body)
	require.JSONEq(t, `{"error":"name \"web1:pm2:worker\" is used by an agent check"}`, body)
}

// httpResult is an HTTP response or the error of the request.
type httpResult struct {
	code int
	body string
	err  error
}

// send sends an API request as alice without touching t, for goroutines.
func send(method, url, body string, timeout time.Duration) httpResult {
	req, err := http.NewRequest(method, url, bytes.NewReader([]byte(body)))
	if err != nil {
		return httpResult{err: err}
	}
	req.Header.Set("Authorization", "Bearer "+testToken)
	req.Header.Set("X-Forwarded-User", "alice")
	resp, err := (&http.Client{Timeout: timeout}).Do(req)
	if err != nil {
		return httpResult{err: err}
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return httpResult{code: resp.StatusCode, body: string(b), err: err}
}

func TestConfigCreateRacingGitReload(t *testing.T) {
	e := newConfigEnv(t)
	ctx := context.Background()

	body := specBody(t, checkSpec("x", "info"))
	e.s.applyMu.Lock()
	resc := make(chan httpResult, 1)
	go func() { resc <- send(http.MethodPost, e.url+"/api/v1/config/checks", body, 30*time.Second) }()
	time.Sleep(100 * time.Millisecond)
	writeConfig(t, e.dir, configYAML([]string{checkYAML("site", e.tg.URL), checkYAML("x", e.tg.URL)}, "http://127.0.0.1:1", catchAll))
	dir, rev, err := e.src.Fetch(ctx)
	if err == nil {
		var res ReloadResult
		res, _, err = e.s.reloadFetched(ctx, dir, rev, nil, true)
		if err == nil && !res.Applied {
			err = errors.New(strings.Join(res.Problems, "; "))
		}
	}
	e.s.applyMu.Unlock()
	require.NoError(t, err)

	r := <-resc
	require.NoError(t, r.err)
	require.Equal(t, http.StatusConflict, r.code, r.body)
	require.JSONEq(t, `{"error":"name \"x\" is managed in git (config.yaml)"}`, r.body)
	require.NotContains(t, e.uiNames(t, "check"), "x")
	notices, err := e.st.PendingNotices(ctx)
	require.NoError(t, err)
	require.Empty(t, notices)
	require.Equal(t, "config.yaml", e.s.runtime().Checks["x"].File)
}

func TestConfigPutVersionConflict(t *testing.T) {
	e := newConfigEnv(t)
	code, body := e.do(t, http.MethodPost, "/api/v1/config/checks", specBody(t, checkSpec("ui-a", "info")))
	require.Equal(t, http.StatusCreated, code, body)
	code, body = e.do(t, http.MethodPut, "/api/v1/config/checks/ui-a", putBody(t, 1, checkSpec("ui-a", "critical")))
	require.Equal(t, http.StatusOK, code, body)

	code, body = e.do(t, http.MethodPut, "/api/v1/config/checks/ui-a", putBody(t, 1, checkSpec("ui-a", "warning")))
	require.Equal(t, http.StatusConflict, code, body)
	require.JSONEq(t, `{"error":"object changed since you opened it","current_version":2}`, body)

	code, body = e.do(t, http.MethodPut, "/api/v1/config/checks/ui-a", putBody(t, 2, checkSpec("ui-b", "warning")))
	require.Equal(t, http.StatusBadRequest, code, body)
	require.JSONEq(t, `{"error":"name cannot change"}`, body)

	code, body = e.do(t, http.MethodPut, "/api/v1/config/checks/nope", putBody(t, 1, checkSpec("nope", "warning")))
	require.Equal(t, http.StatusNotFound, code, body)
	require.JSONEq(t, `{"error":"config object not found"}`, body)
}

func TestConfigPutAfterGitSupersede409(t *testing.T) {
	e := newConfigEnv(t)
	ctx := context.Background()
	code, body := e.do(t, http.MethodPost, "/api/v1/config/checks", specBody(t, checkSpec("dup", "info")))
	require.Equal(t, http.StatusCreated, code, body)

	writeConfig(t, e.dir, configYAML([]string{checkYAML("site", e.tg.URL), checkYAML("dup", e.tg.URL)}, "http://127.0.0.1:1", catchAll))
	res := e.s.Reload(ctx, true)
	require.True(t, res.Applied, res.Problems)

	code, body = e.do(t, http.MethodPut, "/api/v1/config/checks/dup", putBody(t, 1, checkSpec("dup", "critical")))
	require.Equal(t, http.StatusConflict, code, body)
	require.JSONEq(t, `{"error":"name \"dup\" is managed in git (config.yaml)"}`, body)
	_, err := e.st.UIObject(ctx, "check", "dup")
	require.ErrorIs(t, err, store.ErrUIObjectNotFound)

	code, body = e.do(t, http.MethodDelete, "/api/v1/config/checks/dup", "")
	require.Equal(t, http.StatusConflict, code, body)
	require.JSONEq(t, `{"error":"name \"dup\" is managed in git (config.yaml)"}`, body)
	code, body = e.do(t, http.MethodDelete, "/api/v1/config/checks/nope", "")
	require.Equal(t, http.StatusNotFound, code, body)
	require.JSONEq(t, `{"error":"config object not found"}`, body)
}

func TestConfigChannelsRedactSecrets(t *testing.T) {
	t.Setenv("UPTIGHT_SECRET_K", "resolved-header-value")
	e := newConfigEnvYAML(t, func(tgURL string) string {
		return "checks:\n" + checkYAML("site", tgURL) + `channels:
  - name: hook
    type: webhook
    url: http://127.0.0.1:9/hook?k=literal
    headers:
      X-K: ${secret:k}
alert_rules:
` + catchAll
	})

	code, body := e.do(t, http.MethodGet, "/api/v1/config/channels", "")
	require.Equal(t, http.StatusOK, code, body)
	require.NotContains(t, body, "literal")
	require.NotContains(t, body, "resolved-header-value")
	hook := findView(t, e.list(t, "channels"), "hook")
	require.Contains(t, hook.Spec, "url: '[redacted]'")
	require.Contains(t, hook.Spec, "${secret:k}")
	require.Equal(t, "127.0.0.1:9", hook.Target)

	code, body = e.do(t, http.MethodGet, "/api/v1/config/channels/hook", "")
	require.Equal(t, http.StatusOK, code, body)
	require.NotContains(t, body, "literal")
	require.Contains(t, view(t, body).Spec, "url: '[redacted]'")
}

func TestUIChannelRequiresSecretRefs(t *testing.T) {
	t.Setenv("UPTIGHT_SECRET_SLACKX", "https://hooks.slack.com/T/resolved")
	e := newConfigEnv(t)

	code, body := e.do(t, http.MethodPost, "/api/v1/config/channels",
		specBody(t, "name: slack-x\ntype: slack\nwebhook_url: https://hooks.slack.com/T/abc\n"))
	require.Equal(t, http.StatusUnprocessableEntity, code, body)
	require.Equal(t, []string{`ui: channel "slack-x": webhook_url: must be a ${secret:name} reference`}, problems(t, body))

	code, body = e.do(t, http.MethodPost, "/api/v1/config/channels",
		specBody(t, "name: hook-x\ntype: webhook\nurl: ${secret:slackx}\nheaders:\n  X-A: lit\n"))
	require.Equal(t, http.StatusUnprocessableEntity, code, body)
	require.Equal(t, []string{`ui: channel "hook-x": headers.X-A: must be a ${secret:name} reference`}, problems(t, body))

	code, body = e.do(t, http.MethodPost, "/api/v1/config/channels",
		specBody(t, "name: ntfy-x\ntype: ntfy\ntopic: uptight-oncall\n"))
	require.Equal(t, http.StatusUnprocessableEntity, code, body)
	require.Equal(t, []string{`ui: channel "ntfy-x": topic: must be a ${secret:name} reference`}, problems(t, body))

	code, body = e.do(t, http.MethodPost, "/api/v1/config/channels",
		specBody(t, "name: slack-x\ntype: slack\nwebhook_url: ${secret:slackx}\n"))
	require.Equal(t, http.StatusCreated, code, body)
	v := view(t, body)
	require.Equal(t, "slack", v.Type)
	require.Equal(t, "${secret:slackx}", v.Target)
	require.NotContains(t, body, "resolved")
	creates := auditRows(t, e.st, "config.create")
	require.Len(t, creates, 1)
	require.JSONEq(t, `{"version":1,"secrets":["slackx"]}`, string(creates[0].Detail))

	code, body = e.do(t, http.MethodGet, "/api/v1/config/channels/slack-x/export", "")
	require.Equal(t, http.StatusOK, code, body)
	require.Contains(t, body, "${secret:slackx}")
	require.True(t, strings.HasPrefix(body, "channels:\n"), body)
}

func TestConfigDeleteRefusedWhileReferenced(t *testing.T) {
	t.Setenv("UPTIGHT_SECRET_C1", "http://127.0.0.1:1/c1")
	e := newConfigEnv(t)
	code, body := e.do(t, http.MethodPost, "/api/v1/config/channels", specBody(t, "name: c1\ntype: webhook\nurl: ${secret:c1}\n"))
	require.Equal(t, http.StatusCreated, code, body)
	code, body = e.do(t, http.MethodPost, "/api/v1/config/alert-rules",
		specBody(t, "name: r1\nmatch:\n  env: [prod]\nchannels: [c1]\n"))
	require.Equal(t, http.StatusCreated, code, body)
	require.Equal(t, "env=prod → c1", view(t, body).Summary)

	code, body = e.do(t, http.MethodDelete, "/api/v1/config/channels/c1", "")
	require.Equal(t, http.StatusUnprocessableEntity, code, body)
	require.Contains(t, strings.Join(problems(t, body), "\n"), "c1")
	require.Equal(t, []string{"c1"}, e.uiNames(t, "channel"))

	code, body = e.do(t, http.MethodDelete, "/api/v1/config/alert-rules/r1", "")
	require.Equal(t, http.StatusNoContent, code, body)
	code, body = e.do(t, http.MethodDelete, "/api/v1/config/channels/c1", "")
	require.Equal(t, http.StatusNoContent, code, body)
	require.Empty(t, e.uiNames(t, "channel"))

	// A UI escalation named by a rule, and a UI rotation named by an
	// escalation, cannot be deleted while referenced.
	code, body = e.do(t, http.MethodPost, "/api/v1/config/oncall",
		specBody(t, "name: rot\nstart: 2026-11-16\nrotation: [hook]\n"))
	require.Equal(t, http.StatusCreated, code, body)
	code, body = e.do(t, http.MethodPost, "/api/v1/config/escalations",
		specBody(t, "name: esc\nsteps:\n  - after: 5m\n    notify: [oncall:rot]\n"))
	require.Equal(t, http.StatusCreated, code, body)
	code, body = e.do(t, http.MethodPost, "/api/v1/config/alert-rules",
		specBody(t, "name: r2\nchannels: [hook]\nescalation: esc\n"))
	require.Equal(t, http.StatusCreated, code, body)

	code, body = e.do(t, http.MethodDelete, "/api/v1/config/escalations/esc", "")
	require.Equal(t, http.StatusUnprocessableEntity, code, body)
	require.Contains(t, strings.Join(problems(t, body), "\n"), `escalation: unknown escalation "esc"`)
	code, body = e.do(t, http.MethodDelete, "/api/v1/config/oncall/rot", "")
	require.Equal(t, http.StatusUnprocessableEntity, code, body)
	require.Contains(t, strings.Join(problems(t, body), "\n"), `unknown on-call rotation "rot"`)
	require.Equal(t, []string{"esc"}, e.uiNames(t, "escalation"))
	require.Equal(t, []string{"rot"}, e.uiNames(t, "oncall"))
}

func TestConfigEscalationAndOnCallCRUD(t *testing.T) {
	e := newConfigEnv(t)
	code, body := e.do(t, http.MethodPost, "/api/v1/config/oncall",
		specBody(t, "name: r\nevery: 1d\nhandoff: {at: \"10:00\"}\nstart: 2026-11-16\nrotation: [hook]\n"))
	require.Equal(t, http.StatusCreated, code, body)
	v := view(t, body)
	require.Equal(t, "1d 10:00 UTC: hook", v.Summary)
	require.Equal(t, 1, v.Version)
	code, body = e.do(t, http.MethodPost, "/api/v1/config/escalations",
		specBody(t, "name: e\nsteps:\n  - after: 0s\n    notify: [hook]\n"))
	require.Equal(t, http.StatusCreated, code, body)
	require.Equal(t, "down: 0s hook", view(t, body).Summary)
	require.Equal(t, "e", e.list(t, "escalations")[0].Name)

	code, body = e.do(t, http.MethodPut, "/api/v1/config/escalations/e",
		putBody(t, 1, "name: e\nlevels: [warning]\nsteps:\n  - after: 0s\n    notify: [hook]\n  - after: 10m\n    notify: [oncall:r]\nrepeat_last_every: 1h\n"))
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, "warning: 0s hook · 10m oncall:r · repeat 1h", view(t, body).Summary)
	code, body = e.do(t, http.MethodPut, "/api/v1/config/oncall/r",
		putBody(t, 1, "name: r\ntimezone: Europe/Amsterdam\nstart: 2026-11-16\nrotation: [hook]\n"))
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, "1w monday 09:00 Europe/Amsterdam: hook", view(t, body).Summary)

	code, body = e.do(t, http.MethodGet, "/api/v1/escalations", "")
	require.Equal(t, http.StatusOK, code, body)
	require.Contains(t, body, `"name":"e"`)
	require.Contains(t, body, `"file":"`+config.UIFile+`"`)
	code, body = e.do(t, http.MethodGet, "/api/v1/oncall", "")
	require.Equal(t, http.StatusOK, code, body)
	require.Contains(t, body, `"timezone":"Europe/Amsterdam"`)

	code, body = e.do(t, http.MethodPut, "/api/v1/config/escalations/e",
		putBody(t, 2, "name: e\nsteps: []\n"))
	require.Equal(t, http.StatusUnprocessableEntity, code, body)
	require.Contains(t, strings.Join(problems(t, body), "\n"), "steps: at least one step is required")

	code, body = e.do(t, http.MethodDelete, "/api/v1/config/escalations/e", "")
	require.Equal(t, http.StatusNoContent, code, body)
	code, body = e.do(t, http.MethodDelete, "/api/v1/config/oncall/r", "")
	require.Equal(t, http.StatusNoContent, code, body)
	require.Empty(t, e.uiNames(t, "escalation"))
	require.Empty(t, e.uiNames(t, "oncall"))
	require.Len(t, auditRows(t, e.st, "config.create"), 2)
	require.Len(t, auditRows(t, e.st, "config.delete"), 2)
}

func TestBrokenUIRowCanBeFixedAndDeleted(t *testing.T) {
	e := newConfigEnv(t)
	ctx := context.Background()
	insertBadUIRow(t, e.st)

	code, body := e.do(t, http.MethodPost, "/api/v1/config/checks", specBody(t, checkSpec("ui-z", "info")))
	require.Equal(t, http.StatusUnprocessableEntity, code, body)
	require.Contains(t, problems(t, body)[0], `"bad"`)

	code, body = e.do(t, http.MethodPut, "/api/v1/config/checks/bad", putBody(t, 1, checkSpec("bad", "info")))
	require.Equal(t, http.StatusOK, code, body)
	require.True(t, e.liveCheck("bad"))

	_, err := e.st.Pool().Exec(ctx, `UPDATE ui_objects SET spec = 'bogus: 1' WHERE kind = 'check' AND name = 'bad'`)
	require.NoError(t, err)
	code, body = e.do(t, http.MethodDelete, "/api/v1/config/checks/bad", "")
	require.Equal(t, http.StatusNoContent, code, body)
	require.NotContains(t, e.uiNames(t, "check"), "bad")
	require.False(t, e.liveCheck("bad"))
}

// auditDetail decodes an audit row's detail.
func auditDetail(t *testing.T, a store.AuditEntry) map[string]any {
	t.Helper()
	var d map[string]any
	require.NoError(t, json.Unmarshal(a.Detail, &d))
	return d
}

func TestUIApplyFailureReverts(t *testing.T) {
	e := newConfigEnv(t)
	ctx := context.Background()

	// A failed create is reverted.
	setHooks(e.s, failTimes(1), nil)
	code, body := e.do(t, http.MethodPost, "/api/v1/config/checks", specBody(t, checkSpec("ui-a", "info")))
	require.Equal(t, http.StatusInternalServerError, code, body)
	require.JSONEq(t, `{"error":"apply failed: boom"}`, body)
	require.Empty(t, e.uiNames(t, "check"))
	require.False(t, e.liveCheck("ui-a"))
	creates := auditRows(t, e.st, "config.create")
	require.Len(t, creates, 2)
	d := auditDetail(t, creates[1])
	require.Equal(t, "apply failed: boom", d["error"])
	require.Equal(t, true, d["reverted"])

	// A failed update keeps the previous version.
	setHooks(e.s, nil, nil)
	code, body = e.do(t, http.MethodPost, "/api/v1/config/checks", specBody(t, checkSpec("ui-a", "info")))
	require.Equal(t, http.StatusCreated, code, body)
	setHooks(e.s, failTimes(1), nil)
	code, body = e.do(t, http.MethodPut, "/api/v1/config/checks/ui-a", putBody(t, 1, checkSpec("ui-a", "critical")))
	require.Equal(t, http.StatusInternalServerError, code, body)
	require.JSONEq(t, `{"error":"apply failed: boom"}`, body)
	code, body = e.do(t, http.MethodGet, "/api/v1/config/checks/ui-a", "")
	require.Equal(t, http.StatusOK, code, body)
	v := view(t, body)
	require.Equal(t, 1, v.Version)
	require.Contains(t, v.Spec, "severity: info")
	require.Equal(t, "info", e.s.runtime().Checks["ui-a"].Severity)

	// A failed delete keeps the object live.
	setHooks(e.s, failTimes(1), nil)
	code, body = e.do(t, http.MethodDelete, "/api/v1/config/checks/ui-a", "")
	require.Equal(t, http.StatusInternalServerError, code, body)
	require.JSONEq(t, `{"error":"apply failed: boom"}`, body)
	require.Contains(t, e.uiNames(t, "check"), "ui-a")
	require.True(t, e.liveCheck("ui-a"))

	// The revert fails but the re-run apply succeeds: the write stands.
	setHooks(e.s, failTimes(1), failTimes(1))
	code, body = e.do(t, http.MethodPost, "/api/v1/config/checks", specBody(t, checkSpec("ui-c", "info")))
	require.Equal(t, http.StatusCreated, code, body)
	require.Contains(t, e.uiNames(t, "check"), "ui-c")
	require.True(t, e.liveCheck("ui-c"))
	for _, a := range auditRows(t, e.st, "config.create") {
		if a.Target == "ui-c" {
			require.NotContains(t, auditDetail(t, a), "reverted")
		}
	}

	// The revert and the re-run both fail: uptight-config goes down and the
	// next poll re-applies the unchanged revision. The re-run's own error
	// is logged.
	logs := captureServerLogs(t)
	applies := 0
	setHooks(e.s, func() error {
		applies++
		if applies == 1 {
			return errors.New("boom")
		}
		return errors.New("db gone")
	}, failTimes(1))
	code, body = e.do(t, http.MethodPost, "/api/v1/config/checks", specBody(t, checkSpec("ui-d", "info")))
	require.Equal(t, http.StatusInternalServerError, code, body)
	require.JSONEq(t, `{"error":"apply failed: boom; revert failed"}`, body)
	require.Contains(t, logs.String(), `msg="re-apply ui config after revert"`)
	require.Contains(t, logs.String(), `error="db gone"`)
	require.False(t, e.liveCheck("ui-d"))
	state, _, _ := e.s.engine.Snapshot("uptight-config")
	require.Equal(t, "down", state.Status.String())
	msg, open := openIncidentMessage(t, e.st, "uptight-config")
	require.True(t, open)
	require.Contains(t, msg, "stored but not applied")

	setHooks(e.s, nil, nil)
	res := e.s.Reload(ctx, false)
	require.True(t, res.Applied, res.Problems)
	require.False(t, res.Unchanged)
	require.True(t, e.liveCheck("ui-d"))
}

func TestConfigCreateDuringBlockedFetch(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusOK)
	dir := t.TempDir()
	content := configYAML([]string{checkYAML("site", tg.URL)}, "http://127.0.0.1:1", catchAll)
	writeConfig(t, dir, content)
	src := &blockingSource{Dir: configsrc.Dir{Path: dir}, entered: make(chan struct{}), release: make(chan struct{})}
	s := newTestServer(t, st, src)
	ctx := context.Background()
	require.NoError(t, s.Apply(ctx, loadConfig(t, content), "rev0"))
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)

	resc := make(chan ReloadResult, 1)
	go func() { resc <- s.Reload(ctx, true) }()
	<-src.entered

	r := send(http.MethodPost, hs.URL+"/api/v1/config/checks", specBody(t, checkSpec("ui-b", "info")), 2*time.Second)
	close(src.release)
	require.NoError(t, r.err)
	require.Equal(t, http.StatusCreated, r.code, r.body)

	res := <-resc
	require.True(t, res.Applied, res.Problems)
	_, live := s.runtime().Checks["ui-b"]
	require.True(t, live)
	_, err := st.UIObject(ctx, "check", "ui-b")
	require.NoError(t, err)
}

func TestConfigValidateAndExport(t *testing.T) {
	e := newConfigEnv(t)
	validate := func(body string) (int, string) {
		return e.do(t, http.MethodPost, "/api/v1/config/checks/validate", body)
	}

	code, body := validate(specBody(t, checkSpec("ui-v", "info")))
	require.Equal(t, http.StatusOK, code, body)
	require.JSONEq(t, `{"ok":true,"warnings":[]}`, body)
	require.Empty(t, e.uiNames(t, "check"))

	code, body = e.do(t, http.MethodPost, "/api/v1/config/checks", specBody(t, checkSpec("ui-a", "info")))
	require.Equal(t, http.StatusCreated, code, body)

	edited := checkSpec("ui-a", "critical")
	code, body = validate(specBody(t, edited))
	require.Equal(t, http.StatusUnprocessableEntity, code, body)
	problems(t, body)
	withReplace := func(replace string) string {
		return string(mustJSON(t, map[string]string{"spec": edited, "replace": replace}))
	}
	code, body = validate(withReplace("ui-a"))
	require.Equal(t, http.StatusOK, code, body)
	code, body = validate(withReplace("nope"))
	require.Equal(t, http.StatusNotFound, code, body)
	require.JSONEq(t, `{"error":"config object not found"}`, body)
	code, body = validate(withReplace("site"))
	require.Equal(t, http.StatusConflict, code, body)
	require.JSONEq(t, `{"error":"name \"site\" is managed in git (config.yaml)"}`, body)

	code, body = validate(specBody(t, "name: p\ntype: pm2\n"))
	require.Equal(t, http.StatusUnprocessableEntity, code, body)
	require.Contains(t, problems(t, body)[0], "only outside check types")
	require.Equal(t, []string{"ui-a"}, e.uiNames(t, "check"))

	req, err := http.NewRequest(http.MethodGet, e.url+"/api/v1/config/checks/ui-a/export", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+testToken)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	b, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(b))
	require.Equal(t, "text/yaml; charset=utf-8", resp.Header.Get("Content-Type"))
	require.True(t, strings.HasPrefix(string(b), "checks:\n"), string(b))
	exported, _, _, err := config.LoadBytes(b, "export.yaml")
	require.NoError(t, err)
	require.Len(t, exported.Checks, 1)
	require.Equal(t, "info", exported.Checks[0].Severity)

	code, body = e.do(t, http.MethodGet, "/api/v1/config/checks/site/export", "")
	require.Equal(t, http.StatusConflict, code, body)
	require.JSONEq(t, `{"error":"name \"site\" is managed in git (config.yaml)"}`, body)
	code, body = e.do(t, http.MethodGet, "/api/v1/config/checks/nope/export", "")
	require.Equal(t, http.StatusNotFound, code, body)
}

func TestChannelViewAlwaysHasTarget(t *testing.T) {
	k, _ := config.KindBySlug("channels")
	for _, ch := range []config.Channel{
		{Name: "bad-url", Type: "webhook", URL: "://not a url"},
		{Name: "odd", Type: "unknown"},
	} {
		var v ConfigObjectView
		require.NoError(t, describe(&v, k, ch, nil, false))
		b, err := json.Marshal(v)
		require.NoError(t, err)
		require.Contains(t, string(b), `"target":""`, ch.Name)
	}
}

// basicAuthGit is a git config with an http check "ba" (literal password)
// and an http-flow "bf" (check level ${secret:bap}, step literal).
func basicAuthGit(tgURL string) string {
	ba := "  - name: ba\n    type: http\n    env: prod\n    severity: info\n    url: " + tgURL + "/\n    interval: 1h\n" +
		"    basic_auth:\n      username: monitor\n      password: git-literal-1\n"
	bf := "  - name: bf\n    type: http-flow\n    env: prod\n    severity: info\n    interval: 1h\n" +
		"    basic_auth: { username: top, password: \"${secret:bap}\" }\n" +
		"    steps:\n      - get: " + tgURL + "/a\n        basic_auth: { username: s, password: step-literal-2 }\n"
	return configYAML([]string{ba, bf}, "http://127.0.0.1:1", catchAll)
}

func TestConfigChecksRedactBasicAuth(t *testing.T) {
	t.Setenv("UPTIGHT_SECRET_BAP", "secret-value-1")
	e := newConfigEnvYAML(t, basicAuthGit)
	hidden := []string{"git-literal-1", "step-literal-2", "secret-value-1"}

	code, body := e.do(t, http.MethodGet, "/api/v1/config/checks", "")
	require.Equal(t, http.StatusOK, code, body)
	for _, h := range hidden {
		require.NotContains(t, body, h)
	}
	items := e.list(t, "checks")
	require.Contains(t, findView(t, items, "ba").Spec, "password: '[redacted]'")
	bf := findView(t, items, "bf").Spec
	require.Contains(t, bf, "${secret:bap}")
	require.Contains(t, bf, "password: '[redacted]'")

	code, body = e.do(t, http.MethodGet, "/api/v1/config/checks/ba", "")
	require.Equal(t, http.StatusOK, code, body)
	for _, h := range hidden {
		require.NotContains(t, body, h)
	}
	require.Contains(t, view(t, body).Spec, "username: monitor")
	require.Contains(t, view(t, body).Spec, "password: '[redacted]'")
	// The live check keeps the real password.
	require.Equal(t, "git-literal-1", *e.s.runtime().Checks["ba"].BasicAuth.Password)
}

// basicAuthTarget answers 200 only for Basic user:pass, else 401.
func basicAuthTarget(t *testing.T, user, pass string) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); ok && u == user && p == pass {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(ts.Close)
	return ts
}

const redactedProblem = `basic_auth.password: "[redacted]" stands for a stored password`

func TestUICheckKeepsRedactedPassword(t *testing.T) {
	ctx := context.Background()
	e := newConfigEnv(t)
	tgt := basicAuthTarget(t, "monitor", "ui-literal-9")
	spec := "name: ui-ba\ntype: http\nenv: prod\nseverity: info\ninterval: 1h\nurl: " + tgt.URL + "/\n" +
		"basic_auth:\n  username: monitor\n  password: ui-literal-9\n"

	// 1. Create: the answer is redacted.
	code, body := e.do(t, http.MethodPost, "/api/v1/config/checks", specBody(t, spec))
	require.Equal(t, http.StatusCreated, code, body)
	require.NotContains(t, body, "ui-literal-9")
	require.Contains(t, view(t, body).Spec, "password: '[redacted]'")

	// 2. Get and export are redacted.
	code, body = e.do(t, http.MethodGet, "/api/v1/config/checks/ui-ba", "")
	require.Equal(t, http.StatusOK, code, body)
	require.NotContains(t, body, "ui-literal-9")
	shown := view(t, body).Spec
	require.Contains(t, shown, "password: '[redacted]'")
	code, body = e.do(t, http.MethodGet, "/api/v1/config/checks/ui-ba/export", "")
	require.Equal(t, http.StatusOK, code, body)
	require.Contains(t, body, "password: '[redacted]'")
	require.NotContains(t, body, "ui-literal-9")

	replace := func(s string) string {
		return string(mustJSON(t, map[string]string{"spec": s, "replace": "ui-ba"}))
	}
	// 3. Validate the shown spec in place of the row.
	code, body = e.do(t, http.MethodPost, "/api/v1/config/checks/validate", replace(shown))
	require.Equal(t, http.StatusOK, code, body)
	require.Contains(t, body, `"ok":true`)

	// 4. Test now of the draft uses the stored password.
	code, body = e.do(t, http.MethodPost, "/api/v1/config/checks/test", replace(shown))
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, "up", testStatus(t, body))
	require.NotContains(t, body, "ui-literal-9")

	// 5. Save of the edit form keeps the password.
	edited := strings.Replace(shown, "severity: info", "severity: critical", 1)
	require.NotEqual(t, shown, edited)
	code, body = e.do(t, http.MethodPut, "/api/v1/config/checks/ui-ba", putBody(t, 1, edited))
	require.Equal(t, http.StatusOK, code, body)
	require.NotContains(t, body, "ui-literal-9")
	row, err := e.st.UIObject(ctx, "check", "ui-ba")
	require.NoError(t, err)
	require.Contains(t, row.Spec, "ui-literal-9")
	require.NotContains(t, row.Spec, "[redacted]")
	require.Equal(t, 2, row.Version)
	live := e.s.runtime().Checks["ui-ba"]
	require.Equal(t, "ui-literal-9", *live.BasicAuth.Password)
	require.Equal(t, "critical", live.Severity)

	// 6. Another username with the placeholder is refused.
	other := strings.Replace(edited, "username: monitor", "username: other", 1)
	require.NotEqual(t, edited, other)
	code, body = e.do(t, http.MethodPut, "/api/v1/config/checks/ui-ba", putBody(t, 2, other))
	require.Equal(t, http.StatusUnprocessableEntity, code, body)
	require.Contains(t, problems(t, body)[0], redactedProblem)
	unchanged := func() {
		t.Helper()
		got, err := e.st.UIObject(ctx, "check", "ui-ba")
		require.NoError(t, err)
		require.Equal(t, row.Spec, got.Spec)
		require.Equal(t, 2, got.Version)
	}
	unchanged()

	// 6b. The same username on another host is refused; nothing reaches it.
	var hits atomic.Int32
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(evil.Close)
	moved := strings.Replace(edited, tgt.URL, evil.URL, 1)
	require.NotEqual(t, edited, moved)
	code, body = e.do(t, http.MethodPost, "/api/v1/config/checks/test", replace(moved))
	require.Equal(t, http.StatusUnprocessableEntity, code, body)
	require.Contains(t, problems(t, body)[0], redactedProblem)
	code, body = e.do(t, http.MethodPost, "/api/v1/config/checks/validate", replace(moved))
	require.Equal(t, http.StatusUnprocessableEntity, code, body)
	require.Contains(t, problems(t, body)[0], redactedProblem)
	code, body = e.do(t, http.MethodPut, "/api/v1/config/checks/ui-ba", putBody(t, 2, moved))
	require.Equal(t, http.StatusUnprocessableEntity, code, body)
	require.Contains(t, problems(t, body)[0], redactedProblem)
	require.Zero(t, hits.Load())
	unchanged()
}

func TestUICheckRedactedPasswordOnCreate(t *testing.T) {
	e := newConfigEnv(t)
	spec := checkSpec("ui-new", "info") + "basic_auth:\n  username: monitor\n  password: '[redacted]'\n"
	code, body := e.do(t, http.MethodPost, "/api/v1/config/checks", specBody(t, spec))
	require.Equal(t, http.StatusUnprocessableEntity, code, body)
	require.Contains(t, problems(t, body)[0], redactedProblem)
	require.NotContains(t, e.uiNames(t, "check"), "ui-new")

	// Test now of a new draft is refused the same way.
	code, body = e.do(t, http.MethodPost, "/api/v1/config/checks/test", specBody(t, spec))
	require.Equal(t, http.StatusUnprocessableEntity, code, body)
	require.Contains(t, problems(t, body)[0], redactedProblem)
}

func TestUndecodableCheckRowRedactsPasswords(t *testing.T) {
	e := newConfigEnv(t)
	_, err := e.st.Pool().Exec(context.Background(), `INSERT INTO ui_objects
		(kind, name, spec, version, created_by, created_at, updated_by, updated_at)
		VALUES ('check', 'brk', $1, 1, 'alice', now(), 'alice', now())`,
		"bogus: 1\nbasic_auth:\n  username: u\n  password: row-literal-3\n")
	require.NoError(t, err)

	code, body := e.do(t, http.MethodGet, "/api/v1/config/checks/brk", "")
	require.Equal(t, http.StatusOK, code, body)
	require.NotContains(t, body, "row-literal-3")
	require.Contains(t, view(t, body).Spec, "'[redacted]'")

	code, body = e.do(t, http.MethodGet, "/api/v1/config/checks", "")
	require.Equal(t, http.StatusOK, code, body)
	require.NotContains(t, body, "row-literal-3")
}

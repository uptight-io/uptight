package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/configsrc"
	"uptight.io/uptight/internal/eval"
	"uptight.io/uptight/internal/store"
	"uptight.io/uptight/internal/testutil"
)

// TestMain silences the server's logs so test output stays readable, and
// turns off the first admin's setup link, so its user does not appear in
// unrelated tests (bootstrap_test turns it on).
func TestMain(m *testing.M) {
	slog.SetDefault(slog.New(slog.DiscardHandler))
	noBootstrap = true
	os.Exit(m.Run())
}

const (
	waitFor   = 10 * time.Second
	tick      = 20 * time.Millisecond
	settle    = 500 * time.Millisecond
	testToken = "test-token"
	// testMCPToken is the token of serverConfig's MCP token "test".
	testMCPToken = "test-mcp-token-0123456789"
	// testMaintenanceToken is the token of serverConfig's maintenance token
	// "jenkins".
	testMaintenanceToken = "test-maintenance-token-0123456789abcdef"
)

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

// receiver is a webhook endpoint that records every notification.
type receiver struct {
	*httptest.Server
	mu  sync.Mutex
	got []alert.Notification
}

func newReceiver(t *testing.T) *receiver {
	t.Helper()
	rc := &receiver{}
	rc.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var n alert.Notification
		if err := json.NewDecoder(r.Body).Decode(&n); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		rc.mu.Lock()
		rc.got = append(rc.got, n)
		rc.mu.Unlock()
	}))
	t.Cleanup(rc.Close)
	return rc
}

func (rc *receiver) count(check string, ev alert.Event) int {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	n := 0
	for _, x := range rc.got {
		if x.Check == check && x.Event == ev {
			n++
		}
	}
	return n
}

func (rc *receiver) find(check string, ev alert.Event) (alert.Notification, bool) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	for _, x := range rc.got {
		if x.Check == check && x.Event == ev {
			return x, true
		}
	}
	return alert.Notification{}, false
}

// requireExactlyOne waits until count() is 1, then waits a further 500ms and
// checks it is still 1.
func requireExactlyOne(t *testing.T, count func() int, what string) {
	t.Helper()
	require.Eventually(t, func() bool { return count() >= 1 }, waitFor, tick, "waiting for %s", what)
	time.Sleep(settle)
	require.Equal(t, 1, count(), what)
}

// checkYAML is one http check named name against url.
func checkYAML(name, url string) string {
	return fmt.Sprintf(`  - name: %s
    type: http
    env: prod
    severity: critical
    url: %s/
    interval: 200ms
    fail_threshold: 2
    recovery_threshold: 2
`, name, url)
}

// configYAML builds a config with the given checks, one webhook channel
// "hook" and the given alert_rules block.
func configYAML(checks []string, hookURL, rules string) string {
	return "checks:\n" + strings.Join(checks, "") + fmt.Sprintf(`channels:
  - name: hook
    type: webhook
    url: %s
alert_rules:
%s`, hookURL, rules)
}

// noQuiet turns the config-change quiet off, for tests that expect a
// check added by a later reload to alert at once.
const noQuiet = "defaults:\n  config_quiet: 0s\n"

const catchAll = `  - name: all
    channels: [hook]
`

func writeConfig(t *testing.T, dir, content string) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(content), 0o600))
}

func loadConfig(t *testing.T, content string) *config.Config {
	t.Helper()
	dir := t.TempDir()
	writeConfig(t, dir, content)
	cfg, err := config.LoadDir(dir)
	require.NoError(t, err)
	return cfg
}

func serverConfig() *config.ServerConfig {
	return &config.ServerConfig{
		Listen:    "127.0.0.1:0",
		APIToken:  testToken,
		PublicURL: "https://uptight.example.com",
		Config:    config.ConfigSource{Poll: config.Duration{Duration: time.Hour}},
		Retention: config.RetentionConfig{
			Raw:    config.Duration{Duration: 720 * time.Hour},
			Hourly: config.Duration{Duration: 9600 * time.Hour},
		},
		MCP: config.MCPConfig{Tokens: []config.MCPToken{{Name: "test", Token: testMCPToken}}},
		Maintenance: config.MaintenanceConfig{Tokens: []config.MaintenanceToken{
			{Name: "jenkins", Token: testMaintenanceToken}}},
	}
}

// windowOpts adjusts windowConfig and newWindowEnv.
type windowOpts struct {
	RemindEvery       string // "" = no reminders
	ExtraYAML         string // appended to the config
	NoDefaultAnnounce bool   // leave out maintenance_announce
	DefaultMinWindow  bool   // keep MinWindow 0 (1m)
}

// windowConfig is check site against targetURL, service shop (members:
// site), channels hook (the catch-all rule) and deploys, and
// maintenance_announce: [deploys] unless opts.NoDefaultAnnounce.
func windowConfig(hookURL, deploysURL, targetURL string, opts windowOpts) string {
	remind := ""
	if opts.RemindEvery != "" {
		remind = "    remind_every: " + opts.RemindEvery + "\n"
	}
	out := fmt.Sprintf(`checks:
  - name: site
    type: http
    env: prod
    severity: critical
    url: %s/
    interval: 200ms
    fail_threshold: 1
    recovery_threshold: 1
services:
  - name: shop
    display: Shop
    members:
      checks: [site]
channels:
  - name: hook
    type: webhook
    url: %s
  - name: deploys
    type: webhook
    url: %s
alert_rules:
  - name: all
    channels: [hook]
%s`, targetURL, hookURL, deploysURL, remind)
	if !opts.NoDefaultAnnounce {
		out += "maintenance_announce: [deploys]\n"
	}
	return out + opts.ExtraYAML
}

// windowEnv is a running server with windowConfig: the site target tg, the
// hook receiver rc, the deploys receiver deploys and an HTTP front end at
// url.
type windowEnv struct {
	s       *Server
	st      *store.Store
	tg      *target
	rc      *receiver
	deploys *receiver
	url     string
}

// newWindowEnv starts a full server with windowConfig(opts) whose site
// target answers 200; MinWindow is 1s unless opts.DefaultMinWindow.
func newWindowEnv(t *testing.T, opts windowOpts) *windowEnv {
	t.Helper()
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusOK)
	rc, deploys := newReceiver(t), newReceiver(t)
	dir := t.TempDir()
	writeConfig(t, dir, windowConfig(rc.URL, deploys.URL, tg.URL, opts))
	s := New(serverConfig(), st, configsrc.Dir{Path: dir})
	s.DispatchInterval = 50 * time.Millisecond
	s.SweepInterval = 100 * time.Millisecond
	s.ReminderInterval = 100 * time.Millisecond
	if !opts.DefaultMinWindow {
		s.MinWindow = time.Second
	}
	startRun(t, s)
	require.Eventually(t, s.serving, waitFor, tick)
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)
	return &windowEnv{s: s, st: st, tg: tg, rc: rc, deploys: deploys, url: hs.URL}
}

// jenkins sends an API request with the maintenance token "jenkins".
func jenkins(t *testing.T, method, url, body string, headers ...string) (int, string) {
	t.Helper()
	return bearer(t, testMaintenanceToken, method, url, body, headers...)
}

// bearer sends an API request with Authorization "Bearer <token>".
func bearer(t *testing.T, token, method, url, body string, headers ...string) (int, string) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, rd)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+token)
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, string(b)
}

func openStore(t *testing.T, url string) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), url)
	require.NoError(t, err)
	t.Cleanup(st.Close)
	require.NoError(t, st.Migrate(context.Background()))
	return st
}

// newTestServer returns a Server on a migrated store with its engine loaded,
// for tests that drive Apply/Reload without Run.
func newTestServer(t *testing.T, st *store.Store, src configsrc.Source) *Server {
	t.Helper()
	s := New(serverConfig(), st, src)
	s.DispatchInterval = 50 * time.Millisecond
	require.NoError(t, s.engine.Load(context.Background()))
	t.Cleanup(s.sched.Stop)
	return s
}

// startRun runs s in the background and returns a function that stops it and
// returns Run's error.
func startRun(t *testing.T, s *Server) func() error {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- s.Run(ctx) }()
	// Run builds the elector first; until then serving() is true, as for a
	// server that never runs.
	require.Eventually(t, func() bool { return s.elector.Load() != nil }, waitFor, time.Millisecond)
	var once sync.Once
	var err error
	stop := func() error {
		once.Do(func() {
			cancel()
			select {
			case err = <-errc:
			case <-time.After(15 * time.Second):
				err = fmt.Errorf("Run did not return")
			}
		})
		return err
	}
	t.Cleanup(func() { _ = stop() })
	return stop
}

func outboxEvents(t *testing.T, st *store.Store, check string, ev alert.Event) []alert.Notification {
	t.Helper()
	rows, err := st.Pool().Query(context.Background(),
		`SELECT payload FROM outbox WHERE event = $1 AND payload->>'check' = $2 ORDER BY id`, string(ev), check)
	require.NoError(t, err)
	defer rows.Close()
	var out []alert.Notification
	for rows.Next() {
		var p []byte
		require.NoError(t, rows.Scan(&p))
		var n alert.Notification
		require.NoError(t, json.Unmarshal(p, &n))
		out = append(out, n)
	}
	require.NoError(t, rows.Err())
	return out
}

func openIncidentMessage(t *testing.T, st *store.Store, check string) (string, bool) {
	t.Helper()
	open, err := st.OpenIncidents(context.Background())
	require.NoError(t, err)
	inc, ok := open[check]
	return inc.Message, ok
}

func TestEndToEndDownAndRecovery(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusInternalServerError)
	rc := newReceiver(t)
	dir := t.TempDir()
	writeConfig(t, dir, configYAML([]string{checkYAML("site", tg.URL)}, rc.URL, catchAll))

	s := New(serverConfig(), st, configsrc.Dir{Path: dir})
	s.DispatchInterval = 50 * time.Millisecond
	stop := startRun(t, s)

	requireExactlyOne(t, func() int { return rc.count("site", alert.EventOpened) }, "opened")
	n, _ := rc.find("site", alert.EventOpened)
	require.Equal(t, "down", n.Level.String())
	require.Equal(t, "step 1 GET / returned 500 (expected 2xx)", n.Message)
	require.Equal(t, "https://uptight.example.com/checks/site", n.Link)

	tg.code.Store(http.StatusOK)
	requireExactlyOne(t, func() int { return rc.count("site", alert.EventResolved) }, "resolved")
	require.NoError(t, stop())
}

func TestApplyRetiredCheckResolvesIncident(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusInternalServerError)
	other := newTarget(t, http.StatusOK)
	s := newTestServer(t, st, configsrc.Dir{Path: t.TempDir()})
	ctx := context.Background()

	with := loadConfig(t, noQuiet+configYAML([]string{checkYAML("site", tg.URL), checkYAML("other", other.URL)}, "http://127.0.0.1:1", catchAll))
	without := loadConfig(t, noQuiet+configYAML([]string{checkYAML("other", other.URL)}, "http://127.0.0.1:1", catchAll))

	require.NoError(t, s.Apply(ctx, with, "rev1"))
	require.Eventually(t, func() bool { return len(outboxEvents(t, st, "site", alert.EventOpened)) == 1 }, waitFor, tick)

	require.NoError(t, s.Apply(ctx, without, "rev2"))
	resolved := outboxEvents(t, st, "site", alert.EventResolved)
	require.Len(t, resolved, 1)
	require.Equal(t, "check removed from config", resolved[0].Message)
	require.Equal(t, "http", resolved[0].Type)
	require.Equal(t, []string{"other"}, s.sched.Running())

	require.NoError(t, s.Apply(ctx, with, "rev3"))
	require.Eventually(t, func() bool { return len(outboxEvents(t, st, "site", alert.EventOpened)) >= 2 }, waitFor, tick)
	time.Sleep(settle)
	require.Len(t, outboxEvents(t, st, "site", alert.EventOpened), 2, "exactly one new opened")
	require.Len(t, outboxEvents(t, st, "site", alert.EventResolved), 1)
}

func TestApplyRetriesFailedRetiredResolve(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusInternalServerError)
	other := newTarget(t, http.StatusOK)
	s := newTestServer(t, st, configsrc.Dir{Path: t.TempDir()})
	ctx := context.Background()

	with := loadConfig(t, noQuiet+configYAML([]string{checkYAML("site", tg.URL), checkYAML("other", other.URL)}, "http://127.0.0.1:1", catchAll))
	without := loadConfig(t, noQuiet+configYAML([]string{checkYAML("other", other.URL)}, "http://127.0.0.1:1", catchAll))

	require.NoError(t, s.Apply(ctx, with, "rev1"))
	require.Eventually(t, func() bool { return len(outboxEvents(t, st, "site", alert.EventOpened)) == 1 }, waitFor, tick)

	// Resolving any incident now fails in the database.
	_, err := st.Pool().Exec(ctx, `CREATE FUNCTION fail_resolve() RETURNS trigger LANGUAGE plpgsql AS
		$$ BEGIN RAISE EXCEPTION 'injected resolve failure'; END $$`)
	require.NoError(t, err)
	_, err = st.Pool().Exec(ctx, `CREATE TRIGGER fail_resolve BEFORE UPDATE ON incidents FOR EACH ROW
		WHEN (NEW.resolved_at IS NOT NULL) EXECUTE FUNCTION fail_resolve()`)
	require.NoError(t, err)

	require.NoError(t, s.Apply(ctx, without, "rev2"))
	require.Empty(t, outboxEvents(t, st, "site", alert.EventResolved))
	_, open := openIncidentMessage(t, st, "site")
	require.True(t, open, "first resolve failed, incident still open")

	_, err = st.Pool().Exec(ctx, `DROP TRIGGER fail_resolve ON incidents`)
	require.NoError(t, err)

	// site is no longer newly retired, but the next Apply still resolves it.
	require.NoError(t, s.Apply(ctx, without, "rev3"))
	resolved := outboxEvents(t, st, "site", alert.EventResolved)
	require.Len(t, resolved, 1)
	require.Equal(t, "check removed from config", resolved[0].Message)
	require.Equal(t, "http", resolved[0].Type)
	_, open = openIncidentMessage(t, st, "site")
	require.False(t, open)
	_, openID, _ := s.engine.Snapshot("site")
	require.Zero(t, openID)
}

func TestReloadRejectsInvalidConfig(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusOK)
	rc := newReceiver(t)
	dir := t.TempDir()
	prodOnly := `  - name: prod
    match: {env: prod}
    channels: [hook]
`
	good := configYAML([]string{checkYAML("site", tg.URL)}, rc.URL, prodOnly)
	writeConfig(t, dir, good)

	s := New(serverConfig(), st, configsrc.Dir{Path: dir})
	s.DispatchInterval = 50 * time.Millisecond
	stop := startRun(t, s)
	require.Eventually(t, func() bool { return s.runtime() != nil }, waitFor, tick)

	require.NoError(t, os.WriteFile(filepath.Join(dir, "bad.yaml"), []byte("checks:\n  - name: broken\n    type: nope\n"), 0o600))
	res := s.Reload(context.Background(), false)
	require.False(t, res.Applied)
	require.NotEmpty(t, res.Problems)
	require.Equal(t, []string{"site"}, s.sched.Running())

	requireExactlyOne(t, func() int { return rc.count("uptight-config", alert.EventOpened) }, "uptight-config opened")
	n, _ := rc.find("uptight-config", alert.EventOpened)
	require.Equal(t, "down", n.Level.String())
	require.True(t, strings.HasPrefix(n.Message, "config "+res.Revision[:12]+" rejected: "), n.Message)

	require.NoError(t, os.Remove(filepath.Join(dir, "bad.yaml")))
	res = s.Reload(context.Background(), false)
	require.True(t, res.Applied, res.Problems)
	requireExactlyOne(t, func() int { return rc.count("uptight-config", alert.EventResolved) }, "uptight-config resolved")
	require.NoError(t, stop())
}

func gitRun(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
	return strings.TrimSpace(string(out))
}

func gitCommit(t *testing.T, scratch, content, msg string) string {
	t.Helper()
	writeConfig(t, scratch, content)
	gitRun(t, scratch, "add", ".")
	gitRun(t, scratch, "commit", "-m", msg)
	gitRun(t, scratch, "push", "origin", "main")
	return gitRun(t, scratch, "rev-parse", "HEAD")
}

func TestRunFallsBackToLastAppliedRevision(t *testing.T) {
	t.Setenv("GIT_AUTHOR_NAME", "t")
	t.Setenv("GIT_AUTHOR_EMAIL", "t@example.com")
	t.Setenv("GIT_COMMITTER_NAME", "t")
	t.Setenv("GIT_COMMITTER_EMAIL", "t@example.com")
	dbURL := testutil.NewDB(t)
	st := openStore(t, dbURL)
	tg := newTarget(t, http.StatusOK)
	rc := newReceiver(t)

	root := t.TempDir()
	bare := filepath.Join(root, "bare.git")
	gitRun(t, root, "init", "--bare", bare) // no -b: git < 2.28 on Ubuntu 18.04/20.04
	gitRun(t, bare, "symbolic-ref", "HEAD", "refs/heads/main")
	scratch := filepath.Join(root, "scratch")
	gitRun(t, root, "clone", bare, scratch)
	gitRun(t, scratch, "checkout", "-B", "main")
	goodSHA := gitCommit(t, scratch, configYAML([]string{checkYAML("site", tg.URL)}, rc.URL, catchAll), "good")
	work := filepath.Join(root, "work")

	a := New(serverConfig(), st, configsrc.Git{URL: bare, Branch: "main", WorkDir: work})
	stopA := startRun(t, a)
	require.Eventually(t, func() bool {
		rev, ok, err := st.LastAppliedRevision(context.Background())
		return err == nil && ok && rev == goodSHA
	}, waitFor, tick)
	require.NoError(t, stopA())

	badSHA := gitCommit(t, scratch, "checks:\n  - name: broken\n    type: nope\n", "bad")

	b := New(serverConfig(), st, configsrc.Git{URL: bare, Branch: "main", WorkDir: work})
	stopB := startRun(t, b)
	require.Eventually(t, func() bool { return b.runtime() != nil }, waitFor, tick)
	require.Equal(t, goodSHA, b.runtime().Revision)
	require.Equal(t, []string{"site"}, b.sched.Running())
	require.Eventually(t, func() bool { _, ok := openIncidentMessage(t, st, "uptight-config"); return ok }, waitFor, tick)
	msg, _ := openIncidentMessage(t, st, "uptight-config")
	require.True(t, strings.HasPrefix(msg, "config "+badSHA[:12]+" rejected: "), msg)
	require.NoError(t, stopB())

	// The git host becomes unreachable.
	gitRun(t, work, "remote", "set-url", "origin", "/nonexistent")
	c := New(serverConfig(), st, configsrc.Git{URL: "/nonexistent", Branch: "main", WorkDir: work})
	stopC := startRun(t, c)
	require.Eventually(t, func() bool { return c.runtime() != nil }, waitFor, tick)
	require.Equal(t, goodSHA, c.runtime().Revision)
	require.Equal(t, []string{"site"}, c.sched.Running())
	// The startup fetch failure is failure 1 of 3: only logged.
	state, _, _ := c.engine.Snapshot("uptight-config")
	require.True(t, strings.HasPrefix(state.LastMessage, "config "+badSHA[:12]+" rejected: "), state.LastMessage)
	c.Reload(context.Background(), false)
	c.Reload(context.Background(), false)
	state, _, _ = c.engine.Snapshot("uptight-config")
	require.True(t, strings.HasPrefix(state.LastMessage, "config fetch failed: "), state.LastMessage)
	require.Equal(t, "down", state.Status.String())
	_, open := openIncidentMessage(t, st, "uptight-config")
	require.True(t, open)
	require.NoError(t, stopC())
}

func TestRetiredWhileDownResolvesWithCheckRow(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusInternalServerError)
	other := newTarget(t, http.StatusOK)
	rc := newReceiver(t)
	dir := t.TempDir()
	writeConfig(t, dir, configYAML([]string{checkYAML("site", tg.URL), checkYAML("other", other.URL)}, rc.URL, catchAll))

	a := New(serverConfig(), st, configsrc.Dir{Path: dir})
	stopA := startRun(t, a)
	require.Eventually(t, func() bool { _, ok := openIncidentMessage(t, st, "site"); return ok }, waitFor, tick)
	require.NoError(t, stopA())

	writeConfig(t, dir, configYAML([]string{checkYAML("other", other.URL)}, rc.URL, catchAll))
	b := New(serverConfig(), st, configsrc.Dir{Path: dir})
	stopB := startRun(t, b)
	require.Eventually(t, func() bool { return len(outboxEvents(t, st, "site", alert.EventResolved)) == 1 }, waitFor, tick)
	n := outboxEvents(t, st, "site", alert.EventResolved)[0]
	require.Equal(t, "check removed from config", n.Message)
	require.Equal(t, "http", n.Type)
	require.Equal(t, "prod", n.Env)
	require.Equal(t, "critical", n.Severity)
	_, open := openIncidentMessage(t, st, "site")
	require.False(t, open)
	require.NoError(t, stopB())
}

func TestRunFailsOnInvalidInitialConfig(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	dir := t.TempDir()
	writeConfig(t, dir, "checks:\n  - name: broken\n    type: nope\n")
	s := New(serverConfig(), st, configsrc.Dir{Path: dir})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	err := s.Run(ctx)
	require.Error(t, err)
	require.Nil(t, s.runtime())
}

func TestReloadUnchanged(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusOK)
	dir := t.TempDir()
	writeConfig(t, dir, configYAML([]string{checkYAML("site", tg.URL)}, "http://127.0.0.1:1", catchAll))
	s := newTestServer(t, st, configsrc.Dir{Path: dir})

	first := s.Reload(context.Background(), false)
	require.True(t, first.Applied, first.Problems)
	require.False(t, first.Unchanged)
	second := s.Reload(context.Background(), false)
	require.True(t, second.Unchanged)
	require.False(t, second.Applied)
	require.Equal(t, first.Revision, second.Revision)
}

func TestChecksSpecHasNoSecrets(t *testing.T) {
	t.Setenv("UPTIGHT_SECRET_API_KEY", "s3cr3t-value")
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusOK)
	s := newTestServer(t, st, configsrc.Dir{Path: t.TempDir()})
	site := checkYAML("site", tg.URL) + "    headers:\n      Authorization: Bearer ${secret:api_key}\n"
	cfg := loadConfig(t, configYAML([]string{site}, "http://127.0.0.1:1", catchAll))
	require.NoError(t, s.Apply(context.Background(), cfg, "rev1"))

	var spec string
	require.NoError(t, st.Pool().QueryRow(context.Background(), `SELECT spec::text FROM checks WHERE name = 'site'`).Scan(&spec))
	require.Contains(t, spec, "${secret:api_key}")
	require.NotContains(t, spec, "s3cr3t-value")
}

func TestReloadRecoversAfterFetchFailure(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusOK)
	dir := filepath.Join(t.TempDir(), "cfg")
	require.NoError(t, os.Mkdir(dir, 0o700))
	content := configYAML([]string{checkYAML("site", tg.URL)}, "http://127.0.0.1:1", catchAll)
	writeConfig(t, dir, content)
	s := newTestServer(t, st, configsrc.Dir{Path: dir})
	ctx := context.Background()
	require.True(t, s.Reload(ctx, false).Applied)

	require.NoError(t, os.RemoveAll(dir))
	var res ReloadResult
	for range fetchFailLimit {
		res = s.Reload(ctx, false)
	}
	require.False(t, res.Applied)
	require.Len(t, res.Problems, 1)
	require.True(t, strings.HasPrefix(res.Problems[0], "config fetch failed: "), res.Problems[0])
	state, _, _ := s.engine.Snapshot("uptight-config")
	require.Equal(t, "down", state.Status.String())

	// Same revision as the live one, but uptight-config is down: re-applied.
	require.NoError(t, os.Mkdir(dir, 0o700))
	writeConfig(t, dir, content)
	res = s.Reload(ctx, false)
	require.True(t, res.Applied, res.Problems)
	require.False(t, res.Unchanged)
	state, _, _ = s.engine.Snapshot("uptight-config")
	require.Equal(t, "up", state.Status.String())
	require.Len(t, outboxEvents(t, st, "uptight-config", alert.EventResolved), 1)
	require.True(t, s.Reload(ctx, false).Unchanged)
}

func TestScrubberHidesGitPassword(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusOK)
	sc := serverConfig()
	sc.Config.Git = &config.GitSource{URL: "https://user:s3cr3tpass@git.example.com/x.git"}
	s := New(sc, st, configsrc.Dir{Path: t.TempDir()})
	t.Cleanup(s.sched.Stop)
	cfg := loadConfig(t, configYAML([]string{checkYAML("site", tg.URL)}, "http://127.0.0.1:1", catchAll))
	require.NoError(t, s.Apply(context.Background(), cfg, "rev1"))
	require.Equal(t, "fetch [redacted] failed", s.runtime().Scrubber.Scrub("fetch s3cr3tpass failed"))
}

func TestFetchFailuresReportAfterThree(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusOK)
	dir := filepath.Join(t.TempDir(), "cfg")
	require.NoError(t, os.Mkdir(dir, 0o700))
	content := configYAML([]string{checkYAML("site", tg.URL)}, "http://127.0.0.1:1", catchAll)
	writeConfig(t, dir, content)
	s := newTestServer(t, st, configsrc.Dir{Path: dir})
	ctx := context.Background()
	require.True(t, s.Reload(ctx, false).Applied)

	require.NoError(t, os.RemoveAll(dir))
	for i := 1; i <= 2; i++ {
		res := s.Reload(ctx, false)
		require.False(t, res.Applied)
		require.True(t, strings.HasPrefix(res.Problems[0], "config fetch failed: "), res.Problems[0])
		state, _, _ := s.engine.Snapshot("uptight-config")
		require.Equal(t, "up", state.Status.String(), "failure %d is only logged", i)
		require.Empty(t, outboxEvents(t, st, "uptight-config", alert.EventOpened))
	}
	s.Reload(ctx, false)
	require.Len(t, outboxEvents(t, st, "uptight-config", alert.EventOpened), 1, "third failure opens an incident")
	msg, open := openIncidentMessage(t, st, "uptight-config")
	require.True(t, open)
	require.True(t, strings.HasPrefix(msg, "config fetch failed: "), msg)

	require.NoError(t, os.Mkdir(dir, 0o700))
	writeConfig(t, dir, content)
	require.True(t, s.Reload(ctx, false).Applied)
	require.Len(t, outboxEvents(t, st, "uptight-config", alert.EventResolved), 1)

	// The counter was reset by the good fetch.
	require.NoError(t, os.RemoveAll(dir))
	s.Reload(ctx, false)
	s.Reload(ctx, false)
	require.Len(t, outboxEvents(t, st, "uptight-config", alert.EventOpened), 1)
}

func TestApplyCompilesServices(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusOK)
	s := newTestServer(t, st, configsrc.Dir{Path: t.TempDir()})
	cfg := loadConfig(t, configYAML([]string{checkYAML("site", tg.URL)}, "http://127.0.0.1:1", catchAll)+`services:
  - name: portal
    display: Portal
    members:
      checks: [site]
`)
	require.NoError(t, s.Apply(context.Background(), cfg, "rev1"))
	rt := s.runtime()
	require.Equal(t, []string{"portal"}, rt.Services.Of(rt.Checks["site"]))
}

// pinSource serves a fixed tip and checks out one earlier revision.
type pinSource struct {
	tipDir, tipRev, goodDir, goodRev string
}

func (p pinSource) Fetch(context.Context) (string, string, error) { return p.tipDir, p.tipRev, nil }

func (p pinSource) Checkout(_ context.Context, rev string) (string, error) {
	if rev != p.goodRev {
		return "", fmt.Errorf("unknown revision %s", rev)
	}
	return p.goodDir, nil
}

func TestStartupFallbackStatus(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusOK)
	src := pinSource{tipDir: t.TempDir(), tipRev: "tiprev", goodDir: t.TempDir(), goodRev: "goodrev"}
	writeConfig(t, src.tipDir, "checks:\n"+brokenCheck)
	// The good revision has no catch-all rule, so it has a warning.
	writeConfig(t, src.goodDir, configYAML([]string{checkYAML("site", tg.URL)}, "http://127.0.0.1:1",
		"  - name: prod\n    match: {env: prod}\n    channels: [hook]\n"))
	require.NoError(t, st.RecordRevision(context.Background(), "goodrev", true, nil, time.Now()))

	s := New(serverConfig(), st, src)
	stop := startRun(t, s)
	require.Eventually(t, func() bool { return len(s.currentStatus().Warnings) > 0 }, waitFor, tick,
		"the status shows the fallback's warnings")
	require.Equal(t, "goodrev", s.runtime().Revision)
	// The runtime is live before promotion finishes; until then the API
	// answers 503 "not ready".
	require.Eventually(t, s.serving, waitFor, tick)

	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)
	code, body := admin(t, http.MethodGet, hs.URL+"/api/v1/config/status", "")
	require.Equal(t, http.StatusOK, code, body)
	var v ConfigStatusView
	require.NoError(t, json.Unmarshal([]byte(body), &v), body)
	require.Equal(t, "goodrev", v.Live.Revision, "the live revision is the fallback")
	require.Equal(t, []string{"alert_rules: no rule with an empty match; uptight's own alerts will go to every channel"},
		v.Warnings)
	require.Equal(t, "tiprev", v.LastReload.Revision, "the rejected tip is the last reload")
	require.False(t, v.LastReload.Applied)
	require.NotEmpty(t, v.LastReload.Problems)
	require.Equal(t, "startup", v.LastReload.Trigger)
	require.NoError(t, stop())
}

// certWarnDefaults sets 5 warn days, 14 for env prod.
const certWarnDefaults = "defaults:\n  cert_warn_days: 5\n  overrides:\n    - match: { env: prod }\n      cert_warn_days: 14\n"

func TestApplyResolvesCertWarnDays(t *testing.T) {
	e := newConfigEnvYAML(t, func(tgURL string) string {
		staging := strings.Replace(checkYAML("s", tgURL), "env: prod", "env: staging", 1)
		own := checkYAML("w", tgURL) + "    cert: { warn_days: 30 }\n"
		return certWarnDefaults + configYAML([]string{checkYAML("p", tgURL), staging, own}, "http://127.0.0.1:1", catchAll)
	})
	rt := e.s.runtime()
	require.Equal(t, 14, rt.Settings["p"].CertWarnDays)
	require.Equal(t, 5, rt.Settings["s"].CertWarnDays)
	require.Equal(t, 30, rt.Settings["w"].CertWarnDays)
}

func TestApplyResolvesMaxMS(t *testing.T) {
	e := newConfigEnvYAML(t, func(tgURL string) string {
		own := checkYAML("own", tgURL) + "    expect: { max_ms: 500 }\n"
		tcp := "  - name: t\n    type: tcp\n    env: prod\n    severity: info\n    host: 127.0.0.1\n    port: 1\n    interval: 1h\n"
		return "defaults:\n  by_type:\n    http: { timeout: 30s, max_ms: 16000 }\n" +
			configYAML([]string{checkYAML("h", tgURL), own, tcp}, "http://127.0.0.1:1", catchAll)
	})
	rt := e.s.runtime()
	require.Equal(t, 16000, rt.Settings["h"].MaxMS)
	require.Equal(t, 500, rt.Settings["own"].MaxMS)
	require.Equal(t, 0, rt.Settings["t"].MaxMS)
	require.Equal(t, 0, rt.Checks["h"].Expect.MaxMS, "the runtime config is not filled")
}

func TestApplyScrubsBasicAuth(t *testing.T) {
	t.Setenv("UPTIGHT_SECRET_BA", "pw-from-secret")
	e := newConfigEnvYAML(t, func(tgURL string) string {
		a := checkYAML("a", tgURL) + "    basic_auth: { username: u1, password: pw-literal-1 }\n"
		b := "  - name: b\n    type: http-flow\n    env: prod\n    severity: critical\n    interval: 200ms\n    steps:\n" +
			"      - get: " + tgURL + "/\n        basic_auth: { username: u2, password: \"${secret:ba}\" }\n"
		return configYAML([]string{a, b}, "http://127.0.0.1:1", catchAll)
	})
	sc := e.s.runtime().Scrubber
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	for _, v := range []string{"pw-literal-1", b64("u1:pw-literal-1"), "pw-from-secret", b64("u2:pw-from-secret")} {
		require.Equal(t, "x [redacted] y", sc.Scrub("x "+v+" y"), v)
	}
	require.Equal(t, "u1", sc.Scrub("u1"))
}

func TestApplyAgentsOnlyNoJob(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	s := newTestServer(t, st, nil)
	tg := newTarget(t, http.StatusOK)
	probe := func(central string) string {
		return `checks:
  - name: billing-internal
    type: http
    env: qa
    severity: critical
    url: ` + tg.URL + `/
    interval: 100ms
    headers: { X-Token: "${secret:missing}" }
    run_from:
      agents: { host: ["app-qa-*"] }
` + central
	}
	ctx := context.Background()
	require.NoError(t, s.Apply(ctx, loadConfig(t, probe("")), "rev1"))
	_, ok := s.runtime().Checks["billing-internal"]
	require.True(t, ok)
	time.Sleep(200 * time.Millisecond)
	var n int
	require.NoError(t, st.Pool().QueryRow(ctx, `SELECT count(*) FROM results r JOIN checks c ON c.id = r.check_id
		WHERE c.name = 'billing-internal'`).Scan(&n))
	require.Zero(t, n)

	err := s.Apply(ctx, loadConfig(t, probe("      central: true\n")), "rev2")
	require.Error(t, err)
	require.Contains(t, err.Error(), "missing")
}

func TestLiveAlertRuleUpdatesOpenIncidents(t *testing.T) {
	twoChannelYAML := func(tgURL, rcOldURL, rcNewURL, rules string, withCheck bool) string {
		chks := ""
		if withCheck {
			chks = checkYAML("site", tgURL)
		}
		return fmt.Sprintf(`%schannels:
  - name: old
    type: webhook
    url: %s
  - name: new
    type: webhook
    url: %s
alert_rules:
%s
checks:
%s`, noQuiet, rcOldURL, rcNewURL, rules, chks)
	}

	outboxByChannel := func(t *testing.T, st *store.Store, ch string, ev alert.Event) []alert.Notification {
		t.Helper()
		rs, err := st.Pool().Query(context.Background(),
			`SELECT payload FROM outbox WHERE channel = $1 AND event = $2 ORDER BY id`, ch, string(ev))
		require.NoError(t, err)
		defer rs.Close()
		var out []alert.Notification
		for rs.Next() {
			var raw []byte
			require.NoError(t, rs.Scan(&raw))
			var n alert.Notification
			require.NoError(t, json.Unmarshal(raw, &n))
			out = append(out, n)
		}
		require.NoError(t, rs.Err())
		return out
	}

	t.Run("moving channel moves reminders and resolve off old rule", func(t *testing.T) {
		ctx := context.Background()
		st := openStore(t, testutil.NewDB(t))
		tg := newTarget(t, http.StatusInternalServerError)
		rcOld, rcNew := newReceiver(t), newReceiver(t)
		dir := t.TempDir()
		rulesOld := "  - name: down-rule\n    match: { level: [down] }\n    channels: [old]\n    remind_every: 100ms\n"
		writeConfig(t, dir, twoChannelYAML(tg.URL, rcOld.URL, rcNew.URL, rulesOld, true))
		s := New(serverConfig(), st, configsrc.Dir{Path: dir})
		s.DispatchInterval = 25 * time.Millisecond
		s.ReminderInterval = 40 * time.Millisecond
		s.SweepInterval = 50 * time.Millisecond
		startRun(t, s)
		require.Eventually(t, s.serving, waitFor, tick)

		require.Eventually(t, func() bool { return rcOld.count("site", alert.EventOpened) == 1 }, waitFor, tick)
		require.Eventually(t, func() bool { return rcOld.count("site", alert.EventReminder) >= 1 }, waitFor, tick)

		rulesNew := "  - name: down-rule\n    match: { level: [down] }\n    channels: [new]\n    remind_every: 100ms\n"
		writeConfig(t, dir, twoChannelYAML(tg.URL, rcOld.URL, rcNew.URL, rulesNew, true))
		require.NoError(t, s.Apply(ctx, loadConfig(t, twoChannelYAML(tg.URL, rcOld.URL, rcNew.URL, rulesNew, true)), "rev2"))

		require.Eventually(t, func() bool {
			open, err := st.OpenIncidents(ctx)
			return err == nil && len(open["site"].Channels) == 1 && open["site"].Channels[0] == "new"
		}, waitFor, tick)

		oldCountAfterReload := rcOld.count("site", alert.EventReminder)
		require.Eventually(t, func() bool { return rcNew.count("site", alert.EventReminder) >= 1 }, waitFor, tick)
		require.Equal(t, oldCountAfterReload, rcOld.count("site", alert.EventReminder), "old channel receives no more reminders")

		tg.code.Store(http.StatusOK)
		require.Eventually(t, func() bool { return rcNew.count("site", alert.EventResolved) == 1 }, waitFor, tick)
		time.Sleep(settle)
		require.Zero(t, rcOld.count("site", alert.EventResolved), "resolve goes onto new rule channel only")
	})

	t.Run("adding silence rule stops reminders and resolve", func(t *testing.T) {
		ctx := context.Background()
		st := openStore(t, testutil.NewDB(t))
		tg := newTarget(t, http.StatusInternalServerError)
		rcOld, rcNew := newReceiver(t), newReceiver(t)
		dir := t.TempDir()
		rulesV1 := "  - name: all\n    match: {}\n    channels: [old]\n    remind_every: 100ms\n"
		writeConfig(t, dir, twoChannelYAML(tg.URL, rcOld.URL, rcNew.URL, rulesV1, true))
		s := New(serverConfig(), st, configsrc.Dir{Path: dir})
		s.DispatchInterval = 25 * time.Millisecond
		s.ReminderInterval = 40 * time.Millisecond
		s.SweepInterval = 50 * time.Millisecond
		startRun(t, s)
		require.Eventually(t, s.serving, waitFor, tick)
		require.Eventually(t, func() bool { return rcOld.count("site", alert.EventOpened) == 1 }, waitFor, tick)

		rulesSilenced := rulesV1 + "  - name: quiet-site\n    match: { check: [site] }\n    replace: true\n"
		require.NoError(t, s.Apply(ctx, loadConfig(t, twoChannelYAML(tg.URL, rcOld.URL, rcNew.URL, rulesSilenced, true)), "rev2"))

		open, err := st.OpenIncidents(ctx)
		require.NoError(t, err)
		require.Empty(t, open["site"].Channels)
		require.Zero(t, open["site"].RemindEvery)
		remBefore := len(outboxByChannel(t, st, "old", alert.EventReminder))

		tg.code.Store(http.StatusOK)
		require.Eventually(t, func() bool {
			open, err := st.OpenIncidents(ctx)
			return err == nil && len(open) == 0
		}, waitFor, tick)
		time.Sleep(settle)
		require.Len(t, outboxByChannel(t, st, "old", alert.EventReminder), remBefore)
		require.Empty(t, outboxByChannel(t, st, "old", alert.EventResolved))
	})

	t.Run("held mute released onto live rules", func(t *testing.T) {
		ctx := context.Background()
		st := openStore(t, testutil.NewDB(t))
		tg := newTarget(t, http.StatusOK)
		rcOld, rcNew := newReceiver(t), newReceiver(t)
		dir := t.TempDir()
		rulesV1 := "  - name: all\n    match: {}\n    channels: [old]\n"
		writeConfig(t, dir, twoChannelYAML(tg.URL, rcOld.URL, rcNew.URL, rulesV1, true))
		s := New(serverConfig(), st, configsrc.Dir{Path: dir})
		s.DispatchInterval = 25 * time.Millisecond
		s.SweepInterval = 50 * time.Millisecond
		startRun(t, s)
		require.Eventually(t, s.serving, waitFor, tick)
		hs := httptest.NewServer(s.Handler())
		t.Cleanup(hs.Close)

		v := createMute(t, hs.URL, `{"kind":"check","target":"site","duration":"1h"}`)
		tg.code.Store(http.StatusInternalServerError)
		require.Eventually(t, func() bool { ev, ok := heldEvent(t, st, "site"); return ok && ev == "opened" }, waitFor, tick)

		rulesMoved := "  - name: all\n    match: {}\n    channels: [new]\n"
		require.NoError(t, s.Apply(ctx, loadConfig(t, twoChannelYAML(tg.URL, rcOld.URL, rcNew.URL, rulesMoved, true)), "rev2"))

		endMute(t, hs.URL, v.ID)
		require.Eventually(t, func() bool { return rcNew.count("site", alert.EventOpened) == 1 }, waitFor, tick)
		require.Zero(t, rcOld.count("site", alert.EventOpened))
	})

	t.Run("retire in same commit as silence suppresses resolve", func(t *testing.T) {
		ctx := context.Background()
		st := openStore(t, testutil.NewDB(t))
		tg := newTarget(t, http.StatusInternalServerError)
		rcOld, rcNew := newReceiver(t), newReceiver(t)
		s := newTestServer(t, st, configsrc.Dir{Path: t.TempDir()})

		rulesV1 := "  - name: all\n    match: {}\n    channels: [old]\n"
		require.NoError(t, s.Apply(ctx, loadConfig(t, twoChannelYAML(tg.URL, rcOld.URL, rcNew.URL, rulesV1, true)), "rev1"))
		require.Eventually(t, func() bool { return len(outboxByChannel(t, st, "old", alert.EventOpened)) == 1 }, waitFor, tick)

		rulesSilenced := rulesV1 + "  - name: quiet-site\n    match: { check: [site] }\n    replace: true\n"
		require.NoError(t, s.Apply(ctx, loadConfig(t, twoChannelYAML(tg.URL, rcOld.URL, rcNew.URL, rulesSilenced, false)), "rev2"))
		open, err := st.OpenIncidents(ctx)
		require.NoError(t, err)
		require.Empty(t, open)
		require.Empty(t, outboxByChannel(t, st, "old", alert.EventResolved))
	})

	t.Run("retire in same commit as silence suppresses announced flapping stable", func(t *testing.T) {
		ctx := context.Background()
		st := openStore(t, testutil.NewDB(t))
		tg := newTarget(t, http.StatusOK)
		rcOld, rcNew := newReceiver(t), newReceiver(t)
		s := newTestServer(t, st, configsrc.Dir{Path: t.TempDir()})

		rulesV1 := "  - name: all\n    match: {}\n    channels: [old]\n"
		require.NoError(t, s.Apply(ctx, loadConfig(t, twoChannelYAML(tg.URL, rcOld.URL, rcNew.URL, rulesV1, true)), "rev1"))
		now := time.Now().UTC().Truncate(time.Second)
		_, err := st.ApplyEvaluation(ctx, store.Evaluation{
			Subject: alert.Subject{Check: "site", Type: "http", Env: "prod", Severity: "critical"},
			State:   eval.State{Status: check.StatusUp, Candidate: check.StatusUp, LastResultAt: now, FlappingSince: now},
			Action:  eval.Action{Kind: eval.ActNone},
			Flap:    eval.FlapStart,
			At:      now,
			Route:   alert.Route{Channels: []string{"old"}},
		})
		require.NoError(t, err)
		require.Len(t, outboxByChannel(t, st, "old", alert.EventFlapping), 1)

		rulesSilenced := rulesV1 + "  - name: quiet-site\n    match: { check: [site] }\n    replace: true\n"
		require.NoError(t, s.Apply(ctx, loadConfig(t, twoChannelYAML(tg.URL, rcOld.URL, rcNew.URL, rulesSilenced, false)), "rev2"))
		require.Empty(t, outboxByChannel(t, st, "old", alert.EventStable))
	})

	t.Run("silencing after recovery while flapping suppresses stable", func(t *testing.T) {
		ctx := context.Background()
		st := openStore(t, testutil.NewDB(t))
		tg := newTarget(t, http.StatusOK)
		rcOld, rcNew := newReceiver(t), newReceiver(t)
		s := newTestServer(t, st, configsrc.Dir{Path: t.TempDir()})

		rulesV1 := "  - name: down-only\n    match: { level: [down] }\n    channels: [old]\n"
		cfg := loadConfig(t, twoChannelYAML(tg.URL, rcOld.URL, rcNew.URL, rulesV1, true))
		cfg.Checks[0].FailThreshold = new(1)
		cfg.Checks[0].RecoveryThreshold = new(1)
		require.NoError(t, s.Apply(ctx, cfg, "rev1"))

		now := time.Now().UTC().Truncate(time.Second).Add(-40 * time.Minute)
		statuses := []check.Status{
			check.StatusDown, check.StatusUp, check.StatusDown, check.StatusUp,
			check.StatusDown, check.StatusUp,
		}
		for i, status := range statuses {
			r := check.Result{Status: status, At: now.Add(time.Duration(i) * time.Minute)}
			if status != check.StatusUp {
				r.Message = "down"
			}
			s.engine.HandleResult(ctx, "site", r)
		}
		require.Len(t, outboxByChannel(t, st, "old", alert.EventFlapping), 1)

		rulesSilenced := rulesV1 + "  - name: quiet-site\n    match: { check: [site] }\n    replace: true\n"
		cfgSilenced := loadConfig(t, twoChannelYAML(tg.URL, rcOld.URL, rcNew.URL, rulesSilenced, true))
		cfgSilenced.Checks[0].FailThreshold = new(1)
		cfgSilenced.Checks[0].RecoveryThreshold = new(1)
		require.NoError(t, s.Apply(ctx, cfgSilenced, "rev2"))

		s.engine.HandleResult(ctx, "site", check.Result{Status: check.StatusUp, At: now.Add(37 * time.Minute)})
		require.Empty(t, outboxByChannel(t, st, "old", alert.EventStable))
	})

	t.Run("moving level-down channel after recovery while flapping delivers stable to new channel", func(t *testing.T) {
		ctx := context.Background()
		st := openStore(t, testutil.NewDB(t))
		tg := newTarget(t, http.StatusOK)
		rcOld, rcNew := newReceiver(t), newReceiver(t)
		s := newTestServer(t, st, configsrc.Dir{Path: t.TempDir()})

		rulesV1 := "  - name: down-only\n    match: { level: [down] }\n    channels: [old]\n"
		cfg := loadConfig(t, twoChannelYAML(tg.URL, rcOld.URL, rcNew.URL, rulesV1, true))
		cfg.Checks[0].FailThreshold = new(1)
		cfg.Checks[0].RecoveryThreshold = new(1)
		require.NoError(t, s.Apply(ctx, cfg, "rev1"))

		now := time.Now().UTC().Truncate(time.Second).Add(-40 * time.Minute)
		statuses := []check.Status{
			check.StatusDown, check.StatusUp, check.StatusDown, check.StatusUp,
			check.StatusDown, check.StatusUp,
		}
		for i, status := range statuses {
			r := check.Result{Status: status, At: now.Add(time.Duration(i) * time.Minute)}
			if status != check.StatusUp {
				r.Message = "down"
			}
			s.engine.HandleResult(ctx, "site", r)
		}
		require.Len(t, outboxByChannel(t, st, "old", alert.EventFlapping), 1)

		rulesMoved := "  - name: down-only\n    match: { level: [down] }\n    channels: [new]\n"
		cfgMoved := loadConfig(t, twoChannelYAML(tg.URL, rcOld.URL, rcNew.URL, rulesMoved, true))
		cfgMoved.Checks[0].FailThreshold = new(1)
		cfgMoved.Checks[0].RecoveryThreshold = new(1)
		require.NoError(t, s.Apply(ctx, cfgMoved, "rev2"))

		s.engine.HandleResult(ctx, "site", check.Result{Status: check.StatusUp, At: now.Add(37 * time.Minute)})
		require.Empty(t, outboxByChannel(t, st, "old", alert.EventStable))
		require.Len(t, outboxByChannel(t, st, "new", alert.EventStable), 1)
	})
}

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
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

// uiCheckSpec is the canonical spec of a UI http check against url.
func uiCheckSpec(name, url string) string {
	return fmt.Sprintf("name: %s\ntype: http\nenv: prod\nseverity: critical\ninterval: 200ms\nurl: %s\n", name, url)
}

func createUICheck(t *testing.T, st *store.Store, name, spec string) store.UIObject {
	t.Helper()
	o, err := st.CreateUIObject(context.Background(), store.UIObject{Kind: "check", Name: name, Spec: spec,
		CreatedBy: "alice", CreatedAt: time.Now()}, nil)
	require.NoError(t, err)
	return o
}

// lockedApplyUI runs applyUI under applyMu, as a UI write does.
func lockedApplyUI(s *Server) error {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	return s.applyUI(context.Background())
}

// insertBadUIRow stores a live UI check row whose spec does not decode.
func insertBadUIRow(t *testing.T, st *store.Store) {
	t.Helper()
	_, err := st.Pool().Exec(context.Background(), `INSERT INTO ui_objects
		(kind, name, spec, version, created_by, created_at, updated_by, updated_at)
		VALUES ('check', 'bad', 'bogus: 1', 1, 'alice', now(), 'alice', now())`)
	require.NoError(t, err)
}

func auditRows(t *testing.T, st *store.Store, action string) []store.AuditEntry {
	t.Helper()
	all, err := st.ListAudit(context.Background(), store.AuditFilter{Limit: 1000})
	require.NoError(t, err)
	var out []store.AuditEntry
	for i := len(all) - 1; i >= 0; i-- { // oldest first
		if all[i].Action == action {
			out = append(out, all[i])
		}
	}
	return out
}

func revisionRows(t *testing.T, st *store.Store, rev string) int {
	t.Helper()
	var n int
	require.NoError(t, st.Pool().QueryRow(context.Background(),
		`SELECT count(*) FROM config_revisions WHERE revision = $1`, rev).Scan(&n))
	return n
}

func reloadDetail(t *testing.T, e store.AuditEntry) (bool, []string) {
	t.Helper()
	var d struct {
		Applied  *bool    `json:"applied"`
		Problems []string `json:"problems"`
	}
	require.NoError(t, json.Unmarshal(e.Detail, &d))
	require.NotNil(t, d.Applied)
	require.NotNil(t, d.Problems)
	return *d.Applied, d.Problems
}

const brokenCheck = "  - name: broken\n    type: nope\n"

func TestUIObjectMergedIntoRuntime(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusOK)
	s := newTestServer(t, st, configsrc.Dir{Path: t.TempDir()})
	ctx := context.Background()
	require.NoError(t, s.Apply(ctx, loadConfig(t, configYAML([]string{checkYAML("site", tg.URL)}, "http://127.0.0.1:1", catchAll)), "rev1"))

	createUICheck(t, st, "ui-site", uiCheckSpec("ui-site", newTarget(t, http.StatusOK).URL))
	require.NoError(t, lockedApplyUI(s))

	rt := s.runtime()
	require.Equal(t, config.UIFile, rt.Checks["ui-site"].File)
	require.Equal(t, "config.yaml", rt.Checks["site"].File)
	require.Len(t, rt.GitConfig.Checks, 1)
	require.Len(t, rt.UIConfig.Checks, 1)
	require.Len(t, rt.Config.Checks, 2)
	require.Equal(t, "rev1", rt.Revision)
	rec, err := st.CheckByName(ctx, "ui-site")
	require.NoError(t, err)
	require.Equal(t, "ui", rec.Owner)
	rec, err = st.CheckByName(ctx, "site")
	require.NoError(t, err)
	require.Equal(t, "git", rec.Owner)
	require.Zero(t, revisionRows(t, st, "rev1"), "a UI apply records no revision")
	require.Eventually(t, func() bool { return resultCount(t, st, "ui-site") > 0 }, waitFor, tick)
}

func TestGitSupersedesUIObject(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusOK)
	dir := t.TempDir()
	writeConfig(t, dir, configYAML([]string{checkYAML("site", tg.URL)}, "http://127.0.0.1:1", catchAll))
	s := newTestServer(t, st, configsrc.Dir{Path: dir})
	ctx := context.Background()
	require.True(t, s.Reload(ctx, true).Applied)

	createUICheck(t, st, "dup", uiCheckSpec("dup", tg.URL))
	require.NoError(t, lockedApplyUI(s))
	before, err := st.CheckByName(ctx, "dup")
	require.NoError(t, err)
	require.Equal(t, "ui", before.Owner)

	writeConfig(t, dir, configYAML([]string{checkYAML("site", tg.URL), checkYAML("dup", tg.URL)}, "http://127.0.0.1:1", catchAll))
	res := s.Reload(ctx, true)
	require.True(t, res.Applied, res.Problems)

	_, err = st.UIObject(ctx, "check", "dup")
	require.ErrorIs(t, err, store.ErrUIObjectNotFound)
	notices, err := st.PendingNotices(ctx)
	require.NoError(t, err)
	require.Len(t, notices, 1)
	require.Equal(t, "dup", notices[0].Name)
	require.Equal(t, "config.yaml", notices[0].SupersededFile)
	require.Equal(t, res.Revision, notices[0].SupersededRev)
	after, err := st.CheckByName(ctx, "dup")
	require.NoError(t, err)
	require.Equal(t, before.ID, after.ID)
	require.Equal(t, "git", after.Owner)
	retired := auditRows(t, st, "config.retired_by_git")
	require.Len(t, retired, 1)
	require.Equal(t, "git", retired[0].Actor)
	require.Equal(t, "dup", retired[0].Target)
	require.Equal(t, "config.yaml", s.runtime().Checks["dup"].File)

	// Idempotent: a further reload retires nothing new.
	require.True(t, s.Reload(ctx, true).Applied)
	require.Len(t, auditRows(t, st, "config.retired_by_git"), 1)
}

func TestMissedRetireRetriedByUIWrite(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusOK)
	s := newTestServer(t, st, configsrc.Dir{Path: t.TempDir()})
	ctx := context.Background()
	require.NoError(t, s.Apply(ctx, loadConfig(t, configYAML([]string{checkYAML("dup", tg.URL)}, "http://127.0.0.1:1", catchAll)), "rev1"))

	// A live UI row git already owns: a retire that was missed.
	createUICheck(t, st, "dup", uiCheckSpec("dup", tg.URL))
	createUICheck(t, st, "other", uiCheckSpec("other", tg.URL))
	require.NoError(t, lockedApplyUI(s))

	_, err := st.UIObject(ctx, "check", "dup")
	require.ErrorIs(t, err, store.ErrUIObjectNotFound)
	notices, err := st.PendingNotices(ctx)
	require.NoError(t, err)
	require.Len(t, notices, 1)
	require.Equal(t, "config.yaml", notices[0].SupersededFile)
	require.Equal(t, "rev1", notices[0].SupersededRev)
	rt := s.runtime()
	require.Equal(t, "config.yaml", rt.Checks["dup"].File)
	require.Equal(t, config.UIFile, rt.Checks["other"].File)
}

func TestRejectedRevisionRetiresNothing(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusOK)
	dir := t.TempDir()
	writeConfig(t, dir, configYAML([]string{checkYAML("site", tg.URL)}, "http://127.0.0.1:1", catchAll))
	s := newTestServer(t, st, configsrc.Dir{Path: dir})
	ctx := context.Background()
	require.True(t, s.Reload(ctx, true).Applied)
	createUICheck(t, st, "dup", uiCheckSpec("dup", tg.URL))
	require.NoError(t, lockedApplyUI(s))

	writeConfig(t, dir, configYAML([]string{checkYAML("site", tg.URL), checkYAML("dup", tg.URL), brokenCheck}, "http://127.0.0.1:1", catchAll))
	res := s.Reload(ctx, true)
	require.False(t, res.Applied)
	require.NotEmpty(t, res.Problems)

	o, err := st.UIObject(ctx, "check", "dup")
	require.NoError(t, err, "the UI row is still live")
	require.Nil(t, o.RetiredAt)
	notices, err := st.PendingNotices(ctx)
	require.NoError(t, err)
	require.Empty(t, notices)
	require.Empty(t, auditRows(t, st, "config.retired_by_git"))
	require.Equal(t, config.UIFile, s.runtime().Checks["dup"].File)
}

func TestScrubberCoversChannelLiterals(t *testing.T) {
	t.Setenv("UPTIGHT_SECRET_K", "http://10.0.0.1/resolved-hook")
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusOK)
	s := newTestServer(t, st, configsrc.Dir{Path: t.TempDir()})
	cfg := loadConfig(t, "checks:\n"+checkYAML("site", tg.URL)+`channels:
  - name: hook
    type: webhook
    url: http://127.0.0.1:9/hook?k=literal
    headers:
      X-Key: header-literal
      Content-Type: application/json
      X-Source: production
  - name: ref
    type: webhook
    url: ${secret:k}
alert_rules:
`+catchAll)
	require.NoError(t, s.Apply(context.Background(), cfg, "rev1"))

	scrub := s.runtime().Scrubber
	out := scrub.Scrub(`Post "http://127.0.0.1:9/hook?k=literal": refused`)
	require.Contains(t, out, "[redacted]")
	require.NotContains(t, out, "literal")
	require.NotContains(t, scrub.Scrub("sent header-literal"), "header-literal")
	// Ordinary header values would otherwise be redacted from every stored
	// result and notification.
	require.Equal(t, "GET https://api.production.example: unexpected content-type application/json",
		scrub.Scrub("GET https://api.production.example: unexpected content-type application/json"))
	require.NotContains(t, scrub.Scrub("Post http://10.0.0.1/resolved-hook"), "resolved-hook")

	// The ${secret:k} channel adds nothing beyond its resolved value.
	require.ElementsMatch(t, []string{"http://127.0.0.1:9/hook?k=literal", "header-literal"}, channelLiterals(cfg.Channels))
	require.Empty(t, channelLiterals(cfg.Channels[1:]))
}

func TestChannelLiteralsFields(t *testing.T) {
	chs := []config.Channel{
		{Name: "a", WebhookURL: "https://hooks.example/x", Password: "pw-literal", Token: "${secret:tok}",
			UserKey: "uk-literal", Headers: map[string]string{"Authorization": "${secret:h}", "X-Api-Key": "hv-literal",
				"X-Auth-Token": "", "Content-Type": "application/json", "X-Source": "production"}},
		{Name: "b", URL: "", Token: "tok-literal", Username: "not-a-secret-field"},
	}
	require.ElementsMatch(t, []string{"https://hooks.example/x", "pw-literal", "uk-literal", "hv-literal", "tok-literal"},
		channelLiterals(chs))
}

func TestUndecodableUIRowRejectsRevision(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusOK)
	dir := t.TempDir()
	writeConfig(t, dir, configYAML([]string{checkYAML("site", tg.URL)}, "http://127.0.0.1:1", catchAll))
	s := newTestServer(t, st, configsrc.Dir{Path: dir})
	insertBadUIRow(t, st)

	res := s.Reload(context.Background(), true)
	require.False(t, res.Applied)
	require.NotEmpty(t, res.Problems)
	p := res.Problems[0]
	require.True(t, strings.HasPrefix(p, `ui: check "bad": `), p)
	require.Contains(t, p, "bogus")
	require.NotContains(t, p, `": ui: `)
}

func TestStartupFailsNamingBadUIRow(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusOK)
	dir := t.TempDir()
	writeConfig(t, dir, configYAML([]string{checkYAML("site", tg.URL)}, "http://127.0.0.1:1", catchAll))
	insertBadUIRow(t, st)

	s := New(serverConfig(), st, configsrc.Dir{Path: dir})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	err := s.Run(ctx)
	require.Error(t, err)
	require.ErrorContains(t, err, "no valid config")
	require.ErrorContains(t, err, `ui: check "bad"`)
	require.Nil(t, s.runtime())
}

func TestApplyUIFailsOnBadRow(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusOK)
	s := newTestServer(t, st, configsrc.Dir{Path: t.TempDir()})
	require.NoError(t, s.Apply(context.Background(), loadConfig(t, configYAML([]string{checkYAML("site", tg.URL)}, "http://127.0.0.1:1", catchAll)), "rev1"))
	insertBadUIRow(t, st)
	err := lockedApplyUI(s)
	require.ErrorContains(t, err, `ui: check "bad": `)
	_, ok := s.runtime().Checks["site"]
	require.True(t, ok, "the previous runtime stays live")
}

func TestUIDeletedCheckResolvesIncident(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	ok := newTarget(t, http.StatusOK)
	bad := newTarget(t, http.StatusInternalServerError)
	s := newTestServer(t, st, configsrc.Dir{Path: t.TempDir()})
	ctx := context.Background()
	require.NoError(t, s.Apply(ctx, loadConfig(t, noQuiet+configYAML([]string{checkYAML("site", ok.URL)}, "http://127.0.0.1:1", catchAll)), "rev1"))

	createUICheck(t, st, "ui-site", uiCheckSpec("ui-site", bad.URL))
	require.NoError(t, lockedApplyUI(s))
	require.Eventually(t, func() bool { _, open := openIncidentMessage(t, st, "ui-site"); return open }, waitFor, tick)

	require.NoError(t, st.DeleteUIObject(ctx, "check", "ui-site", "alice", time.Now(), nil))
	require.NoError(t, lockedApplyUI(s))
	_, open := openIncidentMessage(t, st, "ui-site")
	require.False(t, open)
	resolved := outboxEvents(t, st, "ui-site", alert.EventResolved)
	require.Len(t, resolved, 1)
	require.Equal(t, "check deleted in UI", resolved[0].Message)
	var msg string
	require.NoError(t, st.Pool().QueryRow(ctx,
		`SELECT message FROM incidents WHERE check_name = 'ui-site' ORDER BY id DESC LIMIT 1`).Scan(&msg))
	require.Equal(t, "check deleted in UI", msg)
}

func TestReloadAuditActors(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusOK)
	dir := filepath.Join(t.TempDir(), "cfg")
	require.NoError(t, os.Mkdir(dir, 0o700))
	writeConfig(t, dir, configYAML([]string{checkYAML("site", tg.URL)}, "http://127.0.0.1:1", catchAll))
	s := newTestServer(t, st, configsrc.Dir{Path: dir})
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)
	ctx := context.Background()

	code, body := admin(t, http.MethodPost, hs.URL+"/api/v1/config/reload", "", "X-Forwarded-User", "alice")
	require.Equal(t, http.StatusOK, code, body)
	rows := auditRows(t, st, "config.reload")
	require.Len(t, rows, 1)
	require.Equal(t, "alice", rows[0].Actor)
	require.Equal(t, "config", rows[0].TargetKind)
	require.Equal(t, s.runtime().Revision, rows[0].Target)
	applied, problems := reloadDetail(t, rows[0])
	require.True(t, applied)
	require.Empty(t, problems)

	require.True(t, s.Reload(ctx, false).Unchanged)
	require.Len(t, auditRows(t, st, "config.reload"), 1, "an unchanged reload is not audited")

	// A fetch failure is never audited, but shows in the status.
	require.NoError(t, os.RemoveAll(dir))
	require.False(t, s.Reload(ctx, false).Applied)
	require.Len(t, auditRows(t, st, "config.reload"), 1)
	cs := s.currentStatus()
	require.Equal(t, 1, cs.FetchFailures)
	require.NotEmpty(t, cs.LastFetchError)
	require.Equal(t, "poll", cs.Trigger)
}

func TestRejectedRevisionRecordedOnce(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusOK)
	dir := t.TempDir()
	s := newTestServer(t, st, configsrc.Dir{Path: dir})
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)
	ctx := context.Background()
	poll := withActor(ctx, "poll")

	writeConfig(t, dir, "checks:\n"+brokenCheck)
	r1 := s.Reload(poll, false)
	r2 := s.Reload(poll, false)
	require.False(t, r1.Applied)
	require.Equal(t, r1, r2, "the same result both times")
	rows := auditRows(t, st, "config.reload")
	require.Len(t, rows, 1)
	require.Equal(t, "poll", rows[0].Actor)
	require.Equal(t, r1.Revision, rows[0].Target)
	applied, problems := reloadDetail(t, rows[0])
	require.False(t, applied)
	require.Equal(t, r1.Problems, problems)
	require.Equal(t, 1, revisionRows(t, st, r1.Revision))

	code, body := admin(t, http.MethodPost, hs.URL+"/api/v1/config/reload", "", "X-Forwarded-User", "alice")
	require.Equal(t, http.StatusOK, code, body)
	rows = auditRows(t, st, "config.reload")
	require.Len(t, rows, 2, "an api reload is always audited")
	require.Equal(t, "alice", rows[1].Actor)
	require.Equal(t, 2, revisionRows(t, st, r1.Revision))

	writeConfig(t, dir, configYAML([]string{checkYAML("site", tg.URL)}, "http://127.0.0.1:1", catchAll))
	require.True(t, s.Reload(ctx, false).Applied)
	require.Len(t, auditRows(t, st, "config.reload"), 3)

	writeConfig(t, dir, configYAML([]string{checkYAML("site", tg.URL), brokenCheck}, "http://127.0.0.1:1", catchAll))
	r3 := s.Reload(ctx, false)
	require.False(t, r3.Applied)
	require.Len(t, auditRows(t, st, "config.reload"), 4, "a new bad revision is recorded")
	require.Equal(t, 1, revisionRows(t, st, r3.Revision))
	s.Reload(ctx, false)
	require.Len(t, auditRows(t, st, "config.reload"), 4)
	require.Equal(t, 1, revisionRows(t, st, r3.Revision))
}

func TestCurrentStatusLockFree(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusOK)
	dir := t.TempDir()
	writeConfig(t, dir, configYAML([]string{checkYAML("site", tg.URL)}, "http://127.0.0.1:1", catchAll))
	s := New(serverConfig(), st, configsrc.Dir{Path: dir})
	s.DispatchInterval = 50 * time.Millisecond
	stop := startRun(t, s)
	// The status is stored after the runtime goes live.
	require.Eventually(t, func() bool { return !s.currentStatus().At.IsZero() }, waitFor, tick)
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)
	ctx := context.Background()

	cs := s.currentStatus()
	require.Equal(t, "startup", cs.Trigger)
	require.True(t, cs.LastReload.Applied)
	require.Len(t, auditRows(t, st, "config.reload"), 1)
	require.Equal(t, "startup", auditRows(t, st, "config.reload")[0].Actor)

	code, body := admin(t, http.MethodPost, hs.URL+"/api/v1/config/reload", "", "X-Forwarded-User", "startup")
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, "api", s.currentStatus().Trigger, "the trigger never comes from the actor")
	require.True(t, s.Reload(ctx, false).Unchanged)
	require.Equal(t, "poll", s.currentStatus().Trigger)
	code, body = admin(t, http.MethodPost, hs.URL+"/api/v1/config/reload", "", "X-Forwarded-User", "alice")
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, "api", s.currentStatus().Trigger)

	s.applyMu.Lock()
	got := make(chan configStatus, 1)
	go func() { got <- s.currentStatus() }()
	var res configStatus
	var timedOut bool
	select {
	case res = <-got:
	case <-time.After(100 * time.Millisecond):
		timedOut = true
	}
	s.applyMu.Unlock()
	require.False(t, timedOut, "currentStatus blocked on applyMu")
	require.Equal(t, s.runtime().Revision, res.LastReload.Revision)
	require.NoError(t, stop())
}

// blockingSource is a Dir whose Fetch blocks until release is closed.
type blockingSource struct {
	configsrc.Dir
	entered, release chan struct{}
	once             sync.Once
}

func (b *blockingSource) Fetch(ctx context.Context) (string, string, error) {
	b.once.Do(func() { close(b.entered) })
	<-b.release
	return b.Dir.Fetch(ctx)
}

func TestUIApplyNotBlockedByFetch(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusOK)
	dir := t.TempDir()
	content := configYAML([]string{checkYAML("site", tg.URL)}, "http://127.0.0.1:1", catchAll)
	writeConfig(t, dir, content)
	src := &blockingSource{Dir: configsrc.Dir{Path: dir}, entered: make(chan struct{}), release: make(chan struct{})}
	s := newTestServer(t, st, src)
	ctx := context.Background()
	require.NoError(t, s.Apply(ctx, loadConfig(t, content), "rev0"))

	resc := make(chan ReloadResult, 1)
	go func() { resc <- s.Reload(ctx, true) }()
	<-src.entered

	locked := make(chan struct{})
	go func() { s.applyMu.Lock(); close(locked) }()
	select {
	case <-locked:
	case <-time.After(100 * time.Millisecond):
		close(src.release)
		t.Fatal("applyMu is held across the fetch")
	}
	createUICheck(t, st, "ui-site", uiCheckSpec("ui-site", tg.URL))
	err := s.applyUI(ctx)
	_, present := s.runtime().Checks["ui-site"]
	s.applyMu.Unlock()
	require.NoError(t, err)
	require.True(t, present)

	close(src.release)
	res := <-resc
	require.True(t, res.Applied, res.Problems)
	_, present = s.runtime().Checks["ui-site"]
	require.True(t, present)
}

func TestDryRun(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusOK)
	s := newTestServer(t, st, configsrc.Dir{Path: t.TempDir()})
	ctx := context.Background()
	require.NoError(t, s.Apply(ctx, loadConfig(t, configYAML([]string{checkYAML("site", tg.URL)}, "http://127.0.0.1:1", catchAll)), "rev1"))
	insertBadUIRow(t, st)
	k, _ := config.KindByDB("check")
	decode := func(spec string) *config.Config {
		c, err := config.DecodeObject("check", []byte(spec))
		require.NoError(t, err)
		return c
	}
	s.applyMu.Lock()
	defer s.applyMu.Unlock()

	// An unrelated write is refused, naming the bad row.
	problems, _, err := s.dryRun(ctx, k, decode(uiCheckSpec("new", tg.URL)), "")
	require.NoError(t, err)
	require.Len(t, problems, 1)
	require.True(t, strings.HasPrefix(problems[0], `ui: check "bad": `), problems[0])

	// Replacing or deleting the bad row itself is allowed.
	problems, _, err = s.dryRun(ctx, k, decode(uiCheckSpec("bad", tg.URL)), "bad")
	require.NoError(t, err)
	require.Empty(t, problems)
	problems, _, err = s.dryRun(ctx, k, nil, "bad")
	require.NoError(t, err)
	require.Empty(t, problems)

	// The candidate's own problems are reported.
	problems, _, err = s.dryRun(ctx, k, decode("name: nourl\ntype: http\nenv: prod\nseverity: critical\n"), "bad")
	require.NoError(t, err)
	require.NotEmpty(t, problems)
	require.True(t, strings.HasPrefix(problems[0], `ui: check "nourl": `), problems[0])

	// A secret that cannot be resolved is a problem.
	problems, _, err = s.dryRun(ctx, k, decode(uiCheckSpec("sec", tg.URL)+"headers:\n  X-K: ${secret:missing}\n"), "bad")
	require.NoError(t, err)
	require.Len(t, problems, 1)
	require.Contains(t, problems[0], `secret "missing" not available`)

	// Nothing was applied.
	_, ok := s.runtime().Checks["new"]
	require.False(t, ok)
}

func TestApplyHook(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusOK)
	s := newTestServer(t, st, configsrc.Dir{Path: t.TempDir()})
	require.NoError(t, s.Apply(context.Background(), loadConfig(t, configYAML([]string{checkYAML("site", tg.URL)}, "http://127.0.0.1:1", catchAll)), "rev1"))
	createUICheck(t, st, "ui-site", uiCheckSpec("ui-site", tg.URL))

	calls := 0
	s.applyHook = func() error { calls++; return fmt.Errorf("injected") }
	require.EqualError(t, lockedApplyUI(s), "injected")
	_, ok := s.runtime().Checks["ui-site"]
	require.False(t, ok, "nothing applied")

	s.applyHook = func() error { calls++; return nil }
	require.NoError(t, lockedApplyUI(s))
	_, ok = s.runtime().Checks["ui-site"]
	require.True(t, ok)
	require.Equal(t, 2, calls)
}

func TestReloadUIReadErrorIsNotARejection(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusOK)
	dir := t.TempDir()
	writeConfig(t, dir, configYAML([]string{checkYAML("site", tg.URL)}, "http://127.0.0.1:1", catchAll))
	s := newTestServer(t, st, configsrc.Dir{Path: dir})
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)
	ctx := context.Background()
	first := s.Reload(ctx, false)
	require.True(t, first.Applied, first.Problems)
	before := s.currentStatus()
	audits := len(auditRows(t, st, "config.reload"))

	writeConfig(t, dir, configYAML([]string{checkYAML("site", tg.URL), checkYAML("other", tg.URL)},
		"http://127.0.0.1:1", catchAll))
	s.applyMu.Lock()
	s.loadUIHook = func() error { return errors.New("db down") }
	s.applyMu.Unlock()

	res, err := s.reload(withActor(ctx, "poll"), false)
	require.ErrorContains(t, err, "load ui objects: db down")
	require.False(t, res.Applied)
	require.Empty(t, res.Problems)
	require.Equal(t, 0, revisionRows(t, st, res.Revision), "no revision is recorded")
	require.Len(t, auditRows(t, st, "config.reload"), audits, "no config.reload audit row")
	require.Equal(t, first.Revision, s.runtime().Revision)
	state, _, _ := s.engine.Snapshot(configCheck)
	require.Equal(t, check.StatusUp, state.Status, "uptight-config stays up")
	require.Equal(t, before, s.currentStatus(), "the published status is unchanged")
	s.applyMu.Lock()
	require.Empty(t, s.lastRejected)
	require.False(t, s.configDown)
	s.applyMu.Unlock()

	code, body := admin(t, http.MethodPost, hs.URL+"/api/v1/config/reload", "", "X-Forwarded-User", "alice")
	require.Equal(t, http.StatusInternalServerError, code, body)
	require.JSONEq(t, `{"error":"internal error"}`, body)
	require.Equal(t, 0, revisionRows(t, st, res.Revision))

	// The next poll retries the revision.
	s.applyMu.Lock()
	s.loadUIHook = nil
	s.applyMu.Unlock()
	next := s.Reload(withActor(ctx, "poll"), false)
	require.True(t, next.Applied, next.Problems)
	require.Equal(t, res.Revision, next.Revision)
	require.Equal(t, 1, revisionRows(t, st, res.Revision))
}

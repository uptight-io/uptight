package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/auth"
	"uptight.io/uptight/internal/authz"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/configsrc"
	"uptight.io/uptight/internal/store"
	"uptight.io/uptight/internal/testutil"
)

// logBuffer collects JSON log lines from several goroutines.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

// records returns the logged records whose message contains msg.
func (b *logBuffer) records(t *testing.T, msg string) []map[string]any {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(b.buf.String()), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &m), line)
		if strings.Contains(m["msg"].(string), msg) {
			out = append(out, m)
		}
	}
	return out
}

// captureLogs sends slog's default logger to a buffer for the test.
func captureLogs(t *testing.T) *logBuffer {
	t.Helper()
	b := &logBuffer{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(b, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return b
}

// withBootstrap turns the first admin's setup link on for the test.
func withBootstrap(t *testing.T) {
	t.Helper()
	noBootstrap = false
	t.Cleanup(func() { noBootstrap = true })
}

// nativeHAConfig is serverConfig in native mode, with defaults applied.
func nativeHAConfig() *config.ServerConfig {
	sc := serverConfig()
	sc.Auth.Mode = config.AuthModeNative
	sc.Auth.SecretKey = auth.GenerateKey()
	sc.Auth.WebTokens = []config.WebToken{{Name: "web", Token: testRelayToken}}
	config.ApplyAuthDefaults(&sc.Auth)
	return sc
}

const setupMsg = "no administrator yet: open this one-time setup link"

// setupCode is the code in a logged setup_url.
func setupCode(t *testing.T, rec map[string]any) string {
	t.Helper()
	u := rec["setup_url"].(string)
	require.True(t, strings.HasPrefix(u, "https://uptight.example.com/auth/setup#"), u)
	return strings.TrimPrefix(u, "https://uptight.example.com/auth/setup#")
}

// TestBootstrapLinkOnLeaderOnly: the leader logs the first admin's link,
// a follower does not, and the next term logs a fresh one that replaces it.
func TestBootstrapLinkOnLeaderOnly(t *testing.T) {
	withBootstrap(t)
	logs := captureLogs(t)
	dbURL := testutil.NewDB(t)
	st := openStore(t, dbURL)
	dir := t.TempDir()
	writeConfig(t, dir, "checks: []\n")

	a := newHANodeConfig(t, st, configsrc.Dir{Path: dir}, "a", nativeHAConfig())
	stopA := startRun(t, a)
	require.Eventually(t, func() bool { return len(logs.records(t, setupMsg)) == 1 }, waitFor, tick)
	rec := logs.records(t, setupMsg)[0]
	require.Equal(t, "WARN", rec["level"])
	require.Equal(t, "admin", rec["username"])
	require.NotEmpty(t, rec["expires_at"])
	first := setupCode(t, rec)
	l, u, err := st.PeekAuthLink(context.Background(), auth.HashToken(first))
	require.NoError(t, err)
	require.Equal(t, store.BootstrapActor, l.CreatedBy)
	require.Equal(t, "admin", u.Username)
	require.Equal(t, time.Hour, l.ExpiresAt.Sub(l.CreatedAt))

	created := auditRows(t, st, "user.create")
	require.Len(t, created, 1)
	require.Equal(t, store.BootstrapActor, created[0].Actor)
	require.Equal(t, "system", created[0].Auth)
	linkRows := auditRows(t, st, "auth.setup_link_created")
	require.Len(t, linkRows, 1)
	var d map[string]any
	require.NoError(t, json.Unmarshal(linkRows[0].Detail, &d))
	require.Equal(t, "a", d["node"])
	require.Equal(t, true, d["bootstrap"])

	// A follower logs nothing.
	b := newHANodeConfig(t, openStore(t, dbURL), configsrc.Dir{Path: dir}, "b", nativeHAConfig())
	startRun(t, b)
	require.Eventually(t, func() bool { return b.elector.Load() != nil }, waitFor, tick)
	time.Sleep(settle)
	require.Len(t, logs.records(t, setupMsg), 1)

	// The next term logs a fresh link while no usable admin exists.
	require.NoError(t, stopA())
	require.Eventually(t, b.serving, waitFor, tick)
	require.Eventually(t, func() bool { return len(logs.records(t, setupMsg)) == 2 }, waitFor, tick)
	second := setupCode(t, logs.records(t, setupMsg)[1])
	require.NotEqual(t, first, second)
	_, _, err = st.PeekAuthLink(context.Background(), auth.HashToken(first))
	require.ErrorIs(t, err, store.ErrLinkNotFound, "the new link replaces the old one")
	_, _, err = st.PeekAuthLink(context.Background(), auth.HashToken(second))
	require.NoError(t, err)
	require.Len(t, auditRows(t, st, "user.create"), 1, "the user is reused")
}

// TestBootstrapNotInOtherModes: header mode, local accounts off, the
// bootstrap off and auth.oidc admins log no link and create no user.
func TestBootstrapNotInOtherModes(t *testing.T) {
	off := false
	for name, mod := range map[string]func(sc *config.ServerConfig){
		"header mode": func(sc *config.ServerConfig) { sc.Auth.Mode = config.AuthModeHeader },
		"local off": func(sc *config.ServerConfig) {
			sc.Auth.Local.Enabled = &off
			sc.Auth.OIDC = []config.OIDCProvider{{Name: "okta"}}
		},
		"bootstrap off": func(sc *config.ServerConfig) { sc.Auth.Local.Bootstrap.Enabled = &off },
		"oidc admins": func(sc *config.ServerConfig) {
			sc.Auth.OIDC = []config.OIDCProvider{{Name: "okta", Admins: []string{"sub:1"}}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			logs := captureLogs(t)
			e := newSigninEnv(t, mod)
			e.s.bootstrapAdmin(context.Background())
			require.Empty(t, logs.records(t, setupMsg))
			_, err := e.st.UserByUsername(context.Background(), "admin")
			require.ErrorIs(t, err, store.ErrUserNotFound)
			if name == "oidc admins" {
				require.Len(t, logs.records(t, "first admin comes from auth.oidc admins"), 1)
			}
		})
	}
}

// TestBootstrapConflictWarns: a username taken by an unsuitable user gets
// a WARN naming the CLI, and nothing changes.
func TestBootstrapConflictWarns(t *testing.T) {
	logs := captureLogs(t)
	e := newSigninEnv(t, nil)
	e.user(t, "admin", authz.RoleViewer)
	e.s.bootstrapAdmin(context.Background())
	require.Empty(t, logs.records(t, setupMsg))
	w := logs.records(t, "cannot create the first admin's setup link: user admin is not an admin; "+
		"run sudo uptight users setup-link --admin <name>")
	require.Len(t, w, 1)
	require.Equal(t, "WARN", w[0]["level"])
	require.Empty(t, auditRows(t, e.st, "auth.setup_link_created"))
}

// TestBootstrapRetriesDBErrors: a database error is retried within the
// term until the link is made.
func TestBootstrapRetriesDBErrors(t *testing.T) {
	logs := captureLogs(t)
	e := newSigninEnv(t, nil)
	prevRetry, prevFn := bootstrapRetry, bootstrapAdminFn
	t.Cleanup(func() { bootstrapRetry, bootstrapAdminFn = prevRetry, prevFn })
	bootstrapRetry = 10 * time.Millisecond
	calls := 0
	bootstrapAdminFn = func(st *store.Store, ctx context.Context, username string, headerAllowed bool, tokenHash []byte,
		ttl time.Duration, node string) (store.BootstrapResult, error) {
		calls++
		if calls < 3 {
			return store.BootstrapResult{}, errors.New("connection refused")
		}
		return prevFn(st, ctx, username, headerAllowed, tokenHash, ttl, node)
	}
	e.s.bootstrapAdmin(context.Background())
	require.Equal(t, 3, calls)
	require.Len(t, logs.records(t, "cannot make the first admin's setup link"), 2)
	require.Len(t, logs.records(t, setupMsg), 1)

	// A cancelled context stops the retries.
	calls = 0
	bootstrapAdminFn = func(*store.Store, context.Context, string, bool, []byte, time.Duration, string) (store.BootstrapResult, error) {
		calls++
		return store.BootstrapResult{}, errors.New("down")
	}
	bootstrapRetry = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.s.bootstrapAdmin(ctx); close(done) }()
	require.Eventually(t, func() bool { return len(logs.records(t, "cannot make")) == 3 }, waitFor, tick)
	cancel()
	select {
	case <-done:
	case <-time.After(waitFor):
		t.Fatal("bootstrapAdmin did not stop")
	}
}

// TestBootstrapLinkRetired: the bootstrap link is refused once another
// usable admin exists, however that admin was made.
func TestBootstrapLinkRetired(t *testing.T) {
	logs := captureLogs(t)
	e := newSigninEnv(t, func(sc *config.ServerConfig) { sc.Auth.Local.RequireTOTP = "none" })
	ctx := context.Background()
	res, err := e.st.BootstrapAdmin(ctx, "admin", false, auth.HashToken("boot-code"), time.Hour, "n")
	require.NoError(t, err)
	require.Equal(t, store.BootstrapCreated, res.Status)

	code, m, body := e.post(t, "/api/v1/auth/setup", map[string]any{"code": "boot-code", "peek": true}, relayH()...)
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, "admin", m["username"])

	// Another admin signs up through a link of their own (or OIDC, or the CLI).
	e.withPassword(t, "root", authz.RoleAdmin)
	code, m, _ = e.post(t, "/api/v1/auth/setup", map[string]any{"code": "boot-code", "peek": true}, relayH()...)
	require.Equal(t, http.StatusNotFound, code)
	require.Equal(t, "link_invalid", m["error"])
	code, m, _ = e.post(t, "/api/v1/auth/setup", map[string]any{"code": "boot-code", "password": signinPassword}, relayH()...)
	require.Equal(t, http.StatusNotFound, code)
	require.Equal(t, "link_invalid", m["error"])
	require.NotEmpty(t, logs.records(t, "bootstrap link retired: an admin exists"))
	_, err = e.st.PasswordOf(ctx, res.User.ID)
	require.ErrorIs(t, err, store.ErrNoCredential, "no password was set")

	// An ordinary link is not affected, and the bootstrap link works while
	// its user is the only candidate.
	e2 := newSigninEnv(t, func(sc *config.ServerConfig) { sc.Auth.Local.RequireTOTP = "none" })
	_, err = e2.st.BootstrapAdmin(ctx, "admin", false, auth.HashToken("boot-2"), time.Hour, "n")
	require.NoError(t, err)
	code, m, body = e2.post(t, "/api/v1/auth/setup", map[string]any{"code": "boot-2", "password": signinPassword}, relayH()...)
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, "link:setup", m["session"].(map[string]any)["method"])
	ok, err := e2.st.HasUsableAdmin(ctx, false)
	require.NoError(t, err)
	require.True(t, ok)
}

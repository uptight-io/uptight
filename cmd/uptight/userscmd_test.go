package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/auth"
	"uptight.io/uptight/internal/authz"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/store"
	"uptight.io/uptight/internal/testutil"
)

const testAPIToken = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// cliEnvClean clears the variables that would change what the CLI loads,
// and names the CLI's operator "tester".
func cliEnvClean(t *testing.T) {
	t.Helper()
	for _, k := range []string{"UPTIGHT_DATABASE_URL", "UPTIGHT_API_TOKEN", "UPTIGHT_WEB_TOKEN", "UPTIGHT_AUTH_SECRET_KEY",
		"UPTIGHT_ENROLLMENT_TOKEN", "UPTIGHT_MCP_TOKEN", "UPTIGHT_MAINTENANCE_TOKEN", "UPTIGHT_OIDC_OKTA_CLIENT_SECRET"} {
		t.Setenv(k, "")
	}
	t.Setenv("SUDO_USER", "tester")
}

// cliDB is a migrated database and a server.yaml naming it, with extra
// appended to the file.
func cliDB(t *testing.T, extra string) (string, *store.Store) {
	t.Helper()
	cliEnvClean(t)
	url := testutil.NewDB(t)
	ctx := context.Background()
	st, err := store.Open(ctx, url)
	require.NoError(t, err)
	t.Cleanup(st.Close)
	require.NoError(t, st.Migrate(ctx))
	dir := t.TempDir()
	p := writeFile(t, dir, "server.yaml", headerMode("database_url: "+url+"\napi_token: \""+testAPIToken+"\"\n"+
		"public_url: https://uptight.example.com/\nconfig:\n  dir: "+dir+"\n"+extra))
	return p, st
}

var (
	topAuthRe = regexp.MustCompile(`(?m)^auth:`)
	modeRe    = regexp.MustCompile(`(?m)^  mode:`)
)

// headerMode gives a server.yaml body without auth.mode the header mode
// these tests were written for (a server.yaml without auth.mode runs
// native, which needs a secret key, a relay token and public_url).
func headerMode(body string) string {
	switch {
	case !topAuthRe.MatchString(body):
		if body != "" && !strings.HasSuffix(body, "\n") {
			body += "\n"
		}
		return body + "auth:\n  mode: header\n"
	case modeRe.MatchString(body):
		return body
	}
	return topAuthRe.ReplaceAllLiteralString(body, "auth:\n  mode: header")
}

type cliRun struct {
	code           int
	stdout, stderr string
}

// runCLI runs a command function with -c path and no env file.
func runCLI(fn func([]string, io.Writer, io.Writer) int, path string, args ...string) cliRun {
	var out, errb bytes.Buffer
	all := append([]string{}, args...)
	if path != "" {
		all = append(all, "-c", path, "-env", "")
	}
	code := fn(all, &out, &errb)
	return cliRun{code, out.String(), errb.String()}
}

// linkCode returns the code in the fragment of a printed link, checking
// the link's page.
func linkCode(t *testing.T, out, page string) string {
	t.Helper()
	line := strings.TrimSpace(out)
	prefix := "https://uptight.example.com" + page + "#"
	require.True(t, strings.HasPrefix(line, prefix), out)
	code := strings.TrimPrefix(line, prefix)
	require.Len(t, code, auth.TokenLen)
	return code
}

// peekLink returns the live link with this code.
func peekLink(t *testing.T, st *store.Store, code string) (store.AuthLink, store.User) {
	t.Helper()
	l, u, err := st.PeekAuthLink(context.Background(), auth.HashToken(code))
	require.NoError(t, err)
	return l, u
}

// cliAudit returns the audit rows of action, newest first, checking the
// CLI actor.
func cliAudit(t *testing.T, st *store.Store, action string) []store.AuditEntry {
	t.Helper()
	rows, err := st.ListAudit(context.Background(), store.AuditFilter{Action: action, Limit: 100})
	require.NoError(t, err)
	for _, r := range rows {
		require.Equal(t, "cli:tester", r.Actor)
		require.Equal(t, "cli", r.Auth)
	}
	return rows
}

func TestUsersCreateListAndSetupLinks(t *testing.T) {
	path, st := cliDB(t, "")
	ctx := context.Background()

	r := runCLI(runUsers, path, "create", "Alice", "--role", "admin", "--email", "alice@example.com",
		"--origin", "native")
	require.Equal(t, 0, r.code, r.stderr)
	l, u := peekLink(t, st, linkCode(t, r.stdout, "/auth/setup"))
	require.Equal(t, "alice", u.Username, "usernames are lower-cased")
	require.Equal(t, authz.RoleAdmin, u.Role)
	require.Equal(t, store.OriginNative, u.Origin)
	require.Equal(t, store.LinkSetup, l.Purpose)
	require.Equal(t, time.Hour, l.ExpiresAt.Sub(l.CreatedAt), "an admin's setup link lasts 1h")
	require.Equal(t, "cli:tester", l.CreatedBy)
	require.Contains(t, r.stderr, "within 1 hour")
	require.Contains(t, r.stderr, "auth.mode is native", "header mode: the link waits for native mode")

	r = runCLI(runUsers, path, "create", "--role", "viewer", "bob", "--origin", "native")
	require.Equal(t, 0, r.code, r.stderr)
	l, _ = peekLink(t, st, linkCode(t, r.stdout, "/auth/setup"))
	require.Equal(t, 24*time.Hour, l.ExpiresAt.Sub(l.CreatedAt))

	r = runCLI(runUsers, path, "create", "ci", "--role", "responder", "--service")
	require.Equal(t, 0, r.code, r.stderr)
	require.Empty(t, r.stdout, "a service account gets no link")
	ci, err := st.UserByUsername(ctx, "ci")
	require.NoError(t, err)
	require.Equal(t, store.KindService, ci.Kind)

	require.Equal(t, 1, runCLI(runUsers, path, "create", "ALICE", "--role", "viewer").code, "usernames ignore case")
	require.Equal(t, 1, runCLI(runUsers, path, "create", "ALICE", "--role", "viewer", "--origin", "native").code)
	require.Equal(t, 2, runCLI(runUsers, path, "create", "bad name", "--role", "viewer", "--origin", "native").code)
	require.Equal(t, 2, runCLI(runUsers, path, "create", "carol").code, "--role is required")
	require.Equal(t, 2, runCLI(runUsers, path, "create", "carol", "--role", "root").code)

	r = runCLI(runUsers, path, "list")
	require.Equal(t, 0, r.code, r.stderr)
	lines := strings.Split(strings.TrimSpace(r.stdout), "\n")
	require.Len(t, lines, 4)
	require.Contains(t, lines[1], "alice")
	require.Contains(t, lines[1], "admin")
	require.Contains(t, lines[2], "bob")
	require.Contains(t, lines[3], "service")
	r = runCLI(runUsers, path, "list", "--role", "admin")
	require.Len(t, strings.Split(strings.TrimSpace(r.stdout), "\n"), 2)

	require.Len(t, cliAudit(t, st, "user.create"), 3)
	require.Len(t, cliAudit(t, st, "auth.setup_link_created"), 2)
}

func TestUsersLastAdminRefused(t *testing.T) {
	path, st := cliDB(t, "")
	ctx := context.Background()
	require.Equal(t, 0, runCLI(runUsers, path, "create", "alice", "--role", "admin", "--origin", "native").code)
	alice, err := st.UserByUsername(ctx, "alice")
	require.NoError(t, err)
	_, err = st.CreateSession(ctx, store.NewSession{TokenHash: auth.HashToken("s1"), UserID: alice.ID, Method: "password",
		Idle: time.Hour, Absolute: time.Hour})
	require.NoError(t, err)

	r := runCLI(runUsers, path, "disable", "alice")
	require.Equal(t, 1, r.code)
	require.Contains(t, r.stderr, "alice is the last active admin")
	r = runCLI(runUsers, path, "set-role", "alice", "viewer")
	require.Equal(t, 1, r.code)
	require.Contains(t, r.stderr, "last active admin")
	alice, _ = st.UserByUsername(ctx, "alice")
	require.Equal(t, store.StatusActive, alice.Status)
	require.Equal(t, authz.RoleAdmin, alice.Role)

	require.Equal(t, 0, runCLI(runUsers, path, "create", "bob", "--role", "admin", "--origin", "native").code)
	r = runCLI(runUsers, path, "disable", "alice")
	require.Equal(t, 0, r.code, r.stderr)
	alice, _ = st.UserByUsername(ctx, "alice")
	require.Equal(t, store.StatusDisabled, alice.Status)
	sessions, err := st.SessionsOf(ctx, alice.ID)
	require.NoError(t, err)
	require.Empty(t, sessions, "disabling ends the sessions")
	require.Contains(t, runCLI(runUsers, path, "disable", "alice").stderr, "disabled already")

	r = runCLI(runUsers, path, "break-glass", "alice")
	require.Equal(t, 1, r.code)
	require.Contains(t, r.stderr, "Enable them first")

	r = runCLI(runUsers, path, "enable", strconv.FormatInt(alice.ID, 10))
	require.Equal(t, 0, r.code, "a user id works too: "+r.stderr)
	r = runCLI(runUsers, path, "set-role", "bob", "editor")
	require.Equal(t, 0, r.code, r.stderr)
	require.Contains(t, r.stderr, "bob is now editor (was admin)")
	require.Contains(t, runCLI(runUsers, path, "set-role", "bob", "editor").stderr, "editor already")

	require.Len(t, cliAudit(t, st, "user.disable"), 1)
	require.Len(t, cliAudit(t, st, "user.enable"), 1)
	rows := cliAudit(t, st, "user.role_change")
	require.Len(t, rows, 1)
	require.JSONEq(t, `{"from":"admin","to":"editor","source":"manual"}`, string(rows[0].Detail))

	r = runCLI(runUsers, path, "disable", "nobody")
	require.Equal(t, 1, r.code)
	require.Contains(t, r.stderr, `no user "nobody"`)
}

func TestUsersBreakGlass(t *testing.T) {
	path, st := cliDB(t, "")
	ctx := context.Background()
	require.Equal(t, 0, runCLI(runUsers, path, "create", "alice", "--role", "admin", "--origin", "native").code)

	r := runCLI(runUsers, path, "break-glass", "alice")
	require.Equal(t, 0, r.code, r.stderr)
	l, u := peekLink(t, st, linkCode(t, r.stdout, "/auth/link"))
	require.Equal(t, "alice", u.Username)
	require.Equal(t, store.LinkBreakGlass, l.Purpose)
	require.Equal(t, 15*time.Minute, l.ExpiresAt.Sub(l.CreatedAt), "a break-glass link lasts 15 minutes")
	require.Contains(t, r.stderr, "within 15 minutes")
	require.Contains(t, r.stderr, "at most 1 hour")
	rows := cliAudit(t, st, "auth.break_glass")
	require.Len(t, rows, 1)
	require.Equal(t, "alice", rows[0].Target)

	// A second link replaces the first.
	r = runCLI(runUsers, path, "break-glass", "alice")
	require.Equal(t, 0, r.code)
	_, _, err := st.PeekAuthLink(ctx, l.TokenHash)
	require.ErrorIs(t, err, store.ErrLinkNotFound)

	require.Equal(t, 0, runCLI(runUsers, path, "create", "ci", "--role", "viewer", "--service").code)
	r = runCLI(runUsers, path, "break-glass", "ci")
	require.Equal(t, 1, r.code)
	require.Contains(t, r.stderr, "service account")
	_, _, err = st.EnsureHeaderUser(ctx, "proxyuser", authz.RoleAdmin, nil)
	require.NoError(t, err)
	r = runCLI(runUsers, path, "break-glass", "proxyuser")
	require.Equal(t, 1, r.code)
	require.Contains(t, r.stderr, "header user")
}

func TestUsersSetupLinkBootstrapAndReset(t *testing.T) {
	path, st := cliDB(t, "")
	ctx := context.Background()
	n, err := st.CountActiveAdmins(ctx)
	require.NoError(t, err)
	require.Zero(t, n)

	r := runCLI(runUsers, path, "setup-link", "--admin", "Me")
	require.Equal(t, 0, r.code, r.stderr)
	l, u := peekLink(t, st, linkCode(t, r.stdout, "/auth/setup"))
	require.Equal(t, "me", u.Username)
	require.Equal(t, authz.RoleAdmin, u.Role)
	require.Equal(t, time.Hour, l.ExpiresAt.Sub(l.CreatedAt))
	n, _ = st.CountActiveAdmins(ctx)
	require.Equal(t, 1, n)

	// Running it again gives a new link and creates nothing.
	r = runCLI(runUsers, path, "setup-link", "--admin", "me")
	require.Equal(t, 0, r.code, r.stderr)
	require.NotContains(t, r.stderr, "Created")
	linkCode(t, r.stdout, "/auth/setup")

	// Without --admin the user must exist; with it a viewer becomes admin.
	require.Equal(t, 1, runCLI(runUsers, path, "setup-link", "nobody").code)
	require.Equal(t, 0, runCLI(runUsers, path, "create", "bob", "--role", "viewer", "--origin", "native").code)
	r = runCLI(runUsers, path, "setup-link", "bob", "--admin")
	require.Equal(t, 0, r.code, r.stderr)
	require.Contains(t, r.stderr, "bob is now admin (was viewer)")

	_, err = st.SetPassword(ctx, u.ID, "$argon2id$stub", 0, nil)
	require.NoError(t, err)
	r = runCLI(runUsers, path, "setup-link", "me")
	require.Equal(t, 1, r.code)
	require.Contains(t, r.stderr, "uptight users reset-password me")

	r = runCLI(runUsers, path, "reset-password", "me")
	require.Equal(t, 0, r.code, r.stderr)
	l, _ = peekLink(t, st, linkCode(t, r.stdout, "/auth/setup"))
	require.Equal(t, store.LinkReset, l.Purpose)
	require.Len(t, cliAudit(t, st, "auth.password_reset_link"), 1)
	r = runCLI(runUsers, path, "reset-password", "bob")
	require.Equal(t, 1, r.code)
	require.Contains(t, r.stderr, "uptight users setup-link bob")

	_, _, err = st.EnsureHeaderUser(ctx, "proxyuser", authz.RoleAdmin, nil)
	require.NoError(t, err)
	r = runCLI(runUsers, path, "setup-link", "proxyuser")
	require.Equal(t, 1, r.code)
	require.Contains(t, r.stderr, "header user")
}

func TestUsersCredentialsAndPurge(t *testing.T) {
	path, st := cliDB(t, "")
	ctx := context.Background()
	require.Equal(t, 0, runCLI(runUsers, path, "create", "alice", "--role", "editor", "--email", "a@example.com",
		"--display-name", "Alice A", "--origin", "native").code)
	alice, err := st.UserByUsername(ctx, "alice")
	require.NoError(t, err)

	require.NoError(t, st.BeginTOTP(ctx, alice.ID, []byte("sealed")))
	require.NoError(t, st.ConfirmTOTP(ctx, alice.ID, 1, [][]byte{auth.HashRecoveryCode("x")}, 0, nil))
	r := runCLI(runUsers, path, "totp-reset", "alice")
	require.Equal(t, 0, r.code, r.stderr)
	_, err = st.TOTPOf(ctx, alice.ID)
	require.ErrorIs(t, err, store.ErrNoCredential)
	left, err := st.RecoveryCodesLeft(ctx, alice.ID)
	require.NoError(t, err)
	require.Zero(t, left)
	require.Len(t, cliAudit(t, st, "auth.totp_removed"), 1)
	require.Contains(t, runCLI(runUsers, path, "totp-reset", "alice").stderr, "no two-factor enrolment")

	locked, _, _, err := st.RecordLoginFailure(ctx, alice.ID, store.Lockout{Max: 1, Window: time.Hour, Lock: time.Hour})
	require.NoError(t, err)
	require.True(t, locked)
	require.Equal(t, 0, runCLI(runUsers, path, "unlock", "alice").code)
	alice, _ = st.UserByID(ctx, alice.ID)
	require.False(t, alice.Locked)
	require.Len(t, cliAudit(t, st, "user.unlock"), 1)
	require.Contains(t, runCLI(runUsers, path, "unlock", "alice").stderr, "not locked")

	for _, tok := range []string{"a", "b"} {
		_, err := st.CreateSession(ctx, store.NewSession{TokenHash: auth.HashToken(tok), UserID: alice.ID, Method: "password",
			Idle: time.Hour, Absolute: time.Hour})
		require.NoError(t, err)
	}
	r = runCLI(runUsers, path, "revoke-sessions", "alice")
	require.Equal(t, 0, r.code, r.stderr)
	require.Contains(t, r.stderr, "Ended 2 sessions of alice")
	sessions, err := st.SessionsOf(ctx, alice.ID)
	require.NoError(t, err)
	require.Empty(t, sessions)
	rows := cliAudit(t, st, "auth.session_revoked")
	require.Len(t, rows, 1)
	var d map[string]any
	require.NoError(t, json.Unmarshal(rows[0].Detail, &d))
	require.EqualValues(t, 2, d["sessions_revoked"])

	require.Equal(t, 0, runCLI(runUsers, path, "purge", "alice").code)
	alice, _ = st.UserByID(ctx, alice.ID)
	require.Empty(t, alice.Email)
	require.Empty(t, alice.DisplayName)
	require.Equal(t, "alice", alice.Username)
	require.Len(t, cliAudit(t, st, "user.purge"), 1)
}

func TestUsersImportActors(t *testing.T) {
	path, st := cliDB(t, "auth:\n  header:\n    default_role: viewer\n"+
		"maintenance:\n  tokens:\n    - name: jenkins\n      token: "+strings.Repeat("m", 40)+"\n")
	ctx := context.Background()
	for _, a := range []string{"alice@example.com", "web", "api", "cli:root", "alice@example.com", "bob",
		"jenkins", "agent:web01", "uptight", "status-page"} {
		require.NoError(t, st.RecordAudit(ctx, store.AuditEntry{Actor: a, Action: "incident.ack"}))
	}
	_, _, err := st.EnsureHeaderUser(ctx, "bob", authz.RoleAdmin, nil)
	require.NoError(t, err)

	r := runCLI(runUsers, path, "import-actors")
	require.Equal(t, 0, r.code, r.stderr)
	require.Contains(t, r.stdout, "alice@example.com")
	require.Contains(t, r.stdout, "web")
	require.NotContains(t, r.stdout, "api")
	require.NotContains(t, r.stdout, "cli:root")
	for _, line := range strings.Split(r.stdout, "\n") {
		name, _, _ := strings.Cut(line, " ")
		require.NotContains(t, []string{"jenkins", "agent:web01", "uptight", "status-page"}, name)
	}
	require.NotContains(t, r.stdout, "bob", "bob is a user already")

	r = runCLI(runUsers, path, "import-actors", "web", "--role", "none")
	require.Equal(t, 0, r.code, r.stderr)
	web, err := st.UserByUsername(ctx, "web")
	require.NoError(t, err)
	require.Equal(t, store.OriginHeader, web.Origin)
	require.Equal(t, authz.RoleNone, web.Role)
	require.Equal(t, store.RoleSourceManual, web.RoleSource)

	r = runCLI(runUsers, path, "import-actors", "--all")
	require.Equal(t, 0, r.code, r.stderr)
	require.Contains(t, r.stderr, "Created 1 header user")
	alice, err := st.UserByUsername(ctx, "alice@example.com")
	require.NoError(t, err)
	require.Equal(t, authz.RoleViewer, alice.Role, "auth.header.default_role")
	require.Equal(t, store.RoleSourceDefault, alice.RoleSource)
	require.Equal(t, store.OriginHeader, alice.Origin)
	require.Len(t, cliAudit(t, st, "user.create"), 2)

	r = runCLI(runUsers, path, "import-actors")
	require.Contains(t, r.stderr, "Every person in the audit log is a user already")
	r = runCLI(runUsers, path, "import-actors", "stranger")
	require.Contains(t, r.stderr, "Skipped stranger")
}

func TestUsersInviteHeader(t *testing.T) {
	path, st := cliDB(t, "auth:\n  oidc:\n    - name: okta\n      preset: okta\n"+
		"      issuer: https://example.okta.com/oauth2/default\n      client_id: 0oa1\n      client_secret: s3cret-value\n")
	ctx := context.Background()
	for _, n := range []string{"alice@example.com", "bob", "carol"} {
		_, _, err := st.EnsureHeaderUser(ctx, n, authz.RoleEditor, nil)
		require.NoError(t, err)
	}
	require.Equal(t, 0, runCLI(runUsers, path, "create", "dave", "--role", "viewer", "--origin", "native").code)

	r := runCLI(runUsers, path, "invite-header", "--provider", "okta")
	require.Equal(t, 0, r.code, r.stderr)
	require.Contains(t, r.stdout, "alice@example.com (from the username)")
	require.NotContains(t, r.stdout, "dave", "only header users")

	r = runCLI(runUsers, path, "invite-header", "--provider", "nope", "--all")
	require.Equal(t, 1, r.code)
	require.Contains(t, r.stderr, `no auth.oidc provider "nope"`)

	r = runCLI(runUsers, path, "invite-header", "--provider", "okta", "--all")
	require.Equal(t, 0, r.code, r.stderr)
	require.Contains(t, r.stderr, "Skipped bob: no email")
	require.Contains(t, r.stderr, "Invited 1 header user")
	u, err := st.FindInvite(ctx, "okta", "", "alice@example.com", true)
	require.NoError(t, err)
	require.Equal(t, "alice@example.com", u.Username)
	require.Equal(t, 7*24*time.Hour, u.InviteExpiresAt.Sub(u.UpdatedAt).Round(time.Minute))

	r = runCLI(runUsers, path, "invite-header", "--provider", "okta", "bob", "--subject", "00u1bob")
	require.Equal(t, 0, r.code, r.stderr)
	u, err = st.FindInvite(ctx, "okta", "00u1bob", "", false)
	require.NoError(t, err)
	require.Equal(t, "bob", u.Username)
	r = runCLI(runUsers, path, "invite-header", "--provider", "okta", "carol", "--email", "carol@example.com")
	require.Equal(t, 0, r.code, r.stderr)
	_, err = st.FindInvite(ctx, "okta", "", "carol@example.com", true)
	require.NoError(t, err)
	r = runCLI(runUsers, path, "invite-header", "--provider", "okta", "dave")
	require.Contains(t, r.stderr, "Skipped dave: not a header user")
	require.Equal(t, 2, runCLI(runUsers, path, "invite-header", "--provider", "okta", "--subject", "x", "bob", "carol").code)
	require.Len(t, cliAudit(t, st, "user.invite"), 3)
}

func TestUsersUsage(t *testing.T) {
	cliEnvClean(t)
	r := runCLI(runUsers, "")
	require.Equal(t, 2, r.code)
	require.Contains(t, r.stderr, "break-glass")
	r = runCLI(runUsers, "", "frobnicate")
	require.Equal(t, 2, r.code)
	require.Contains(t, r.stderr, `unknown command "frobnicate"`)
	// Help needs neither server.yaml nor a database.
	r = runCLI(runUsers, "", "create", "-h", "-c", filepath.Join(t.TempDir(), "missing.yaml"))
	require.Equal(t, 2, r.code)
	require.Contains(t, r.stderr, "usage: uptight users create")
	r = runCLI(runUsers, "", "list", "-c", filepath.Join(t.TempDir(), "missing.yaml"), "-env", "")
	require.Equal(t, 78, r.code)
	require.Contains(t, r.stderr, "server config error")
}

func TestParseArgsAndCLIFlags(t *testing.T) {
	path, envFile, rest, err := splitCLIFlags([]string{"alice", "-c", "/x.yaml", "--role", "admin", "--env=/e"})
	require.NoError(t, err)
	require.Equal(t, "/x.yaml", path)
	require.Equal(t, "/e", envFile)
	require.Equal(t, []string{"alice", "--role", "admin"}, rest)
	_, _, _, err = splitCLIFlags([]string{"-c"})
	require.Error(t, err)

	c := &cli{stdout: io.Discard, stderr: io.Discard}
	fs := newFlags(c, "t", "t")
	role := fs.String("role", "", "")
	svc := fs.Bool("service", false, "")
	pos, err := parseArgs(fs, []string{"alice", "--role", "admin", "--service", "extra"})
	require.NoError(t, err)
	require.Equal(t, []string{"alice", "extra"}, pos)
	require.Equal(t, "admin", *role)
	require.True(t, *svc)

	for in, want := range map[string]string{"Alice": "alice", " ops@example.com ": "ops@example.com", "a.b_c-d": "a.b_c-d"} {
		got, err := normalizeUsername(in)
		require.NoError(t, err)
		require.Equal(t, want, got)
	}
	for _, bad := range []string{"", "-x", "a b", "ålice", "Ａlice", strings.Repeat("a", 65), "Web", "system"} {
		_, err := normalizeUsername(bad)
		require.Error(t, err, bad)
		var ee *exitError
		require.ErrorAs(t, err, &ee)
		require.Equal(t, 2, ee.code, "a usage error")
	}
	_, err = normalizeUsername("-x")
	require.EqualError(t, err, `username "-x": use 1-64 characters of a-z, 0-9, '.', '_', '@' or '-', starting with a letter or digit`)
	_, err = normalizeUsername("API")
	require.EqualError(t, err, `username "api" is reserved: the audit log uses it for something that is not a person`)
	// config keeps its own copy of the reserved names (store imports config).
	require.Equal(t, store.ReservedUsernames, config.ReservedUsernames)
}

func TestLoadEnvFile(t *testing.T) {
	t.Setenv("UPTIGHT_DATABASE_URL", "")
	t.Setenv("UPTIGHT_API_TOKEN", "from-env")
	t.Setenv("UPTIGHT_NODE_ID", "")
	p := writeFile(t, t.TempDir(), "env", "# comment\nUPTIGHT_DATABASE_URL=\"postgres://x\"\n"+
		"UPTIGHT_API_TOKEN=from-file\nexport UPTIGHT_NODE_ID=n1\nOTHER=1\n")
	require.NoError(t, loadEnvFile(p))
	require.Equal(t, "from-env", os.Getenv("UPTIGHT_API_TOKEN"), "the environment wins")
	require.Equal(t, "postgres://x", os.Getenv("UPTIGHT_DATABASE_URL"), "an empty variable counts as unset")
	require.Equal(t, "n1", os.Getenv("UPTIGHT_NODE_ID"))
	require.NoError(t, loadEnvFile(filepath.Join(t.TempDir(), "missing")))
}

// TestUsersCreateOrigin: in header mode users create makes a header user
// (the proxy's name then finds it), as POST /api/v1/users does; --origin
// native makes a native user with a setup link. In native mode the
// default is native.
func TestUsersCreateOrigin(t *testing.T) {
	path, st := cliDB(t, "")
	ctx := context.Background()
	r := runCLI(runUsers, path, "create", "Alice", "--role", "viewer")
	require.Equal(t, 0, r.code, r.stderr)
	require.Empty(t, r.stdout, "a header user gets no link")
	require.Contains(t, r.stderr, "header user")
	alice, err := st.UserByUsername(ctx, "alice")
	require.NoError(t, err)
	require.Equal(t, store.OriginHeader, alice.Origin)
	require.Equal(t, "Alice", alice.Username, "the name as the proxy sends it")
	// The proxy's first request finds her, with the role set here.
	u, created, err := st.EnsureHeaderUser(ctx, "alice", authz.RoleAdmin, nil)
	require.NoError(t, err)
	require.False(t, created)
	require.Equal(t, alice.ID, u.ID)
	require.Equal(t, authz.RoleViewer, u.Role)

	r = runCLI(runUsers, path, "create", "bob", "--role", "viewer", "--origin", "native")
	require.Equal(t, 0, r.code, r.stderr)
	_, bob := peekLink(t, st, linkCode(t, r.stdout, "/auth/setup"))
	require.Equal(t, store.OriginNative, bob.Origin)

	require.Equal(t, 2, runCLI(runUsers, path, "create", "ci", "--role", "viewer", "--service", "--origin", "header").code)
	require.Equal(t, 2, runCLI(runUsers, path, "create", "carol", "--role", "viewer", "--origin", "oidc").code)
	require.Equal(t, 2, runCLI(runUsers, path, "create", "bad\tname", "--role", "viewer").code)

	npath, nst := cliDB(t, "auth:\n  mode: native\n  secret_key: "+base64.StdEncoding.EncodeToString(make([]byte, 32))+
		"\n  web_tokens:\n    - name: web\n      token: "+strings.Repeat("w", 40)+"\n")
	r = runCLI(runUsers, npath, "create", "dave", "--role", "viewer")
	require.Equal(t, 0, r.code, r.stderr)
	dave, err := nst.UserByUsername(ctx, "dave")
	require.NoError(t, err)
	require.Equal(t, store.OriginNative, dave.Origin)
}

// TestUsersReservedNames: the CLI refuses the names the API refuses.
func TestUsersReservedNames(t *testing.T) {
	path, st := cliDB(t, "")
	for _, args := range [][]string{
		{"create", "web", "--role", "viewer", "--origin", "native"},
		{"create", "API", "--role", "viewer", "--origin", "native"},
		{"create", "system", "--role", "viewer", "--service"},
		{"create", "status-page", "--role", "viewer"},
		{"create", "git", "--role", "viewer"},
		{"setup-link", "--admin", "unknown"},
	} {
		r := runCLI(runUsers, path, args...)
		require.Equal(t, 2, r.code, "%v: %s", args, r.stderr)
		require.Contains(t, r.stderr, "reserved", args)
	}
	for _, name := range []string{"web", "api", "poll"} {
		r := runCLI(runTokens, path, "create", "--service", name, "--role", "viewer")
		require.Equal(t, 2, r.code, r.stderr)
		require.Contains(t, r.stderr, "reserved")
	}
	users, err := st.ListUsers(context.Background(), store.UserFilter{})
	require.NoError(t, err)
	require.Empty(t, users)
}

func TestUsersPasskeyReset(t *testing.T) {
	path, st := cliDB(t, "")
	ctx := context.Background()
	require.Equal(t, 0, runCLI(runUsers, path, "create", "alice", "--role", "editor", "--origin", "native").code)
	alice, err := st.UserByUsername(ctx, "alice")
	require.NoError(t, err)

	r := runCLI(runUsers, path, "passkey-reset", "alice")
	require.Equal(t, 0, r.code, r.stderr)
	require.Contains(t, r.stderr, "alice has no passkeys")
	require.Empty(t, cliAudit(t, st, "auth.passkeys_reset"))

	var ids []int64
	for i, name := range []string{"laptop", "phone"} {
		p, err := st.AddPasskey(ctx, store.Passkey{UserID: alice.ID, CredentialID: []byte{byte(i + 1)},
			PublicKey: []byte{1}, AAGUID: make([]byte, 16), RPID: "uptight.example.com", Name: name,
			UserVerified: true}, nil)
		require.NoError(t, err)
		ids = append(ids, p.ID)
	}
	for i, tok := range []string{"a", "b"} {
		_, err := st.CreateSession(ctx, store.NewSession{TokenHash: auth.HashToken(tok), UserID: alice.ID,
			Method: "passkey", Idle: time.Hour, Absolute: time.Hour, PasskeyID: ids[i]})
		require.NoError(t, err)
	}
	_, err = st.CreateSession(ctx, store.NewSession{TokenHash: auth.HashToken("c"), UserID: alice.ID,
		Method: "password", Idle: time.Hour, Absolute: time.Hour})
	require.NoError(t, err)

	r = runCLI(runUsers, path, "list")
	require.Equal(t, 0, r.code, r.stderr)
	require.Contains(t, r.stdout, "passkey")

	r = runCLI(runUsers, path, "passkey-reset", "alice")
	require.Equal(t, 0, r.code, r.stderr)
	require.Contains(t, r.stderr, "Removed 2 passkeys of alice and ended 2 sessions")
	left, err := st.PasskeysOf(ctx, alice.ID)
	require.NoError(t, err)
	require.Empty(t, left)
	sessions, err := st.SessionsOf(ctx, alice.ID)
	require.NoError(t, err)
	require.Len(t, sessions, 1, "the password session stays")
	rows := cliAudit(t, st, "auth.passkeys_reset")
	require.Len(t, rows, 1)
	require.Equal(t, "alice", rows[0].Target)
	var d map[string]any
	require.NoError(t, json.Unmarshal(rows[0].Detail, &d))
	require.EqualValues(t, 2, d["passkeys_removed"])
	require.EqualValues(t, 2, d["sessions_revoked"])

	r = runCLI(runUsers, path, "list")
	require.NotContains(t, r.stdout, "passkey")
	require.Contains(t, runCLI(runUsers, "", "-h").stderr, "passkey-reset")
}

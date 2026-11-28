package store_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/authz"
	"uptight.io/uptight/internal/store"
)

// tokenHash is the sha256 the auth layer stores for a token.
func tokenHash(s string) []byte {
	h := sha256.Sum256([]byte(s))
	return h[:]
}

// mkUser creates an active native person.
func mkUser(t *testing.T, s *store.Store, name string, role authz.Role) store.User {
	t.Helper()
	u, err := s.CreateUser(context.Background(), store.NewUser{Username: name, Origin: store.OriginNative, Role: role,
		CreatedBy: "test", CreatedVia: "cli"}, nil)
	require.NoError(t, err)
	return u
}

// mkSession creates an ordinary 8h/24h session of u with token tok.
func mkSession(t *testing.T, s *store.Store, userID int64, tok string) store.Session {
	t.Helper()
	sess, err := s.CreateSession(context.Background(), store.NewSession{TokenHash: tokenHash(tok), UserID: userID,
		Method: "password", Idle: 8 * time.Hour, Absolute: 24 * time.Hour})
	require.NoError(t, err)
	return sess
}

func idString(id int64) string { return strconv.FormatInt(id, 10) }

// exec runs one SQL statement on the test database.
func exec(t *testing.T, s *store.Store, sql string, args ...any) {
	t.Helper()
	_, err := s.Pool().Exec(context.Background(), sql, args...)
	require.NoError(t, err)
}

// auditOf returns the audit rows of action, oldest first.
func auditOf(t *testing.T, s *store.Store, action string) []store.AuditEntry {
	t.Helper()
	rows, err := s.ListAudit(context.Background(), store.AuditFilter{Action: action, Limit: 1000})
	require.NoError(t, err)
	for i, j := 0, len(rows)-1; i < j; i, j = i+1, j-1 {
		rows[i], rows[j] = rows[j], rows[i]
	}
	return rows
}

func detailOf(t *testing.T, e store.AuditEntry) map[string]any {
	t.Helper()
	m := map[string]any{}
	require.NoError(t, json.Unmarshal(e.Detail, &m))
	return m
}

func TestCreateUser(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	u, err := s.CreateUser(ctx, store.NewUser{Username: "Alice", Email: "a@example.com", Origin: store.OriginNative,
		Role: authz.RoleEditor, CreatedBy: "root", CreatedVia: "cli"},
		&store.AuditEntry{Actor: "cli:root", Auth: "cli", Action: "user.create"})
	require.NoError(t, err)
	require.Equal(t, store.KindPerson, u.Kind)
	require.Equal(t, store.RoleSourceManual, u.RoleSource)
	require.Equal(t, store.StatusActive, u.Status)
	require.True(t, u.Active())
	require.False(t, u.Locked)

	got, err := s.UserByUsername(ctx, "alice")
	require.NoError(t, err)
	require.Equal(t, u.ID, got.ID)
	require.Equal(t, "Alice", got.Username, "the username keeps its case")
	got, err = s.UserByID(ctx, u.ID)
	require.NoError(t, err)
	require.Equal(t, "a@example.com", got.Email)

	_, err = s.CreateUser(ctx, store.NewUser{Username: "ALICE", Origin: store.OriginHeader, Role: authz.RoleViewer,
		CreatedBy: "x", CreatedVia: "api"}, nil)
	require.ErrorIs(t, err, store.ErrUserExists)
	_, err = s.CreateUser(ctx, store.NewUser{Username: "bob", Origin: store.OriginNative, Role: authz.RoleViewer,
		Status: store.StatusDisabled, CreatedBy: "x", CreatedVia: "api"}, nil)
	require.Error(t, err)
	_, err = s.UserByUsername(ctx, "nobody")
	require.ErrorIs(t, err, store.ErrUserNotFound)

	rows := auditOf(t, s, "user.create")
	require.Len(t, rows, 1)
	require.Equal(t, "user", rows[0].TargetKind)
	require.Equal(t, "Alice", rows[0].Target)
	require.Equal(t, "cli", rows[0].Auth)
	require.Equal(t, map[string]any{"via": "cli", "role": "editor"}, detailOf(t, rows[0]))
}

func TestEnsureHeaderUser(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	audit := &store.AuditEntry{Actor: "web", Auth: "header", Action: "user.create"}
	u, created, err := s.EnsureHeaderUser(ctx, "web", authz.RoleAdmin, audit)
	require.NoError(t, err)
	require.True(t, created)
	require.Equal(t, store.OriginHeader, u.Origin)
	require.Equal(t, authz.RoleAdmin, u.Role)
	require.Equal(t, store.RoleSourceDefault, u.RoleSource)

	again, created, err := s.EnsureHeaderUser(ctx, "WEB", authz.RoleViewer, audit)
	require.NoError(t, err)
	require.False(t, created)
	require.Equal(t, u.ID, again.ID)
	require.Equal(t, authz.RoleAdmin, again.Role, "the default applies only at creation")

	// A header name never resolves to a native user.
	native := mkUser(t, s, "carol", authz.RoleViewer)
	got, _, err := s.EnsureHeaderUser(ctx, "Carol", authz.RoleAdmin, audit)
	require.ErrorIs(t, err, store.ErrHeaderConflict)
	require.Equal(t, native.ID, got.ID)

	// Concurrent first requests create one user and one audit row.
	var wg sync.WaitGroup
	ids := make([]int64, 20)
	errs := make([]error, 20)
	for i := range ids {
		wg.Go(func() {
			u, _, err := s.EnsureHeaderUser(ctx, "dave", authz.RoleViewer, &store.AuditEntry{Actor: "dave",
				Auth: "header", Action: "user.create"})
			ids[i], errs[i] = u.ID, err
		})
	}
	wg.Wait()
	for i := range ids {
		require.NoError(t, errs[i])
		require.Equal(t, ids[0], ids[i])
	}
	n := 0
	for _, e := range auditOf(t, s, "user.create") {
		if e.Target == "dave" {
			n++
		}
	}
	require.Equal(t, 1, n)

	// A disabled header user comes back as it is, for the caller to refuse.
	_, err = s.DisableUser(ctx, again.ID, "admin", nil)
	require.ErrorIs(t, err, store.ErrLastAdmin, "web is the only admin")
	d, _, _ := s.EnsureHeaderUser(ctx, "dave", authz.RoleViewer, nil)
	_, err = s.DisableUser(ctx, d.ID, "admin", nil)
	require.NoError(t, err)
	d, created, err = s.EnsureHeaderUser(ctx, "dave", authz.RoleViewer, nil)
	require.NoError(t, err)
	require.False(t, created)
	require.Equal(t, store.StatusDisabled, d.Status)
}

func TestSetUserRole(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	admin := mkUser(t, s, "root", authz.RoleAdmin)
	u := mkUser(t, s, "alice", authz.RoleViewer)

	audit := &store.AuditEntry{Actor: "root", ActorUserID: admin.ID, Auth: "session", Action: "user.role_change",
		Detail: json.RawMessage(`{"note":"x"}`)}
	before, after, err := s.SetUserRole(ctx, u.ID, authz.RoleEditor, store.RoleSourceManual, "root", audit)
	require.NoError(t, err)
	require.Equal(t, authz.RoleViewer, before.Role)
	require.Equal(t, authz.RoleEditor, after.Role)
	require.Equal(t, "root", after.UpdatedBy)
	rows := auditOf(t, s, "user.role_change")
	require.Len(t, rows, 1)
	require.Equal(t, admin.ID, rows[0].ActorUserID)
	require.Equal(t, map[string]any{"from": "viewer", "to": "editor", "source": "manual", "note": "x"}, detailOf(t, rows[0]))

	// The same role and source changes nothing.
	_, _, err = s.SetUserRole(ctx, u.ID, authz.RoleEditor, store.RoleSourceManual, "root", audit)
	require.NoError(t, err)
	require.Len(t, auditOf(t, s, "user.role_change"), 1)

	// A role from server.yaml changes only through config.
	_, _, err = s.SetUserRole(ctx, u.ID, authz.RoleAdmin, store.RoleSourceConfig, "config", nil)
	require.NoError(t, err)
	_, _, err = s.SetUserRole(ctx, u.ID, authz.RoleViewer, store.RoleSourceManual, "root", nil)
	require.ErrorIs(t, err, store.ErrConfigManaged)
	_, after, err = s.SetUserRole(ctx, u.ID, authz.RoleViewer, store.RoleSourceConfig, "config", nil)
	require.NoError(t, err)
	require.Equal(t, authz.RoleViewer, after.Role)

	// The last admin cannot be demoted.
	_, _, err = s.SetUserRole(ctx, admin.ID, authz.RoleEditor, store.RoleSourceManual, "root", nil)
	require.ErrorIs(t, err, store.ErrLastAdmin)
	_, _, err = s.SetUserRole(ctx, 999999, authz.RoleEditor, store.RoleSourceManual, "root", nil)
	require.ErrorIs(t, err, store.ErrUserNotFound)
}

// Two admins demoted (or disabled) at once: one change wins, the other is
// refused, and one active admin is left.
func TestLastAdminGuardConcurrent(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	for round := range 10 {
		a := mkUser(t, s, fmt.Sprintf("a%d", round), authz.RoleAdmin)
		b := mkUser(t, s, fmt.Sprintf("b%d", round), authz.RoleAdmin)
		// earlier rounds' admins are disabled so a and b are the only ones
		var wg sync.WaitGroup
		var errA, errB error
		start := make(chan struct{})
		wg.Go(func() {
			<-start
			_, _, errA = s.SetUserRole(ctx, a.ID, authz.RoleViewer, store.RoleSourceManual, "x", nil)
		})
		wg.Go(func() {
			<-start
			if round%2 == 0 {
				_, _, errB = s.SetUserRole(ctx, b.ID, authz.RoleViewer, store.RoleSourceManual, "x", nil)
			} else {
				_, errB = s.DisableUser(ctx, b.ID, "x", nil)
			}
		})
		close(start)
		wg.Wait()
		require.True(t, (errA == nil) != (errB == nil), "round %d: exactly one wins: %v / %v", round, errA, errB)
		if errA != nil {
			require.ErrorIs(t, errA, store.ErrLastAdmin)
		} else {
			require.ErrorIs(t, errB, store.ErrLastAdmin)
		}
		n, err := s.CountActiveAdmins(ctx)
		require.NoError(t, err)
		require.Equal(t, 1, n)
		// Clear the survivor so the next round starts with none.
		exec(t, s, `UPDATE users SET role = 'viewer' WHERE role = 'admin'`)
	}
}

func TestDisableUserKillsSessionsAndTokens(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	mkUser(t, s, "root", authz.RoleAdmin)
	u := mkUser(t, s, "alice", authz.RoleEditor)
	mkSession(t, s, u.ID, "s1")
	mkSession(t, s, u.ID, "s2")
	_, err := s.CreateAPIToken(ctx, store.NewAPIToken{Name: "ci", Kind: store.TokenKindAPI, TokenHash: tokenHash("t1"),
		Prefix: "upt_api_", OwnerID: u.ID, Role: authz.RoleEditor, CreatedBy: "alice", Lifetime: time.Hour}, nil)
	require.NoError(t, err)
	_, err = s.CreatePending(ctx, store.Pending{TokenHash: tokenHash("p1"), Kind: store.PendingMFA, UserID: u.ID}, time.Minute)
	require.NoError(t, err)
	_, err = s.CreateAuthLink(ctx, store.AuthLink{TokenHash: tokenHash("l1"), UserID: u.ID, Purpose: store.LinkReset,
		CreatedBy: "root"}, time.Hour, nil)
	require.NoError(t, err)

	d, err := s.DisableUser(ctx, u.ID, "root", &store.AuditEntry{Actor: "root", Action: "user.disable"})
	require.NoError(t, err)
	require.Equal(t, store.StatusDisabled, d.Status)
	require.NotNil(t, d.DisabledAt)
	require.Equal(t, "root", d.DisabledBy)

	_, _, err = s.SessionByToken(ctx, tokenHash("s1"), false)
	require.ErrorIs(t, err, store.ErrSessionNotFound)
	_, err = s.APITokenByHash(ctx, tokenHash("t1"), store.TokenKindAPI, "")
	require.ErrorIs(t, err, store.ErrUserDisabled)
	_, err = s.TakePending(ctx, tokenHash("p1"), store.PendingMFA)
	require.ErrorIs(t, err, store.ErrPendingNotFound)
	_, _, err = s.UseAuthLink(ctx, tokenHash("l1"))
	require.ErrorIs(t, err, store.ErrLinkNotFound)
	_, err = s.CreateSession(ctx, store.NewSession{TokenHash: tokenHash("s3"), UserID: u.ID, Method: "password",
		Idle: time.Hour, Absolute: time.Hour})
	require.ErrorIs(t, err, store.ErrUserDisabled)
	rows := auditOf(t, s, "user.disable")
	require.Len(t, rows, 1)
	require.Equal(t, map[string]any{"sessions_revoked": float64(2)}, detailOf(t, rows[0]))

	// Disabling again is a no-op; enabling restores the user and their tokens.
	_, err = s.DisableUser(ctx, u.ID, "root", &store.AuditEntry{Actor: "root", Action: "user.disable"})
	require.NoError(t, err)
	require.Len(t, auditOf(t, s, "user.disable"), 1)
	e, err := s.EnableUser(ctx, u.ID, "root", &store.AuditEntry{Actor: "root", Action: "user.enable"})
	require.NoError(t, err)
	require.Equal(t, store.StatusActive, e.Status)
	require.Nil(t, e.DisabledAt)
	_, err = s.APITokenByHash(ctx, tokenHash("t1"), store.TokenKindAPI, "")
	require.NoError(t, err)
	_, err = s.EnableUser(ctx, u.ID, "root", &store.AuditEntry{Actor: "root", Action: "user.enable"})
	require.NoError(t, err)
	require.Len(t, auditOf(t, s, "user.enable"), 1)

	// The status and disabled_at constraint holds.
	_, err = s.Pool().Exec(ctx, `UPDATE users SET status = 'disabled' WHERE id = $1`, u.ID)
	requireConstraint(t, err, "users_disabled")
}

func TestLockout(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	u := mkUser(t, s, "alice", authz.RoleViewer)
	l := store.Lockout{Max: 3, Window: 15 * time.Minute, Lock: 15 * time.Minute}
	fail := func() (bool, bool, *time.Time) {
		t.Helper()
		locked, newly, until, err := s.RecordLoginFailure(ctx, u.ID, l)
		require.NoError(t, err)
		return locked, newly, until
	}
	for range 2 {
		locked, _, _ := fail()
		require.False(t, locked)
	}
	locked, newly, until := fail()
	require.True(t, locked)
	require.True(t, newly)
	got, err := s.UserByID(ctx, u.ID)
	require.NoError(t, err)
	require.True(t, got.Locked)
	require.Zero(t, got.FailedLogins)

	// A failure during the lock never extends it.
	locked, newly, until2 := fail()
	require.True(t, locked)
	require.False(t, newly)
	require.True(t, until.Equal(*until2))

	// After the lock, a fresh window and a fresh count.
	exec(t, s, `UPDATE users SET locked_until = now() - interval '1 second' WHERE id = $1`, u.ID)
	got, _ = s.UserByID(ctx, u.ID)
	require.False(t, got.Locked)
	locked, _, _ = fail()
	require.False(t, locked)
	got, _ = s.UserByID(ctx, u.ID)
	require.Equal(t, 2, got.FailedLogins, "the failure during the lock opened this window")

	// Failures older than the window do not count.
	exec(t, s, `UPDATE users SET failed_window_start = now() - interval '16 minutes' WHERE id = $1`, u.ID)
	locked, _, _ = fail()
	require.False(t, locked)
	got, _ = s.UserByID(ctx, u.ID)
	require.Equal(t, 1, got.FailedLogins)

	// A login clears the count; unlock clears a lock.
	require.NoError(t, s.RecordLogin(ctx, u.ID))
	got, _ = s.UserByID(ctx, u.ID)
	require.Zero(t, got.FailedLogins)
	require.NotNil(t, got.LastLoginAt)
	for range 3 {
		fail()
	}
	got, err = s.UnlockUser(ctx, u.ID, "root", &store.AuditEntry{Actor: "root", Action: "auth.unlock"})
	require.NoError(t, err)
	require.False(t, got.Locked)
	require.Nil(t, got.LockedUntil)
	_, _, _, err = s.RecordLoginFailure(ctx, 999999, l)
	require.ErrorIs(t, err, store.ErrUserNotFound)
}

func TestInvites(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	inv, err := s.CreateUser(ctx, store.NewUser{Username: "alice", Email: "Alice@Example.com", Origin: store.OriginNative,
		Role: authz.RoleViewer, Status: store.StatusInvited, InviteProvider: "okta", InviteTTL: 7 * 24 * time.Hour,
		CreatedBy: "root", CreatedVia: "api"}, nil)
	require.NoError(t, err)
	require.Equal(t, store.StatusInvited, inv.Status)
	require.NotNil(t, inv.InviteExpiresAt)

	// By email only when verified, and only for the invite's provider.
	_, err = s.FindInvite(ctx, "okta", "00u1", "alice@example.com", false)
	require.ErrorIs(t, err, store.ErrInviteNotFound)
	_, err = s.FindInvite(ctx, "google", "00u1", "alice@example.com", true)
	require.ErrorIs(t, err, store.ErrInviteNotFound)
	got, err := s.FindInvite(ctx, "okta", "00u1", "alice@example.com", true)
	require.NoError(t, err)
	require.Equal(t, inv.ID, got.ID)

	// An existing header user invited by subject.
	hdr, _, err := s.EnsureHeaderUser(ctx, "bob", authz.RoleEditor, nil)
	require.NoError(t, err)
	hdr, err = s.SetUserInvite(ctx, hdr.ID, "okta", "00u2", time.Hour, "root",
		&store.AuditEntry{Actor: "root", Action: "user.invite"})
	require.NoError(t, err)
	require.Equal(t, store.StatusActive, hdr.Status)
	got, err = s.FindInvite(ctx, "okta", "00u2", "", false)
	require.NoError(t, err)
	require.Equal(t, hdr.ID, got.ID)

	// Two invites on one email are ambiguous; a subject match still wins.
	_, err = s.SetUserProfile(ctx, hdr.ID, store.UserProfile{Email: "alice@example.com"}, "root")
	require.NoError(t, err)
	_, err = s.FindInvite(ctx, "okta", "other", "alice@example.com", true)
	require.ErrorIs(t, err, store.ErrInviteAmbiguous)
	got, err = s.FindInvite(ctx, "okta", "00u2", "alice@example.com", true)
	require.NoError(t, err)
	require.Equal(t, hdr.ID, got.ID)

	// Claiming makes the user active and native and clears the invite.
	id := store.Identity{Provider: "okta", Issuer: "https://o.okta.com", Subject: "00u1", Email: "alice@example.com",
		Groups: []string{"sre"}}
	u, ident, err := s.ClaimInvite(ctx, inv.ID, id, &store.AuditEntry{Actor: "alice", Action: "user.claim"})
	require.NoError(t, err)
	require.Equal(t, store.StatusActive, u.Status)
	require.Equal(t, store.OriginNative, u.Origin)
	require.Empty(t, u.InviteProvider)
	require.Nil(t, u.InviteExpiresAt)
	require.Equal(t, inv.ID, ident.UserID)
	require.Equal(t, []string{"sre"}, ident.Groups)
	_, _, err = s.ClaimInvite(ctx, inv.ID, id, nil)
	require.ErrorIs(t, err, store.ErrInviteNotFound)
	rows := auditOf(t, s, "user.claim")
	require.Len(t, rows, 1)
	require.Equal(t, map[string]any{"iss": "https://o.okta.com", "sub": "00u1"}, detailOf(t, rows[0]))

	// The same identity cannot be claimed by a second user.
	_, _, err = s.ClaimInvite(ctx, hdr.ID, store.Identity{Provider: "okta", Issuer: "https://o.okta.com", Subject: "00u1"}, nil)
	require.ErrorIs(t, err, store.ErrIdentityExists)
	again, err := s.UserByID(ctx, hdr.ID)
	require.NoError(t, err)
	require.Equal(t, store.OriginHeader, again.Origin, "the failed claim changed nothing")

	// Expired invites match nothing, are refused at claim, and are swept.
	exec(t, s, `UPDATE users SET invite_expires_at = now() - interval '1 second' WHERE id = $1`, hdr.ID)
	_, err = s.FindInvite(ctx, "okta", "00u2", "", false)
	require.ErrorIs(t, err, store.ErrInviteNotFound)
	_, _, err = s.ClaimInvite(ctx, hdr.ID, store.Identity{Provider: "okta", Issuer: "https://o.okta.com", Subject: "00u2"}, nil)
	require.ErrorIs(t, err, store.ErrInviteNotFound)
	p, err := s.PurgeAuth(ctx)
	require.NoError(t, err)
	require.EqualValues(t, 1, p.Invites)
	again, _ = s.UserByID(ctx, hdr.ID)
	require.Empty(t, again.InviteProvider)
	require.Equal(t, store.StatusActive, again.Status)

	// A disabled user is never invited nor matched.
	mkUser(t, s, "root", authz.RoleAdmin)
	_, err = s.SetUserInvite(ctx, hdr.ID, "okta", "00u2", time.Hour, "root", nil)
	require.NoError(t, err)
	_, err = s.DisableUser(ctx, hdr.ID, "root", nil)
	require.NoError(t, err)
	_, err = s.FindInvite(ctx, "okta", "00u2", "", false)
	require.ErrorIs(t, err, store.ErrInviteNotFound)
	_, err = s.SetUserInvite(ctx, hdr.ID, "okta", "00u2", time.Hour, "root", nil)
	require.ErrorIs(t, err, store.ErrUserDisabled)
}

func TestLinkHeaderUser(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	id := func(sub string) store.Identity {
		return store.Identity{Provider: "kc", Issuer: "https://kc/realms/x", Subject: sub}
	}
	hdr, _, err := s.EnsureHeaderUser(ctx, "alice", authz.RoleEditor, nil)
	require.NoError(t, err)
	u, _, err := s.LinkHeaderUser(ctx, hdr.ID, id("1"), &store.AuditEntry{Actor: "alice", Action: "user.link"})
	require.NoError(t, err)
	require.Equal(t, store.OriginNative, u.Origin)
	require.Equal(t, authz.RoleEditor, u.Role)
	// Once native, header assertions for the name are refused.
	_, _, err = s.EnsureHeaderUser(ctx, "alice", authz.RoleEditor, nil)
	require.ErrorIs(t, err, store.ErrHeaderConflict)

	// Native users, header users with a password and header users with an
	// identity are never linked.
	native := mkUser(t, s, "bob", authz.RoleViewer)
	_, _, err = s.LinkHeaderUser(ctx, native.ID, id("2"), nil)
	require.ErrorIs(t, err, store.ErrLinkRefused)
	pw, _, err := s.EnsureHeaderUser(ctx, "carol", authz.RoleViewer, nil)
	require.NoError(t, err)
	_, err = s.SetPassword(ctx, pw.ID, "$argon2id$x", 0, nil)
	require.NoError(t, err)
	_, _, err = s.LinkHeaderUser(ctx, pw.ID, id("3"), nil)
	require.ErrorIs(t, err, store.ErrLinkRefused)
	_, _, err = s.LinkHeaderUser(ctx, 999999, id("4"), nil)
	require.ErrorIs(t, err, store.ErrUserNotFound)
}

func TestListUsers(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	a := mkUser(t, s, "alice", authz.RoleAdmin)
	mkUser(t, s, "Bob", authz.RoleNone)
	_, _, err := s.EnsureHeaderUser(ctx, "web", authz.RoleAdmin, nil)
	require.NoError(t, err)
	svc, err := s.CreateUser(ctx, store.NewUser{Username: "ci", Kind: store.KindService, Origin: store.OriginNative,
		Role: authz.RoleResponder, CreatedBy: "alice", CreatedVia: "api"}, nil)
	require.NoError(t, err)
	_, err = s.SetPassword(ctx, a.ID, "$argon2id$x", 0, nil)
	require.NoError(t, err)
	require.NoError(t, s.BeginTOTP(ctx, a.ID, []byte("sealed")))
	require.NoError(t, s.ConfirmTOTP(ctx, a.ID, 1, nil, 0, nil))
	_, err = s.CreateAPIToken(ctx, store.NewAPIToken{Name: "deploy", Kind: store.TokenKindAPI, TokenHash: tokenHash("t"),
		Prefix: "upt_api_", OwnerID: svc.ID, Role: authz.RoleResponder, CreatedBy: "alice", Lifetime: time.Hour}, nil)
	require.NoError(t, err)
	_, err = s.APITokenByHash(ctx, tokenHash("t"), store.TokenKindAPI, "10.0.0.1")
	require.NoError(t, err)

	all, err := s.ListUsers(ctx, store.UserFilter{})
	require.NoError(t, err)
	var names []string
	for _, u := range all {
		names = append(names, u.Username)
	}
	require.Equal(t, []string{"alice", "Bob", "ci", "web"}, names)
	require.True(t, all[0].HasPassword)
	require.True(t, all[0].TOTP)
	require.False(t, all[1].HasPassword)
	require.Equal(t, 1, all[2].LiveTokens)
	require.NotNil(t, all[2].LastTokenUse)

	svcs, err := s.ListUsers(ctx, store.UserFilter{Kind: store.KindService})
	require.NoError(t, err)
	require.Len(t, svcs, 1)
	hdr, err := s.ListUsers(ctx, store.UserFilter{Origin: store.OriginHeader, Query: "WE"})
	require.NoError(t, err)
	require.Len(t, hdr, 1)
	n, err := s.CountPendingUsers(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	n, err = s.CountActiveAdmins(ctx)
	require.NoError(t, err)
	require.Equal(t, 2, n)
}

func TestPurgeUserPII(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	u, _, err := s.CreateUserWithIdentity(ctx, store.NewUser{Username: "alice", DisplayName: "Alice A", Email: "a@x.io",
		Origin: store.OriginNative, Role: authz.RoleNone, CreatedBy: "oidc:kc", CreatedVia: "jit"},
		store.Identity{Provider: "kc", Issuer: "https://kc", Subject: "1", Email: "a@x.io"}, nil)
	require.NoError(t, err)
	u, err = s.PurgeUserPII(ctx, u.ID, "cli:root", &store.AuditEntry{Actor: "cli:root", Action: "user.purge"})
	require.NoError(t, err)
	require.Empty(t, u.Email)
	require.Empty(t, u.DisplayName)
	ids, err := s.IdentitiesOf(ctx, u.ID)
	require.NoError(t, err)
	require.Empty(t, ids[0].Email)
	require.Equal(t, "alice", u.Username, "the username stays for the audit history")
}

func TestAuditActorsWithoutUser(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	mkUser(t, s, "alice", authz.RoleAdmin)
	for i, actor := range []string{"Alice", "bob", "bob", "api", "git", "mcp:claude", "cli:root", "carol"} {
		require.NoError(t, s.RecordAudit(ctx, store.AuditEntry{At: t0.Add(time.Duration(i) * time.Minute), Actor: actor,
			Action: "x"}))
	}
	got, err := s.AuditActorsWithoutUser(ctx, nil)
	require.NoError(t, err)
	require.Len(t, got, 2)
	require.Equal(t, "carol", got[0].Name)
	require.Equal(t, "bob", got[1].Name)
	require.Equal(t, 2, got[1].Rows)

	// Actors central writes for no person, and the names passed (the
	// maintenance tokens of server.yaml, whose bare names were the actor
	// before 0.11), are left out too.
	for _, actor := range []string{"agent:web01", store.RemediationAuditActor, "status-page", "uptight-web", "poll",
		"Jenkins", "dave"} {
		require.NoError(t, s.RecordAudit(ctx, store.AuditEntry{At: t0.Add(time.Hour), Actor: actor, Action: "x"}))
	}
	got, err = s.AuditActorsWithoutUser(ctx, []string{"jenkins"})
	require.NoError(t, err)
	var names []string
	for _, a := range got {
		names = append(names, a.Name)
	}
	require.ElementsMatch(t, []string{"dave", "carol", "bob"}, names)
}

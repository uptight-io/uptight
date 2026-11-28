package store_test

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/authz"
	"uptight.io/uptight/internal/store"
)

// dbNow is the database clock.
func dbNow(t *testing.T, s *store.Store) time.Time {
	t.Helper()
	var now time.Time
	require.NoError(t, s.Pool().QueryRow(context.Background(), `SELECT now()`).Scan(&now))
	return now
}

func TestSessionLifecycle(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	u := mkUser(t, s, "alice", authz.RoleEditor)
	sess := mkSession(t, s, u.ID, "tok")
	now := dbNow(t, s)
	require.Equal(t, 8*3600, sess.IdleSeconds)
	require.WithinDuration(t, now.Add(24*time.Hour), sess.ExpiresAt, 5*time.Second)
	require.True(t, sess.AuthAt.Equal(sess.CreatedAt))
	require.False(t, sess.Device)

	got, gotUser, err := s.SessionByToken(ctx, tokenHash("tok"), false)
	require.NoError(t, err)
	require.Equal(t, sess.ID, got.ID)
	require.Equal(t, "alice", gotUser.Username)
	require.Equal(t, authz.RoleEditor, gotUser.Role)
	_, _, err = s.SessionByToken(ctx, tokenHash("nope"), false)
	require.ErrorIs(t, err, store.ErrSessionNotFound)

	// Rotation: the old token stops working, the new one works, and a
	// step-up moves auth_at.
	exec(t, s, `UPDATE sessions SET auth_at = now() - interval '1 hour' WHERE id = $1`, sess.ID)
	rot, err := s.RotateSession(ctx, sess.ID, tokenHash("tok2"), true)
	require.NoError(t, err)
	require.WithinDuration(t, dbNow(t, s), rot.AuthAt, 5*time.Second)
	require.True(t, rot.ExpiresAt.Equal(sess.ExpiresAt), "rotation keeps the absolute expiry")
	_, _, err = s.SessionByToken(ctx, tokenHash("tok"), false)
	require.ErrorIs(t, err, store.ErrSessionNotFound)
	_, _, err = s.SessionByToken(ctx, tokenHash("tok2"), false)
	require.NoError(t, err)
	rot2, err := s.RotateSession(ctx, sess.ID, tokenHash("tok3"), false)
	require.NoError(t, err)
	require.True(t, rot2.AuthAt.Equal(rot.AuthAt))

	// A user revokes only their own sessions.
	other := mkUser(t, s, "bob", authz.RoleViewer)
	_, err = s.DeleteSession(ctx, other.ID, sess.ID)
	require.ErrorIs(t, err, store.ErrSessionNotFound)
	mkSession(t, s, u.ID, "second")
	list, err := s.SessionsOf(ctx, u.ID)
	require.NoError(t, err)
	require.Len(t, list, 2)
	_, err = s.DeleteSession(ctx, u.ID, sess.ID)
	require.NoError(t, err)
	gone, err := s.DeleteSessionByToken(ctx, tokenHash("second"))
	require.NoError(t, err)
	require.Equal(t, u.ID, gone.UserID)
	_, err = s.DeleteSessionByToken(ctx, tokenHash("second"))
	require.ErrorIs(t, err, store.ErrSessionNotFound)

	for i := range 3 {
		mkSession(t, s, u.ID, fmt.Sprintf("e%d", i))
	}
	keep := mkSession(t, s, u.ID, "keep")
	n, err := s.DeleteUserSessions(ctx, u.ID, keep.ID)
	require.NoError(t, err)
	require.EqualValues(t, 3, n)
	n, err = s.DeleteUserSessions(ctx, u.ID, 0)
	require.NoError(t, err)
	require.EqualValues(t, 1, n)

	_, err = s.CreateSession(ctx, store.NewSession{TokenHash: tokenHash("x"), UserID: 999999, Method: "password",
		Idle: time.Hour, Absolute: time.Hour})
	require.ErrorIs(t, err, store.ErrUserNotFound)
	_, err = s.CreateSession(ctx, store.NewSession{TokenHash: tokenHash("x"), UserID: u.ID, Method: "password"})
	require.Error(t, err)
}

// Expiry is computed with the database clock, idle and absolute alike;
// an expired session is deleted when it is seen.
func TestSessionExpiry(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	u := mkUser(t, s, "alice", authz.RoleEditor)

	idle := mkSession(t, s, u.ID, "idle")
	exec(t, s, `UPDATE sessions SET last_seen_at = now() - interval '8 hours 1 second' WHERE id = $1`, idle.ID)
	_, _, err := s.SessionByToken(ctx, tokenHash("idle"), false)
	require.ErrorIs(t, err, store.ErrSessionExpired)
	_, _, err = s.SessionByToken(ctx, tokenHash("idle"), false)
	require.ErrorIs(t, err, store.ErrSessionNotFound, "the expired row was deleted")

	abs := mkSession(t, s, u.ID, "abs")
	exec(t, s, `UPDATE sessions SET expires_at = now() - interval '1 second' WHERE id = $1`, abs.ID)
	_, _, err = s.SessionByToken(ctx, tokenHash("abs"), false)
	require.ErrorIs(t, err, store.ErrSessionExpired)

	// Just inside the idle limit is live.
	live := mkSession(t, s, u.ID, "live")
	exec(t, s, `UPDATE sessions SET last_seen_at = now() - interval '7 hours 59 minutes' WHERE id = $1`, live.ID)
	_, _, err = s.SessionByToken(ctx, tokenHash("live"), false)
	require.NoError(t, err)
	_, err = s.RotateSession(ctx, abs.ID, tokenHash("z"), false)
	require.ErrorIs(t, err, store.ErrSessionNotFound)
}

// A background poll does not count as activity, so a forgotten tab still
// times out; a foreground request moves last_seen_at at most once a minute.
func TestSessionBackgroundActivity(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	u := mkUser(t, s, "alice", authz.RoleEditor)
	sess := mkSession(t, s, u.ID, "tok")
	lastSeen := func() time.Time {
		t.Helper()
		var at time.Time
		require.NoError(t, s.Pool().QueryRow(ctx, `SELECT last_seen_at FROM sessions WHERE id = $1`, sess.ID).Scan(&at))
		return at
	}
	exec(t, s, `UPDATE sessions SET last_seen_at = now() - interval '2 hours' WHERE id = $1`, sess.ID)
	before := lastSeen()
	for range 3 {
		_, _, err := s.SessionByToken(ctx, tokenHash("tok"), true)
		require.NoError(t, err)
	}
	require.True(t, before.Equal(lastSeen()), "background polls never extend the idle timer")

	// Background polls alone let the session idle out.
	exec(t, s, `UPDATE sessions SET last_seen_at = now() - interval '8 hours 1 second' WHERE id = $1`, sess.ID)
	_, _, err := s.SessionByToken(ctx, tokenHash("tok"), true)
	require.ErrorIs(t, err, store.ErrSessionExpired)

	sess = mkSession(t, s, u.ID, "tok2")
	exec(t, s, `UPDATE sessions SET last_seen_at = now() - interval '2 hours' WHERE id = $1`, sess.ID)
	got, _, err := s.SessionByToken(ctx, tokenHash("tok2"), false)
	require.NoError(t, err)
	now := dbNow(t, s)
	require.WithinDuration(t, now, got.LastSeenAt, 5*time.Second)
	require.WithinDuration(t, now, lastSeen(), 5*time.Second)
	usr, err := s.UserByID(ctx, u.ID)
	require.NoError(t, err)
	require.NotNil(t, usr.LastSeenAt)
	require.WithinDuration(t, now, *usr.LastSeenAt, 5*time.Second)

	// Within the minute the row is not written again.
	exec(t, s, `UPDATE sessions SET last_seen_at = now() - interval '30 seconds' WHERE id = $1`, sess.ID)
	before = lastSeen()
	_, _, err = s.SessionByToken(ctx, tokenHash("tok2"), false)
	require.NoError(t, err)
	require.True(t, before.Equal(lastSeen()))
}

func TestDeviceSession(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	u := mkUser(t, s, "noc", authz.RoleViewer)
	sess, err := s.CreateSession(ctx, store.NewSession{TokenHash: tokenHash("dev"), UserID: u.ID, Method: "password+totp",
		Device: true, Idle: 14 * 24 * time.Hour, Absolute: 30 * 24 * time.Hour, IP: "10.0.0.9", UserAgent: "Firefox"})
	require.NoError(t, err)
	require.True(t, sess.Device)
	require.Equal(t, 14*24*3600, sess.IdleSeconds)
	require.WithinDuration(t, dbNow(t, s).Add(30*24*time.Hour), sess.ExpiresAt, 5*time.Second)
	require.Equal(t, "10.0.0.9", sess.IP)
	require.Equal(t, "Firefox", sess.UserAgent)

	// Ten days without a request is still inside a device session's idle limit.
	exec(t, s, `UPDATE sessions SET last_seen_at = now() - interval '10 days' WHERE id = $1`, sess.ID)
	_, _, err = s.SessionByToken(ctx, tokenHash("dev"), false)
	require.NoError(t, err)
	exec(t, s, `UPDATE sessions SET last_seen_at = now() - interval '15 days' WHERE id = $1`, sess.ID)
	_, _, err = s.SessionByToken(ctx, tokenHash("dev"), false)
	require.ErrorIs(t, err, store.ErrSessionExpired)
}

func TestSessionCap(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	u := mkUser(t, s, "alice", authz.RoleViewer)
	for i := range 4 {
		_, err := s.CreateSession(ctx, store.NewSession{TokenHash: tokenHash(fmt.Sprint(i)), UserID: u.ID,
			Method: "password", Idle: time.Hour, Absolute: time.Hour, MaxPerUser: 3})
		require.NoError(t, err)
	}
	list, err := s.SessionsOf(ctx, u.ID)
	require.NoError(t, err)
	require.Len(t, list, 3)
	_, _, err = s.SessionByToken(ctx, tokenHash("0"), false)
	require.ErrorIs(t, err, store.ErrSessionNotFound, "the oldest was evicted")
	_, _, err = s.SessionByToken(ctx, tokenHash("3"), false)
	require.NoError(t, err)
}

func TestIdPSessions(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	u := mkUser(t, s, "alice", authz.RoleViewer)
	mk := func(tok, sid, sub string, refresh []byte) store.Session {
		sess, err := s.CreateSession(ctx, store.NewSession{TokenHash: tokenHash(tok), UserID: u.ID, Method: "oidc:kc",
			Idle: time.Hour, Absolute: time.Hour, Provider: "kc", IdPSID: sid, IdPSubject: sub,
			IDTokenEnc: []byte("idt"), RefreshTokenEnc: refresh})
		require.NoError(t, err)
		return sess
	}
	a := mk("a", "sid-1", "sub-1", []byte("rt"))
	require.NotNil(t, a.RevalidatedAt)
	mk("b", "sid-2", "sub-1", nil)
	mk("c", "", "sub-2", nil)

	got, err := s.DeleteIdPSessions(ctx, "kc", "sid-1", "ignored")
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, a.ID, got[0].ID)
	got, err = s.DeleteIdPSessions(ctx, "other", "", "sub-2")
	require.NoError(t, err)
	require.Empty(t, got)
	got, err = s.DeleteIdPSessions(ctx, "kc", "", "sub-2")
	require.NoError(t, err)
	require.Len(t, got, 1)
	got, err = s.DeleteIdPSessions(ctx, "kc", "", "")
	require.NoError(t, err)
	require.Empty(t, got, "an empty logout token deletes nothing")

	// Revalidation: one of many concurrent requests claims the refresh.
	d := mk("d", "sid-4", "sub-4", []byte("rt"))
	_, ok, err := s.ClaimSessionRevalidation(ctx, d.ID, time.Hour)
	require.NoError(t, err)
	require.False(t, ok, "revalidated at creation")
	exec(t, s, `UPDATE sessions SET revalidated_at = now() - interval '2 hours' WHERE id = $1`, d.ID)
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			sess, ok, err := s.ClaimSessionRevalidation(ctx, d.ID, time.Hour)
			assert.NoError(t, err)
			if ok {
				assert.Equal(t, []byte("rt"), sess.RefreshTokenEnc)
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	require.EqualValues(t, 1, wins.Load())
	require.NoError(t, s.SetSessionIdPTokens(ctx, d.ID, nil, []byte("rt2")))
	sess, _, err := s.SessionByToken(ctx, tokenHash("d"), false)
	require.NoError(t, err)
	require.Equal(t, []byte("idt"), sess.IDTokenEnc)
	require.Equal(t, []byte("rt2"), sess.RefreshTokenEnc)
	require.ErrorIs(t, s.SetSessionIdPTokens(ctx, 999999, nil, nil), store.ErrSessionNotFound)
}

func TestPurgeAuth(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	u := mkUser(t, s, "alice", authz.RoleViewer)
	live := mkSession(t, s, u.ID, "live")
	idle := mkSession(t, s, u.ID, "idle")
	abs := mkSession(t, s, u.ID, "abs")
	exec(t, s, `UPDATE sessions SET last_seen_at = now() - interval '9 hours' WHERE id = $1`, idle.ID)
	exec(t, s, `UPDATE sessions SET expires_at = now() - interval '1 second' WHERE id = $1`, abs.ID)
	_, err := s.CreatePending(ctx, store.Pending{TokenHash: tokenHash("p-live"), Kind: store.PendingOIDC}, time.Minute)
	require.NoError(t, err)
	_, err = s.CreatePending(ctx, store.Pending{TokenHash: tokenHash("p-old"), Kind: store.PendingOIDC}, time.Minute)
	require.NoError(t, err)
	exec(t, s, `UPDATE auth_pending SET expires_at = now() - interval '1 second' WHERE token_hash = $1`, tokenHash("p-old"))
	for _, c := range []string{"l-live", "l-used", "l-old"} {
		_, err := s.CreateAuthLink(ctx, store.AuthLink{TokenHash: tokenHash(c), UserID: u.ID, Purpose: map[string]string{
			"l-live": store.LinkSetup, "l-used": store.LinkReset, "l-old": store.LinkBreakGlass}[c], CreatedBy: "x"}, time.Hour, nil)
		require.NoError(t, err)
	}
	_, _, err = s.UseAuthLink(ctx, tokenHash("l-used"))
	require.NoError(t, err)
	exec(t, s, `UPDATE auth_links SET expires_at = now() - interval '1 second' WHERE token_hash = $1`, tokenHash("l-old"))
	tok := func(name string) store.APIToken {
		k, err := s.CreateAPIToken(ctx, store.NewAPIToken{Name: name, Kind: store.TokenKindAPI, TokenHash: tokenHash(name),
			Prefix: "upt_api_", OwnerID: u.ID, Role: authz.RoleViewer, CreatedBy: "x", Lifetime: time.Hour}, nil)
		require.NoError(t, err)
		return k
	}
	oldRevoked, recentRevoked, oldExpired, current := tok("a"), tok("b"), tok("c"), tok("d")
	exec(t, s, `UPDATE api_tokens SET revoked_at = now() - interval '91 days', revoked_by = 'x' WHERE id = $1`, oldRevoked.ID)
	exec(t, s, `UPDATE api_tokens SET revoked_at = now() - interval '89 days', revoked_by = 'x' WHERE id = $1`, recentRevoked.ID)
	exec(t, s, `UPDATE api_tokens SET expires_at = now() - interval '91 days' WHERE id = $1`, oldExpired.ID)

	// Maintain runs the sweep.
	require.NoError(t, s.Maintain(ctx, time.Now(), store.Retention{Raw: 720 * time.Hour, Hourly: 9600 * time.Hour}))
	list, err := s.SessionsOf(ctx, u.ID)
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.Equal(t, live.ID, list[0].ID)
	var n int
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT count(*) FROM sessions`).Scan(&n))
	require.Equal(t, 1, n)
	_, err = s.TakePending(ctx, tokenHash("p-live"), store.PendingOIDC)
	require.NoError(t, err)
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT count(*) FROM auth_pending`).Scan(&n))
	require.Zero(t, n)
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT count(*) FROM auth_links`).Scan(&n))
	require.Equal(t, 1, n)
	all, err := s.ListAPITokens(ctx, store.APITokenFilter{All: true})
	require.NoError(t, err)
	var ids []int64
	for _, k := range all {
		ids = append(ids, k.ID)
	}
	require.ElementsMatch(t, []int64{recentRevoked.ID, current.ID}, ids)

	p, err := s.PurgeAuth(ctx)
	require.NoError(t, err)
	require.Equal(t, store.AuthPurged{}, p, "a second sweep finds nothing")
}

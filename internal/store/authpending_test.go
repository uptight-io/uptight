package store_test

import (
	"context"
	"encoding/json"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/authz"
	"uptight.io/uptight/internal/store"
)

func TestPendingRoundTrip(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	p := store.Pending{TokenHash: tokenHash("state"), Kind: store.PendingOIDC, Provider: "kc",
		BindingHash: tokenHash("binding"), Nonce: "n", PKCEVerifier: "v", ReturnTo: "/incidents", Device: true}
	created, err := s.CreatePending(ctx, p, 10*time.Minute)
	require.NoError(t, err)
	require.WithinDuration(t, dbNow(t, s).Add(10*time.Minute), created.ExpiresAt, 5*time.Second)
	_, err = s.CreatePending(ctx, p, time.Minute)
	require.ErrorIs(t, err, store.ErrPendingExists)

	// The kind is part of the key: an oidc state is not an mfa cookie.
	_, err = s.TakePending(ctx, tokenHash("state"), store.PendingMFA)
	require.ErrorIs(t, err, store.ErrPendingNotFound)
	got, err := s.TakePending(ctx, tokenHash("state"), store.PendingOIDC)
	require.NoError(t, err)
	require.Equal(t, "kc", got.Provider)
	require.Equal(t, tokenHash("binding"), got.BindingHash)
	require.Equal(t, "n", got.Nonce)
	require.Equal(t, "v", got.PKCEVerifier)
	require.Equal(t, "/incidents", got.ReturnTo)
	require.True(t, got.Device)
	require.Zero(t, got.UserID)
	_, err = s.TakePending(ctx, tokenHash("state"), store.PendingOIDC)
	require.ErrorIs(t, err, store.ErrPendingNotFound, "single use")

	// Expired rows are never taken.
	_, err = s.CreatePending(ctx, store.Pending{TokenHash: tokenHash("old"), Kind: store.PendingOIDC}, time.Minute)
	require.NoError(t, err)
	exec(t, s, `UPDATE auth_pending SET expires_at = now() - interval '1 second' WHERE token_hash = $1`, tokenHash("old"))
	_, err = s.TakePending(ctx, tokenHash("old"), store.PendingOIDC)
	require.ErrorIs(t, err, store.ErrPendingNotFound)
}

// Twenty callbacks race to take one state: exactly one gets it.
func TestTakePendingConcurrent(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	_, err := s.CreatePending(ctx, store.Pending{TokenHash: tokenHash("state"), Kind: store.PendingOIDC}, time.Minute)
	require.NoError(t, err)
	var wins, misses atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 20 {
		wg.Go(func() {
			<-start
			_, err := s.TakePending(ctx, tokenHash("state"), store.PendingOIDC)
			if err == nil {
				wins.Add(1)
				return
			}
			assert.ErrorIs(t, err, store.ErrPendingNotFound)
			misses.Add(1)
		})
	}
	close(start)
	wg.Wait()
	require.EqualValues(t, 1, wins.Load())
	require.EqualValues(t, 19, misses.Load())
}

func TestAttemptPending(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	u := mkUser(t, s, "alice", authz.RoleAdmin)
	_, err := s.CreatePending(ctx, store.Pending{TokenHash: tokenHash("mfa"), Kind: store.PendingMFA, UserID: u.ID}, 5*time.Minute)
	require.NoError(t, err)
	for i := 1; i <= 5; i++ {
		p, err := s.AttemptPending(ctx, tokenHash("mfa"), store.PendingMFA, 5)
		require.NoError(t, err)
		require.Equal(t, i, p.Attempts)
		require.Equal(t, u.ID, p.UserID)
	}
	_, err = s.AttemptPending(ctx, tokenHash("mfa"), store.PendingMFA, 5)
	require.ErrorIs(t, err, store.ErrPendingNotFound, "out of attempts")

	// The fifth attempt, when correct, can still take the row once.
	p, err := s.TakePending(ctx, tokenHash("mfa"), store.PendingMFA)
	require.NoError(t, err)
	require.Equal(t, 5, p.Attempts)
}

func TestPendingCapAndJTI(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	exec(t, s, `INSERT INTO auth_pending (token_hash, kind, expires_at)
		SELECT sha256(i::text::bytea), 'oidc', now() + interval '1 minute' FROM generate_series(1, $1) i`,
		store.MaxPendingRows)
	_, err := s.CreatePending(ctx, store.Pending{TokenHash: tokenHash("one more"), Kind: store.PendingOIDC}, time.Minute)
	require.ErrorIs(t, err, store.ErrTooManyPending)
	// Expired rows do not count.
	exec(t, s, `UPDATE auth_pending SET expires_at = now() - interval '1 second' WHERE token_hash = sha256('1'::bytea)`)
	_, err = s.CreatePending(ctx, store.Pending{TokenHash: tokenHash("one more"), Kind: store.PendingOIDC}, time.Minute)
	require.NoError(t, err)

	fresh, err := s.RecordJTI(ctx, tokenHash("jti-1"), time.Hour)
	require.NoError(t, err)
	require.True(t, fresh)
	fresh, err = s.RecordJTI(ctx, tokenHash("jti-1"), time.Hour)
	require.NoError(t, err)
	require.False(t, fresh, "a replayed logout token")
}

// The passkey kinds keep their ceremony data, and passkey_login rows have
// their own cap: a flood of passkey starts never blocks the other flows.
func TestPasskeyPending(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	u := mkUser(t, s, "alice", authz.RoleViewer)
	data := json.RawMessage(`{"webauthn": {"challenge": "abc", "user_id": null}, "session_id": 42}`)
	for _, kind := range []string{store.PendingPasskeyLogin, store.PendingPasskeyRegister, store.PendingPasskeyReauth} {
		created, err := s.CreatePending(ctx, store.Pending{TokenHash: tokenHash(kind), Kind: kind, UserID: u.ID,
			Device: true, Data: data}, 5*time.Minute)
		require.NoError(t, err, kind)
		require.JSONEq(t, string(data), string(created.Data))
		got, err := s.TakePending(ctx, tokenHash(kind), kind)
		require.NoError(t, err)
		require.JSONEq(t, string(data), string(got.Data))
		require.Equal(t, u.ID, got.UserID)
		require.True(t, got.Device)
	}
	created, err := s.CreatePending(ctx, store.Pending{TokenHash: tokenHash("plain"), Kind: store.PendingMFA, UserID: u.ID}, time.Minute)
	require.NoError(t, err)
	require.Nil(t, created.Data, "no data is NULL")

	exec(t, s, `INSERT INTO auth_pending (token_hash, kind, expires_at)
		SELECT sha256(('pk' || i)::bytea), 'passkey_login', now() + interval '1 minute' FROM generate_series(1, $1) i`,
		store.MaxPasskeyLoginPending)
	_, err = s.CreatePending(ctx, store.Pending{TokenHash: tokenHash("one more"), Kind: store.PendingPasskeyLogin}, time.Minute)
	require.ErrorIs(t, err, store.ErrTooManyPending)
	for _, kind := range []string{store.PendingMFA, store.PendingPasskeyRegister, store.PendingOIDC} {
		_, err = s.CreatePending(ctx, store.Pending{TokenHash: tokenHash("other " + kind), Kind: kind, UserID: u.ID}, time.Minute)
		require.NoError(t, err, "%s rows are not capped by passkey starts", kind)
	}
	// Expired rows do not count, and the sweep removes them.
	exec(t, s, `UPDATE auth_pending SET expires_at = now() - interval '1 second' WHERE token_hash = sha256('pk1'::bytea)`)
	_, err = s.CreatePending(ctx, store.Pending{TokenHash: tokenHash("one more"), Kind: store.PendingPasskeyLogin}, time.Minute)
	require.NoError(t, err)
	purged, err := s.PurgeAuth(ctx)
	require.NoError(t, err)
	require.EqualValues(t, 1, purged.Pending)
}

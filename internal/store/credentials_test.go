package store_test

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/authz"
	"uptight.io/uptight/internal/store"
)

func TestPassword(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	u := mkUser(t, s, "alice", authz.RoleViewer)
	_, err := s.PasswordOf(ctx, u.ID)
	require.ErrorIs(t, err, store.ErrNoCredential)

	n, err := s.SetPassword(ctx, u.ID, "$argon2id$v=19$m=65536,t=2,p=1$a$b", 0, nil)
	require.NoError(t, err)
	require.Zero(t, n)
	p, err := s.PasswordOf(ctx, u.ID)
	require.NoError(t, err)
	require.Equal(t, "$argon2id$v=19$m=65536,t=2,p=1$a$b", p.Hash)

	// A change deletes the user's other sessions and keeps the current one.
	cur := mkSession(t, s, u.ID, "cur")
	mkSession(t, s, u.ID, "other1")
	mkSession(t, s, u.ID, "other2")
	other := mkUser(t, s, "bob", authz.RoleViewer)
	mkSession(t, s, other.ID, "bobs")
	n, err = s.SetPassword(ctx, u.ID, "h2", cur.ID, &store.AuditEntry{Actor: "alice", Action: "auth.password_changed"})
	require.NoError(t, err)
	require.EqualValues(t, 2, n)
	_, _, err = s.SessionByToken(ctx, tokenHash("cur"), false)
	require.NoError(t, err)
	_, _, err = s.SessionByToken(ctx, tokenHash("other1"), false)
	require.ErrorIs(t, err, store.ErrSessionNotFound)
	_, _, err = s.SessionByToken(ctx, tokenHash("bobs"), false)
	require.NoError(t, err)
	require.Equal(t, map[string]any{"sessions_revoked": float64(2)}, detailOf(t, auditOf(t, s, "auth.password_changed")[0]))

	// A rehash only replaces the hash it was computed from.
	ok, err := s.RehashPassword(ctx, u.ID, "stale", "h3")
	require.NoError(t, err)
	require.False(t, ok)
	ok, err = s.RehashPassword(ctx, u.ID, "h2", "h3")
	require.NoError(t, err)
	require.True(t, ok)
	p, _ = s.PasswordOf(ctx, u.ID)
	require.Equal(t, "h3", p.Hash)

	require.NoError(t, s.DeletePassword(ctx, u.ID, nil))
	require.ErrorIs(t, s.DeletePassword(ctx, u.ID, nil), store.ErrNoCredential)
}

func TestTOTP(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	u := mkUser(t, s, "alice", authz.RoleAdmin)
	_, err := s.TOTPOf(ctx, u.ID)
	require.ErrorIs(t, err, store.ErrNoCredential)

	require.NoError(t, s.BeginTOTP(ctx, u.ID, []byte("seed1")))
	require.NoError(t, s.BeginTOTP(ctx, u.ID, []byte("seed2")), "an unconfirmed enrolment can restart")
	tp, err := s.TOTPOf(ctx, u.ID)
	require.NoError(t, err)
	require.False(t, tp.Confirmed())
	require.Equal(t, []byte("seed2"), tp.SecretEnc)
	ok, err := s.UseTOTPStep(ctx, u.ID, 100)
	require.NoError(t, err)
	require.False(t, ok, "an unconfirmed seed is no second factor")

	cur := mkSession(t, s, u.ID, "cur")
	mkSession(t, s, u.ID, "old")
	codes := [][]byte{tokenHash("r1"), tokenHash("r2")}
	require.NoError(t, s.ConfirmTOTP(ctx, u.ID, 100, codes, cur.ID, &store.AuditEntry{Actor: "alice", Action: "auth.totp_enrolled"}))
	require.ErrorIs(t, s.ConfirmTOTP(ctx, u.ID, 101, nil, 0, nil), store.ErrNoCredential)
	_, _, err = s.SessionByToken(ctx, tokenHash("old"), false)
	require.ErrorIs(t, err, store.ErrSessionNotFound)
	require.ErrorIs(t, s.BeginTOTP(ctx, u.ID, []byte("seed3")), store.ErrTOTPConfirmed)
	tp, _ = s.TOTPOf(ctx, u.ID)
	require.True(t, tp.Confirmed())
	require.EqualValues(t, 100, tp.LastStep)

	// A step is accepted once; an older step never.
	ok, err = s.UseTOTPStep(ctx, u.ID, 100)
	require.NoError(t, err)
	require.False(t, ok)
	ok, err = s.UseTOTPStep(ctx, u.ID, 101)
	require.NoError(t, err)
	require.True(t, ok)
	ok, err = s.UseTOTPStep(ctx, u.ID, 99)
	require.NoError(t, err)
	require.False(t, ok)

	// Of concurrent uses of one code, one wins.
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			ok, err := s.UseTOTPStep(ctx, u.ID, 102)
			assert.NoError(t, err)
			if ok {
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	require.EqualValues(t, 1, wins.Load())

	// Recovery codes work once each, even concurrently.
	left, err := s.RecoveryCodesLeft(ctx, u.ID)
	require.NoError(t, err)
	require.Equal(t, 2, left)
	wins.Store(0)
	for range 10 {
		wg.Go(func() {
			ok, err := s.UseRecoveryCode(ctx, u.ID, tokenHash("r1"))
			assert.NoError(t, err)
			if ok {
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	require.EqualValues(t, 1, wins.Load())
	ok, err = s.UseRecoveryCode(ctx, u.ID, tokenHash("nope"))
	require.NoError(t, err)
	require.False(t, ok)
	left, _ = s.RecoveryCodesLeft(ctx, u.ID)
	require.Equal(t, 1, left)

	// A new set replaces the old codes.
	require.NoError(t, s.SetRecoveryCodes(ctx, u.ID, [][]byte{tokenHash("r3")}))
	ok, _ = s.UseRecoveryCode(ctx, u.ID, tokenHash("r2"))
	require.False(t, ok)
	left, _ = s.RecoveryCodesLeft(ctx, u.ID)
	require.Equal(t, 1, left)

	// totp-reset removes the seed and the codes.
	require.NoError(t, s.DeleteTOTP(ctx, u.ID, &store.AuditEntry{Actor: "cli:root", Action: "auth.totp_removed"}))
	_, err = s.TOTPOf(ctx, u.ID)
	require.ErrorIs(t, err, store.ErrNoCredential)
	left, _ = s.RecoveryCodesLeft(ctx, u.ID)
	require.Zero(t, left)
	require.ErrorIs(t, s.DeleteTOTP(ctx, u.ID, nil), store.ErrNoCredential)
}

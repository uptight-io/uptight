package store_test

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/authz"
	"uptight.io/uptight/internal/store"
)

func TestAuthLinks(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	mkUser(t, s, "root", authz.RoleAdmin)
	u := mkUser(t, s, "alice", authz.RoleEditor)
	l, err := s.CreateAuthLink(ctx, store.AuthLink{TokenHash: tokenHash("one"), UserID: u.ID, Purpose: store.LinkSetup,
		CreatedBy: "cli:root"}, 24*time.Hour, &store.AuditEntry{Actor: "cli:root", Auth: "cli", Action: "auth.setup_link_created"})
	require.NoError(t, err)
	require.WithinDuration(t, dbNow(t, s).Add(24*time.Hour), l.ExpiresAt, 5*time.Second)
	rows := auditOf(t, s, "auth.setup_link_created")
	require.Len(t, rows, 1)
	require.Equal(t, "alice", rows[0].Target)

	peek, pu, err := s.PeekAuthLink(ctx, tokenHash("one"))
	require.NoError(t, err)
	require.Equal(t, store.LinkSetup, peek.Purpose)
	require.Equal(t, "alice", pu.Username)

	// A new link of the same purpose replaces the old one; other purposes stay.
	_, err = s.CreateAuthLink(ctx, store.AuthLink{TokenHash: tokenHash("bg"), UserID: u.ID, Purpose: store.LinkBreakGlass,
		CreatedBy: "cli:root"}, 15*time.Minute, nil)
	require.NoError(t, err)
	_, err = s.CreateAuthLink(ctx, store.AuthLink{TokenHash: tokenHash("two"), UserID: u.ID, Purpose: store.LinkSetup,
		CreatedBy: "cli:root"}, 24*time.Hour, nil)
	require.NoError(t, err)
	_, _, err = s.UseAuthLink(ctx, tokenHash("one"))
	require.ErrorIs(t, err, store.ErrLinkNotFound)
	_, _, err = s.PeekAuthLink(ctx, tokenHash("bg"))
	require.NoError(t, err)

	// Concurrent uses: one wins.
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			l, lu, err := s.UseAuthLink(ctx, tokenHash("two"))
			if err == nil {
				assert.NotNil(t, l.UsedAt)
				assert.Equal(t, u.ID, lu.ID)
				wins.Add(1)
				return
			}
			assert.ErrorIs(t, err, store.ErrLinkNotFound)
		})
	}
	wg.Wait()
	require.EqualValues(t, 1, wins.Load())
	_, _, err = s.PeekAuthLink(ctx, tokenHash("two"))
	require.ErrorIs(t, err, store.ErrLinkNotFound)

	// Expired links are refused.
	exec(t, s, `UPDATE auth_links SET expires_at = now() - interval '1 second' WHERE token_hash = $1`, tokenHash("bg"))
	_, _, err = s.UseAuthLink(ctx, tokenHash("bg"))
	require.ErrorIs(t, err, store.ErrLinkNotFound)

	// A disabled user gets no link, and a link made before stays unused.
	_, err = s.CreateAuthLink(ctx, store.AuthLink{TokenHash: tokenHash("three"), UserID: u.ID, Purpose: store.LinkReset,
		CreatedBy: "root"}, time.Hour, nil)
	require.NoError(t, err)
	exec(t, s, `UPDATE users SET status = 'disabled', disabled_at = now() WHERE id = $1`, u.ID)
	_, _, err = s.UseAuthLink(ctx, tokenHash("three"))
	require.ErrorIs(t, err, store.ErrUserDisabled)
	_, _, err = s.PeekAuthLink(ctx, tokenHash("three"))
	require.NoError(t, err, "the refused use did not spend the link")
	_, err = s.CreateAuthLink(ctx, store.AuthLink{TokenHash: tokenHash("four"), UserID: u.ID, Purpose: store.LinkReset,
		CreatedBy: "root"}, time.Hour, nil)
	require.ErrorIs(t, err, store.ErrUserDisabled)
}

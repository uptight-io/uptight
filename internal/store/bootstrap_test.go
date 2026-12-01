package store_test

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/authz"
	"uptight.io/uptight/internal/store"
)

func TestBootstrapAdminCreatesAndReuses(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)

	ok, err := s.HasUsableAdmin(ctx, false)
	require.NoError(t, err)
	require.False(t, ok)

	res, err := s.BootstrapAdmin(ctx, "admin", false, tokenHash("one"), time.Hour, "node-a")
	require.NoError(t, err)
	require.Equal(t, store.BootstrapCreated, res.Status)
	require.Equal(t, "admin", res.User.Username)
	require.Equal(t, authz.RoleAdmin, res.User.Role)
	require.Equal(t, store.OriginNative, res.User.Origin)
	require.Equal(t, store.KindPerson, res.User.Kind)
	require.Equal(t, store.StatusActive, res.User.Status)
	require.Equal(t, store.BootstrapActor, res.User.CreatedBy)
	require.Equal(t, "bootstrap", res.User.CreatedVia)
	require.WithinDuration(t, dbNow(t, s).Add(time.Hour), res.ExpiresAt, 5*time.Second)

	l, u, err := s.PeekAuthLink(ctx, tokenHash("one"))
	require.NoError(t, err)
	require.Equal(t, store.LinkSetup, l.Purpose)
	require.Equal(t, store.BootstrapActor, l.CreatedBy)
	require.Equal(t, res.User.ID, u.ID)

	created := auditOf(t, s, "user.create")
	require.Len(t, created, 1)
	require.Equal(t, store.BootstrapActor, created[0].Actor)
	require.Equal(t, "system", created[0].Auth)
	require.Equal(t, "admin", created[0].Target)
	links := auditOf(t, s, "auth.setup_link_created")
	require.Len(t, links, 1)
	require.Equal(t, store.BootstrapActor, links[0].Actor)
	require.Equal(t, map[string]any{"purpose": "setup", "bootstrap": true, "node": "node-a"}, detailOf(t, links[0]))

	// The admin without a password is not usable, so a new term reuses
	// the user and replaces the link.
	ok, err = s.HasUsableAdmin(ctx, false)
	require.NoError(t, err)
	require.False(t, ok)
	res, err = s.BootstrapAdmin(ctx, "Admin", false, tokenHash("two"), time.Hour, "node-b")
	require.NoError(t, err)
	require.Equal(t, store.BootstrapReused, res.Status)
	require.Equal(t, u.ID, res.User.ID)
	_, _, err = s.PeekAuthLink(ctx, tokenHash("one"))
	require.ErrorIs(t, err, store.ErrLinkNotFound, "the older link is replaced")
	_, _, err = s.PeekAuthLink(ctx, tokenHash("two"))
	require.NoError(t, err)
	require.Len(t, auditOf(t, s, "user.create"), 1)
	require.Len(t, auditOf(t, s, "auth.setup_link_created"), 2)

	// Once the admin has a password, nothing more happens.
	_, err = s.SetPassword(ctx, u.ID, "$argon2id$x", 0, nil)
	require.NoError(t, err)
	ok, err = s.HasUsableAdmin(ctx, false)
	require.NoError(t, err)
	require.True(t, ok)
	res, err = s.BootstrapAdmin(ctx, "admin", false, tokenHash("three"), time.Hour, "node-a")
	require.NoError(t, err)
	require.Equal(t, store.BootstrapSkipped, res.Status)
	_, _, err = s.PeekAuthLink(ctx, tokenHash("three"))
	require.ErrorIs(t, err, store.ErrLinkNotFound)
	_, _, err = s.PeekAuthLink(ctx, tokenHash("two"))
	require.NoError(t, err, "a skip changes nothing")
}

func TestBootstrapAdminSkips(t *testing.T) {
	ctx := context.Background()

	t.Run("an admin with an identity", func(t *testing.T) {
		s := newStore(t)
		root := mkUser(t, s, "root", authz.RoleAdmin)
		_, err := s.AddIdentity(ctx, store.Identity{UserID: root.ID, Provider: "okta", Issuer: "https://idp", Subject: "00u1"}, nil)
		require.NoError(t, err)
		res, err := s.BootstrapAdmin(ctx, "admin", false, tokenHash("x"), time.Hour, "n")
		require.NoError(t, err)
		require.Equal(t, store.BootstrapSkipped, res.Status)
		_, err = s.UserByUsername(ctx, "admin")
		require.ErrorIs(t, err, store.ErrUserNotFound)
	})

	t.Run("a header admin counts only when header users are accepted", func(t *testing.T) {
		s := newStore(t)
		_, _, err := s.EnsureHeaderUser(ctx, "proxy-admin", authz.RoleAdmin, nil)
		require.NoError(t, err)
		ok, err := s.HasUsableAdmin(ctx, true)
		require.NoError(t, err)
		require.True(t, ok)
		res, err := s.BootstrapAdmin(ctx, "admin", true, tokenHash("x"), time.Hour, "n")
		require.NoError(t, err)
		require.Equal(t, store.BootstrapSkipped, res.Status)

		ok, err = s.HasUsableAdmin(ctx, false)
		require.NoError(t, err)
		require.False(t, ok)
		res, err = s.BootstrapAdmin(ctx, "admin", false, tokenHash("y"), time.Hour, "n")
		require.NoError(t, err)
		require.Equal(t, store.BootstrapCreated, res.Status)
	})

	t.Run("inactive, service and non-admin users do not count", func(t *testing.T) {
		s := newStore(t)
		gone := mkUser(t, s, "gone", authz.RoleAdmin)
		_, err := s.SetPassword(ctx, gone.ID, "$argon2id$x", 0, nil)
		require.NoError(t, err)
		mkUser(t, s, "root", authz.RoleAdmin) // the last admin cannot be disabled
		_, err = s.DisableUser(ctx, gone.ID, "test", nil)
		require.NoError(t, err)
		ed := mkUser(t, s, "ed", authz.RoleEditor)
		_, err = s.SetPassword(ctx, ed.ID, "$argon2id$x", 0, nil)
		require.NoError(t, err)
		_, err = s.CreateUser(ctx, store.NewUser{Username: "ci", Kind: store.KindService, Origin: store.OriginNative,
			Role: authz.RoleAdmin, CreatedBy: "test", CreatedVia: "cli"}, nil)
		require.NoError(t, err)
		ok, err := s.HasUsableAdmin(ctx, true)
		require.NoError(t, err)
		require.False(t, ok)
	})
}

func TestBootstrapAdminConflicts(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		mk     func(t *testing.T, s *store.Store)
		reason string
	}{
		"header user": {func(t *testing.T, s *store.Store) {
			_, _, err := s.EnsureHeaderUser(ctx, "admin", authz.RoleAdmin, nil)
			require.NoError(t, err)
		}, "is a header user"},
		"not an admin": {func(t *testing.T, s *store.Store) { mkUser(t, s, "admin", authz.RoleViewer) }, "is not an admin"},
		"disabled": {func(t *testing.T, s *store.Store) {
			u := mkUser(t, s, "admin", authz.RoleViewer)
			_, err := s.DisableUser(ctx, u.ID, "test", nil)
			require.NoError(t, err)
		}, "is disabled"},
		"service": {func(t *testing.T, s *store.Store) {
			_, err := s.CreateUser(ctx, store.NewUser{Username: "admin", Kind: store.KindService, Origin: store.OriginNative,
				Role: authz.RoleAdmin, CreatedBy: "test", CreatedVia: "cli"}, nil)
			require.NoError(t, err)
		}, "is a service account"},
		"has a password but is not usable": {func(t *testing.T, s *store.Store) {
			u := mkUser(t, s, "admin", authz.RoleEditor)
			_, err := s.SetPassword(ctx, u.ID, "$argon2id$x", 0, nil)
			require.NoError(t, err)
		}, "is not an admin"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newStore(t)
			tc.mk(t, s)
			res, err := s.BootstrapAdmin(ctx, "ADMIN", false, tokenHash("x"), time.Hour, "n")
			require.NoError(t, err)
			require.Equal(t, store.BootstrapConflict, res.Status)
			require.Equal(t, tc.reason, res.Reason)
			require.Equal(t, "admin", res.User.Username)
			_, _, err = s.PeekAuthLink(ctx, tokenHash("x"))
			require.ErrorIs(t, err, store.ErrLinkNotFound)
			require.Empty(t, auditOf(t, s, "auth.setup_link_created"))
		})
	}
}

// TestBootstrapAdminConcurrent: two leaders during a failover serialise on
// the advisory lock: one user, and only the last link works.
func TestBootstrapAdminConcurrent(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	const n = 8
	var wg sync.WaitGroup
	results := make([]store.BootstrapResult, n)
	for i := range n {
		wg.Go(func() {
			r, err := s.BootstrapAdmin(ctx, "admin", false, tokenHash(fmt.Sprint("c", i)), time.Hour, "n")
			assert.NoError(t, err)
			results[i] = r
		})
	}
	wg.Wait()
	created := 0
	for _, r := range results {
		if r.Status == store.BootstrapCreated {
			created++
		} else {
			require.Equal(t, store.BootstrapReused, r.Status)
		}
	}
	require.Equal(t, 1, created)
	var links int
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT count(*) FROM auth_links WHERE used_at IS NULL`).Scan(&links))
	require.Equal(t, 1, links)
	var users int
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT count(*) FROM users`).Scan(&users))
	require.Equal(t, 1, users)
}

func TestOtherUsableAdmin(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	a := mkUser(t, s, "a", authz.RoleAdmin)
	_, err := s.SetPassword(ctx, a.ID, "$argon2id$x", 0, nil)
	require.NoError(t, err)
	ok, err := s.OtherUsableAdmin(ctx, false, a.ID)
	require.NoError(t, err)
	require.False(t, ok, "a is the only one")
	b := mkUser(t, s, "b", authz.RoleAdmin)
	ok, err = s.OtherUsableAdmin(ctx, false, b.ID)
	require.NoError(t, err)
	require.True(t, ok)
}

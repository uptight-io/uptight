package store_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/authz"
	"uptight.io/uptight/internal/store"
)

func TestIdentities(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	jit := store.NewUser{Username: "alice", Origin: store.OriginNative, Role: authz.RoleNone, CreatedBy: "oidc:kc",
		CreatedVia: "jit"}
	id := store.Identity{Provider: "kc", Issuer: "https://kc/realms/x", Subject: "s-1", Email: "a@x.io"}
	u, ident, err := s.CreateUserWithIdentity(ctx, jit, id, &store.AuditEntry{Actor: "oidc:kc", Action: "user.create"})
	require.NoError(t, err)
	require.Equal(t, store.RoleSourceDefault, u.RoleSource)
	require.Equal(t, u.ID, ident.UserID)
	require.Equal(t, []string{}, ident.Groups)
	require.NotNil(t, ident.LastLoginAt)
	rows := auditOf(t, s, "user.create")
	require.Len(t, rows, 1)
	require.Equal(t, "s-1", detailOf(t, rows[0])["sub"])

	gotID, gotUser, err := s.IdentityBySubject(ctx, "https://kc/realms/x", "s-1")
	require.NoError(t, err)
	require.Equal(t, ident.ID, gotID.ID)
	require.Equal(t, u.ID, gotUser.ID)
	_, _, err = s.IdentityBySubject(ctx, "https://kc/realms/y", "s-1")
	require.ErrorIs(t, err, store.ErrIdentityNotFound, "keyed on issuer and subject, never on email")

	// A colliding JIT username refuses the login and leaves nothing behind.
	jit.Username = "ALICE"
	_, _, err = s.CreateUserWithIdentity(ctx, jit, store.Identity{Provider: "kc", Issuer: "https://kc/realms/x", Subject: "s-2"}, nil)
	require.ErrorIs(t, err, store.ErrUserExists)
	_, _, err = s.IdentityBySubject(ctx, "https://kc/realms/x", "s-2")
	require.ErrorIs(t, err, store.ErrIdentityNotFound)

	// The same identity twice is refused, and the new user rolled back.
	jit.Username = "bob"
	_, _, err = s.CreateUserWithIdentity(ctx, jit, id, nil)
	require.ErrorIs(t, err, store.ErrIdentityExists)
	_, err = s.UserByUsername(ctx, "bob")
	require.ErrorIs(t, err, store.ErrUserNotFound)

	second, err := s.AddIdentity(ctx, store.Identity{UserID: u.ID, Provider: "okta", Issuer: "https://o", Subject: "9"},
		&store.AuditEntry{Actor: "root", Action: "user.link"})
	require.NoError(t, err)
	require.NoError(t, s.TouchIdentity(ctx, second.ID, "new@x.io", []string{"sre", "ops"}))
	all, err := s.IdentitiesOf(ctx, u.ID)
	require.NoError(t, err)
	require.Len(t, all, 2)
	require.Equal(t, "new@x.io", all[1].Email)
	require.Equal(t, []string{"sre", "ops"}, all[1].Groups)
	require.ErrorIs(t, s.TouchIdentity(ctx, 999999, "", nil), store.ErrIdentityNotFound)

	other := mkUser(t, s, "carol", authz.RoleViewer)
	require.ErrorIs(t, s.DeleteIdentity(ctx, other.ID, second.ID, nil), store.ErrIdentityNotFound)
	require.NoError(t, s.DeleteIdentity(ctx, u.ID, second.ID, &store.AuditEntry{Actor: "root", Action: "user.unlink"}))
	all, err = s.IdentitiesOf(ctx, u.ID)
	require.NoError(t, err)
	require.Len(t, all, 1)
}

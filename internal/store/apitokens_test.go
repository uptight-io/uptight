package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/authz"
	"uptight.io/uptight/internal/store"
)

func newToken(name, kind string, role authz.Role, owner int64) store.NewAPIToken {
	return store.NewAPIToken{Name: name, Kind: kind, TokenHash: tokenHash(name), Prefix: "upt_" + kind + "_" + name[:1],
		OwnerID: owner, Role: role, CreatedBy: "root", Lifetime: 90 * 24 * time.Hour}
}

func TestAPITokenRoleArithmetic(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	mkUser(t, s, "root", authz.RoleAdmin)
	owner := mkUser(t, s, "alice", authz.RoleEditor)
	k, err := s.CreateAPIToken(ctx, newToken("deploy", store.TokenKindAPI, authz.RoleAdmin, owner.ID),
		&store.AuditEntry{Actor: "root", Action: "token.create"})
	require.NoError(t, err)
	require.Equal(t, "alice", k.Owner)
	require.True(t, k.Live())
	require.WithinDuration(t, dbNow(t, s).Add(90*24*time.Hour), k.ExpiresAt, 5*time.Second)
	rows := auditOf(t, s, "token.create")
	require.Len(t, rows, 1)
	require.Equal(t, "token", rows[0].TargetKind)
	require.Equal(t, idString(k.ID), rows[0].Target)
	d := detailOf(t, rows[0])
	require.Equal(t, "admin", d["role"])
	require.Equal(t, "alice", d["owner"])

	// min(token, owner): the owner's role bounds the token.
	a, err := s.APITokenByHash(ctx, tokenHash("deploy"), store.TokenKindAPI, "10.0.0.1")
	require.NoError(t, err)
	require.Equal(t, authz.RoleEditor, a.Role)
	require.Equal(t, owner.ID, a.Owner.ID)
	_, _, err = s.SetUserRole(ctx, owner.ID, authz.RoleViewer, store.RoleSourceManual, "root", nil)
	require.NoError(t, err)
	a, err = s.APITokenByHash(ctx, tokenHash("deploy"), store.TokenKindAPI, "10.0.0.1")
	require.NoError(t, err)
	require.Equal(t, authz.RoleViewer, a.Role)
	_, _, err = s.SetUserRole(ctx, owner.ID, authz.RoleNone, store.RoleSourceManual, "root", nil)
	require.NoError(t, err)
	a, err = s.APITokenByHash(ctx, tokenHash("deploy"), store.TokenKindAPI, "10.0.0.1")
	require.NoError(t, err)
	require.Equal(t, authz.RoleNone, a.Role)
	_, _, err = s.SetUserRole(ctx, owner.ID, authz.RoleAdmin, store.RoleSourceManual, "root", nil)
	require.NoError(t, err)
	low, err := s.CreateAPIToken(ctx, newToken("reader", store.TokenKindMCP, authz.RoleViewer, owner.ID), nil)
	require.NoError(t, err)
	a, err = s.APITokenByHash(ctx, tokenHash("reader"), store.TokenKindMCP, "")
	require.NoError(t, err)
	require.Equal(t, authz.RoleViewer, a.Role, "an admin's viewer token stays viewer")

	// An mcp token opens only /mcp, an api token only /api/.
	_, err = s.APITokenByHash(ctx, tokenHash("reader"), store.TokenKindAPI, "")
	require.ErrorIs(t, err, store.ErrTokenNotFound)
	_, err = s.APITokenByHash(ctx, tokenHash("deploy"), store.TokenKindMCP, "")
	require.ErrorIs(t, err, store.ErrTokenNotFound)
	_, err = s.APITokenByHash(ctx, tokenHash("unknown"), store.TokenKindAPI, "")
	require.ErrorIs(t, err, store.ErrTokenNotFound)

	// role none is not a token role; every token expires.
	_, err = s.CreateAPIToken(ctx, newToken("none", store.TokenKindAPI, authz.RoleNone, owner.ID), nil)
	require.Error(t, err)
	forever := newToken("forever", store.TokenKindAPI, authz.RoleViewer, owner.ID)
	forever.Lifetime = 0
	_, err = s.CreateAPIToken(ctx, forever, nil)
	require.Error(t, err)

	// Expiry uses the database clock.
	exec(t, s, `UPDATE api_tokens SET expires_at = now() - interval '1 second' WHERE id = $1`, low.ID)
	_, err = s.APITokenByHash(ctx, tokenHash("reader"), store.TokenKindMCP, "")
	require.ErrorIs(t, err, store.ErrTokenNotFound)
	exp, err := s.APITokenByID(ctx, low.ID)
	require.NoError(t, err)
	require.True(t, exp.Expired)
	require.False(t, exp.Live())

	// A disabled owner's tokens stop at once.
	svc, err := s.CreateUser(ctx, store.NewUser{Username: "ci", Kind: store.KindService, Origin: store.OriginNative,
		Role: authz.RoleResponder, CreatedBy: "root", CreatedVia: "api"}, nil)
	require.NoError(t, err)
	_, err = s.CreateAPIToken(ctx, newToken("ci-token", store.TokenKindAPI, authz.RoleResponder, svc.ID), nil)
	require.NoError(t, err)
	_, err = s.DisableUser(ctx, svc.ID, "root", nil)
	require.NoError(t, err)
	_, err = s.APITokenByHash(ctx, tokenHash("ci-token"), store.TokenKindAPI, "")
	require.ErrorIs(t, err, store.ErrUserDisabled)
	_, err = s.CreateAPIToken(ctx, newToken("ci-token2", store.TokenKindAPI, authz.RoleResponder, svc.ID), nil)
	require.ErrorIs(t, err, store.ErrUserDisabled)
}

func TestAPITokenLastUse(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	u := mkUser(t, s, "alice", authz.RoleEditor)
	k, err := s.CreateAPIToken(ctx, newToken("deploy", store.TokenKindAPI, authz.RoleViewer, u.ID), nil)
	require.NoError(t, err)
	require.Nil(t, k.LastUsedAt)
	_, err = s.APITokenByHash(ctx, tokenHash("deploy"), store.TokenKindAPI, "10.0.0.1")
	require.NoError(t, err)
	k, err = s.APITokenByID(ctx, k.ID)
	require.NoError(t, err)
	require.NotNil(t, k.LastUsedAt)
	require.Equal(t, "10.0.0.1", k.LastUsedIP)
	first := *k.LastUsedAt

	// Within the minute, from the same address, nothing is written.
	_, err = s.APITokenByHash(ctx, tokenHash("deploy"), store.TokenKindAPI, "10.0.0.1")
	require.NoError(t, err)
	k, _ = s.APITokenByID(ctx, k.ID)
	require.True(t, first.Equal(*k.LastUsedAt))
	// A new address is recorded.
	_, err = s.APITokenByHash(ctx, tokenHash("deploy"), store.TokenKindAPI, "10.0.0.2")
	require.NoError(t, err)
	k, _ = s.APITokenByID(ctx, k.ID)
	require.Equal(t, "10.0.0.2", k.LastUsedIP)
}

func TestAPITokenRevokeAndNames(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	alice := mkUser(t, s, "alice", authz.RoleEditor)
	bob := mkUser(t, s, "bob", authz.RoleEditor)
	k, err := s.CreateAPIToken(ctx, newToken("deploy", store.TokenKindAPI, authz.RoleViewer, alice.ID), nil)
	require.NoError(t, err)
	dup := newToken("deploy", store.TokenKindMCP, authz.RoleViewer, alice.ID)
	dup.TokenHash = tokenHash("other")
	dup.Name = "DEPLOY"
	_, err = s.CreateAPIToken(ctx, dup, nil)
	require.ErrorIs(t, err, store.ErrTokenNameTaken, "names are unique per owner, ignoring case")
	_, err = s.CreateAPIToken(ctx, store.NewAPIToken{Name: "deploy", Kind: store.TokenKindAPI, TokenHash: tokenHash("bobs"),
		Prefix: "upt_api_b", OwnerID: bob.ID, Role: authz.RoleViewer, CreatedBy: "bob", Lifetime: time.Hour}, nil)
	require.NoError(t, err, "another owner may use the name")

	// A user revokes only their own tokens.
	_, err = s.RevokeAPIToken(ctx, k.ID, bob.ID, "bob", nil)
	require.ErrorIs(t, err, store.ErrTokenNotFound)
	r, err := s.RevokeAPIToken(ctx, k.ID, alice.ID, "alice", &store.AuditEntry{Actor: "alice", ActorUserID: alice.ID,
		Auth: "session", Action: "token.revoke"})
	require.NoError(t, err)
	require.NotNil(t, r.RevokedAt)
	require.Equal(t, "alice", r.RevokedBy)
	require.False(t, r.Live())
	_, err = s.RevokeAPIToken(ctx, k.ID, 0, "root", nil)
	require.ErrorIs(t, err, store.ErrTokenNotFound, "already revoked")
	_, err = s.APITokenByHash(ctx, tokenHash("deploy"), store.TokenKindAPI, "")
	require.ErrorIs(t, err, store.ErrTokenNotFound)
	rows := auditOf(t, s, "token.revoke")
	require.Len(t, rows, 1)
	require.Equal(t, alice.ID, rows[0].ActorUserID)

	// The name is free again once revoked.
	_, err = s.CreateAPIToken(ctx, dup, nil)
	require.NoError(t, err)

	mine, err := s.ListAPITokens(ctx, store.APITokenFilter{OwnerID: alice.ID})
	require.NoError(t, err)
	require.Len(t, mine, 1)
	require.Equal(t, "DEPLOY", mine[0].Name)
	all, err := s.ListAPITokens(ctx, store.APITokenFilter{OwnerID: alice.ID, All: true})
	require.NoError(t, err)
	require.Len(t, all, 2)
	mcp, err := s.ListAPITokens(ctx, store.APITokenFilter{Kind: store.TokenKindMCP})
	require.NoError(t, err)
	require.Len(t, mcp, 1)
	everyone, err := s.ListAPITokens(ctx, store.APITokenFilter{})
	require.NoError(t, err)
	require.Len(t, everyone, 2)
	_, err = s.APITokenByID(ctx, 999999)
	require.ErrorIs(t, err, store.ErrTokenNotFound)
}

package server

import (
	"context"
	"net/http"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/auth"
	"uptight.io/uptight/internal/authz"
	"uptight.io/uptight/internal/store"
)

// TestStoreAuditRowsCarryTheIdentity: the audit rows the store writes
// itself (config writes, mutes) record the principal's auth and user id,
// so a token's actions differ from its owner's.
func TestStoreAuditRowsCarryTheIdentity(t *testing.T) {
	e := newConfigEnv(t)
	ctx := context.Background()
	u, err := e.st.CreateUser(ctx, store.NewUser{Username: "ci", Origin: store.OriginNative, Role: authz.RoleAdmin,
		CreatedBy: "test", CreatedVia: "test"}, nil)
	require.NoError(t, err)
	tok, prefix := auth.NewDBToken(auth.KindAPI)
	tk, err := e.st.CreateAPIToken(ctx, store.NewAPIToken{Name: "ci-api", Kind: auth.KindAPI,
		TokenHash: auth.HashToken(tok), Prefix: prefix, OwnerID: u.ID, Role: authz.RoleAdmin, CreatedBy: "test",
		Lifetime: 3600e9}, nil)
	require.NoError(t, err)
	bearer := []string{"Authorization", "Bearer " + tok}

	code, body := admin(t, http.MethodPost, e.url+"/api/v1/config/checks",
		specBody(t, urlCheckSpec("x", "info", e.tg.URL+"/")), bearer...)
	require.Equal(t, http.StatusCreated, code, body)
	code, body = admin(t, http.MethodPost, e.url+"/api/v1/mutes",
		`{"kind":"check","target":"site","duration":"1h"}`, bearer...)
	require.Equal(t, http.StatusCreated, code, body)

	want := "token:" + strconv.FormatInt(tk.ID, 10)
	for _, action := range []string{"config.create", "mute.create"} {
		rows := auditRows(t, e.st, action)
		require.Len(t, rows, 1, action)
		require.Equal(t, "ci", rows[0].Actor, action)
		require.Equal(t, want, rows[0].Auth, action)
		require.Equal(t, u.ID, rows[0].ActorUserID, action)
	}

	// A header user ("Alice" names the users row "alice"): the row carries
	// its id, so the user filter finds it whatever the case.
	code, body = e.do(t, http.MethodGet, "/api/v1/me", "")
	require.Equal(t, http.StatusOK, code, body)
	code, body = admin(t, http.MethodDelete, e.url+"/api/v1/config/checks/x", "", "X-Forwarded-User", "Alice")
	require.Equal(t, http.StatusNoContent, code, body)
	rows := auditRows(t, e.st, "config.delete")
	require.Len(t, rows, 1)
	require.Equal(t, authz.KindHeader, rows[0].Auth)
	alice, err := e.st.UserByUsername(ctx, "alice")
	require.NoError(t, err)
	require.Equal(t, alice.ID, rows[0].ActorUserID)
	mine, err := e.st.ListAudit(ctx, store.AuditFilter{UserID: alice.ID, Action: "config.delete", Limit: 10})
	require.NoError(t, err)
	require.Len(t, mine, 1)

	// A row the store writes for someone else in the same request keeps
	// its own actor and no identity.
	require.NoError(t, e.st.RecordAudit(store.WithAuditIdentity(ctx, "ci", u.ID, want),
		store.AuditEntry{Actor: "system", Action: "test.other"}))
	other := auditRows(t, e.st, "test.other")
	require.Len(t, other, 1)
	require.Empty(t, other[0].Auth)
	require.Zero(t, other[0].ActorUserID)
}

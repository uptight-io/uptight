package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/auth"
	"uptight.io/uptight/internal/authz"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/store"
)

func TestMeTokens(t *testing.T) {
	ctx := context.Background()
	e := newUsersEnv(t, func(sc *config.ServerConfig) { sc.Auth.Header.Tokens = true })
	vic := e.mkUser(t, "vic", authz.RoleViewer, store.KindPerson, store.OriginHeader)
	pv := as(vic, authz.KindHeader)
	other := e.mkUser(t, "other", authz.RoleEditor, store.KindPerson, store.OriginHeader)

	// A viewer creates their own MCP token; the role defaults to theirs.
	var created createdTokenResponse
	code, body := e.call(t, pv, "POST", "/api/v1/me/tokens", `{"name":"claude","kind":"mcp"}`)
	require.Equal(t, http.StatusCreated, code, body)
	require.NoError(t, json.Unmarshal([]byte(body), &created))
	require.True(t, strings.HasPrefix(created.Token, auth.PrefixMCP))
	require.Equal(t, authz.RoleViewer, created.Item.Role)
	require.Equal(t, "vic", created.Item.Owner)
	a := e.lastAudit(t, "token.create")
	require.Equal(t, "vic", a.Actor)
	require.Equal(t, vic.ID, a.ActorUserID)
	require.Equal(t, "header", a.Auth)

	// Not above their own role, and only theirs.
	code, body = e.call(t, pv, "POST", "/api/v1/me/tokens", `{"name":"x","role":"editor"}`)
	require.Equal(t, http.StatusForbidden, code, body)
	require.Contains(t, body, `"reason":"role_above_own"`)
	code, body = e.call(t, pv, "POST", "/api/v1/me/tokens", `{"name":"x","owner_id":`+itoa(other.ID)+`}`)
	require.Equal(t, http.StatusBadRequest, code, body)
	code, _ = e.call(t, pv, "POST", "/api/v1/me/tokens", `{"name":"x","expires_in_days":400}`)
	require.Equal(t, http.StatusBadRequest, code)

	// A pending user (role none) has no role to give a token.
	pend := e.mkUser(t, "pend", authz.RoleNone, store.KindPerson, store.OriginHeader)
	code, body = e.call(t, as(pend, authz.KindHeader), "POST", "/api/v1/me/tokens", `{"name":"x"}`)
	require.Equal(t, http.StatusBadRequest, code, body)
	require.Contains(t, body, "viewer or above")

	// A token cannot mint a fresh token for its owner.
	tokP := &authz.Principal{Kind: authz.KindMCP, UserID: vic.ID, Name: "vic", TokenID: created.Item.ID,
		Role: authz.RoleViewer, Perms: authz.RoleViewer.Perms()}
	code, body = e.call(t, tokP, "POST", "/api/v1/me/tokens", `{"name":"again"}`)
	require.Equal(t, http.StatusForbidden, code, body)
	require.Contains(t, body, "token_cannot_create_tokens")

	// Another user's token is invisible and cannot be revoked here.
	var theirs createdTokenResponse
	e.callJSON(t, as(other, authz.KindHeader), "POST", "/api/v1/me/tokens", `{"name":"laptop"}`,
		http.StatusCreated, &theirs)
	var list tokensResponse
	e.callJSON(t, pv, "GET", "/api/v1/me/tokens", "", http.StatusOK, &list)
	require.Len(t, list.Items, 1)
	require.Equal(t, "claude", list.Items[0].Name)
	require.Nil(t, list.Config, "server.yaml credentials are listed to admins only")
	code, _ = e.call(t, pv, "DELETE", "/api/v1/me/tokens/"+itoa(theirs.Item.ID), "")
	require.Equal(t, http.StatusNotFound, code)
	_, err := e.st.APITokenByHash(ctx, auth.HashToken(theirs.Token), auth.KindAPI, "")
	require.NoError(t, err)

	// Revoke your own; the token can revoke itself too.
	code, _ = e.call(t, tokP, "DELETE", "/api/v1/me/tokens/"+itoa(created.Item.ID), "")
	require.Equal(t, http.StatusNoContent, code)
	a = e.lastAudit(t, "token.revoke")
	require.Equal(t, "mcp:"+itoa(created.Item.ID), a.Auth)
	e.callJSON(t, pv, "GET", "/api/v1/me/tokens", "", http.StatusOK, &list)
	require.Empty(t, list.Items)
	e.callJSON(t, pv, "GET", "/api/v1/me/tokens?all=1", "", http.StatusOK, &list)
	require.Len(t, list.Items, 1)

	// A credential with no user has no account.
	for _, rt := range []struct{ method, path, body string }{
		{"GET", "/api/v1/me/tokens", ""}, {"POST", "/api/v1/me/tokens", `{"name":"x"}`},
		{"GET", "/api/v1/me/sessions", ""}, {"DELETE", "/api/v1/me/sessions", ""},
	} {
		code, body := e.call(t, apiTokenPrincipal(), rt.method, rt.path, rt.body)
		require.Equal(t, http.StatusBadRequest, code, rt.path)
		require.Contains(t, body, `"reason":"no_user"`, rt.path)
	}
}

func TestMeSessions(t *testing.T) {
	ctx := context.Background()
	e := newUsersEnv(t, nil)
	bob := e.mkUser(t, "bob", authz.RoleViewer, store.KindPerson, store.OriginNative)
	eve := e.mkUser(t, "eve", authz.RoleViewer, store.KindPerson, store.OriginNative)
	mk := func(u store.User, tok string) store.Session {
		s, err := e.st.CreateSession(ctx, store.NewSession{TokenHash: auth.HashToken(tok), UserID: u.ID,
			Method: "password", Idle: time.Hour, Absolute: 24 * time.Hour})
		require.NoError(t, err)
		return s
	}
	cur, phone := mk(bob, "cur"), mk(bob, "phone")
	mk(bob, "laptop")
	evesSession := mk(eve, "eve")
	pb := as(bob, authz.KindSession)
	pb.SessionID = cur.ID

	var list sessionsResponse
	e.callJSON(t, pb, "GET", "/api/v1/me/sessions", "", http.StatusOK, &list)
	require.Len(t, list.Items, 3)
	currents := 0
	for _, it := range list.Items {
		if it.Current {
			currents++
			require.Equal(t, cur.ID, it.ID)
		}
	}
	require.Equal(t, 1, currents)

	// One session; someone else's is not found.
	code, _ := e.call(t, pb, "DELETE", "/api/v1/me/sessions/"+itoa(phone.ID), "")
	require.Equal(t, http.StatusNoContent, code)
	a := e.lastAudit(t, "auth.session_revoked")
	require.Equal(t, "bob", a.Target)
	require.Equal(t, "self", auditDetail(t, a)["reason"])
	require.Equal(t, bob.ID, a.ActorUserID)
	require.Equal(t, "session", a.Auth)
	code, _ = e.call(t, pb, "DELETE", "/api/v1/me/sessions/"+itoa(evesSession.ID), "")
	require.Equal(t, http.StatusNotFound, code)
	_, _, err := e.st.SessionByToken(ctx, auth.HashToken("eve"), false)
	require.NoError(t, err)

	// Everywhere but here.
	var rev revokedResponse
	e.callJSON(t, pb, "DELETE", "/api/v1/me/sessions?keep_current=1", "", http.StatusOK, &rev)
	require.EqualValues(t, 1, rev.Revoked)
	_, _, err = e.st.SessionByToken(ctx, auth.HashToken("laptop"), false)
	require.ErrorIs(t, err, store.ErrSessionNotFound)
	e.callJSON(t, pb, "GET", "/api/v1/me/sessions", "", http.StatusOK, &list)
	require.Len(t, list.Items, 1)
	require.True(t, list.Items[0].Current)

	// Everywhere, this one included.
	e.callJSON(t, pb, "DELETE", "/api/v1/me/sessions", "", http.StatusOK, &rev)
	require.EqualValues(t, 1, rev.Revoked)
	require.Equal(t, "sign_out_everywhere", auditDetail(t, e.lastAudit(t, "auth.session_revoked"))["reason"])
	_, _, err = e.st.SessionByToken(ctx, auth.HashToken("cur"), false)
	require.ErrorIs(t, err, store.ErrSessionNotFound)

	// A role none user may manage their own sessions (self).
	pend := e.mkUser(t, "pend", authz.RoleNone, store.KindPerson, store.OriginHeader)
	e.callJSON(t, as(pend, authz.KindHeader), "GET", "/api/v1/me/sessions", "", http.StatusOK, &list)
	require.Empty(t, list.Items)
}

// TestHeaderUserTokensOptIn: a header user owns API and MCP tokens only
// with auth.header.tokens: true. Without it a token would outlive the
// proxy: removing someone at the proxy no longer cuts them off.
func TestHeaderUserTokensOptIn(t *testing.T) {
	e := newUsersEnv(t, nil)
	alice := e.mkUser(t, "alice", authz.RoleAdmin, store.KindPerson, store.OriginHeader)
	pa := as(alice, authz.KindHeader)
	code, body := e.call(t, pa, "POST", "/api/v1/me/tokens", `{"name":"laptop"}`)
	require.Equal(t, http.StatusForbidden, code, body)
	require.Contains(t, body, `"reason":"header_user_tokens_off"`)
	require.Contains(t, body, "auth.header.tokens")
	code, body = e.call(t, pa, "POST", "/api/v1/tokens", `{"name":"laptop","owner_id":`+itoa(alice.ID)+`}`)
	require.Equal(t, http.StatusForbidden, code, body)
	require.Contains(t, body, `"reason":"header_user_tokens_off"`)
	// A service account's token is not a header user's.
	svc := e.mkUser(t, "ci", authz.RoleEditor, store.KindService, store.OriginNative)
	code, body = e.call(t, pa, "POST", "/api/v1/tokens", `{"name":"ci","owner_id":`+itoa(svc.ID)+`}`)
	require.Equal(t, http.StatusCreated, code, body)

	on := newUsersEnv(t, func(sc *config.ServerConfig) { sc.Auth.Header.Tokens = true })
	bob := on.mkUser(t, "bob", authz.RoleAdmin, store.KindPerson, store.OriginHeader)
	code, body = on.call(t, as(bob, authz.KindHeader), "POST", "/api/v1/me/tokens", `{"name":"laptop"}`)
	require.Equal(t, http.StatusCreated, code, body)
}

// TestHeaderUserTokenUse: a header user's token stops working while
// auth.header.tokens is off (one made by the CLI, or before it was turned
// off); a native user's is unaffected.
func TestHeaderUserTokenUse(t *testing.T) {
	for _, on := range []bool{false, true} {
		e := newAuthEnv(t, func(sc *config.ServerConfig) { sc.Auth.Header.Tokens = on })
		alice, _, err := e.st.EnsureHeaderUser(context.Background(), "alice", authz.RoleAdmin, nil)
		require.NoError(t, err)
		tok := e.dbToken(t, alice, auth.KindAPI, authz.RoleAdmin)
		code, body := e.call(t, http.MethodGet, "/api/v1/me", "", bearerH(tok)...)
		if on {
			require.Equal(t, http.StatusOK, code, body)
		} else {
			requireReason(t, code, body, http.StatusUnauthorized, reasonNoCredentials)
		}
		native := e.user(t, "nat", authz.RoleViewer)
		code, body = e.call(t, http.MethodGet, "/api/v1/me", "", bearerH(e.dbToken(t, native, auth.KindAPI, authz.RoleViewer))...)
		require.Equal(t, http.StatusOK, code, body)
	}
}

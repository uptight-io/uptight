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

func TestTokensAPICreateForServiceAccount(t *testing.T) {
	ctx := context.Background()
	e := newUsersEnv(t, func(sc *config.ServerConfig) {
		sc.Auth.WebTokens = []config.WebToken{{Name: "web1", Token: strings.Repeat("w", 40)}}
	})
	root := e.mkUser(t, "root", authz.RoleAdmin, store.KindPerson, store.OriginHeader)
	pr := as(root, authz.KindHeader)
	ci := e.mkUser(t, "ci", authz.RoleEditor, store.KindService, store.OriginNative)

	var created createdTokenResponse
	code, body := e.call(t, pr, "POST", "/api/v1/tokens",
		`{"owner_id":`+itoa(ci.ID)+`,"name":"deploys","role":"responder","expires_in_days":30}`)
	require.Equal(t, http.StatusCreated, code, body)
	require.NoError(t, json.Unmarshal([]byte(body), &created))
	require.True(t, strings.HasPrefix(created.Token, auth.PrefixAPI), created.Token)
	kind, display, ok := auth.ParseDBToken(created.Token)
	require.True(t, ok)
	require.Equal(t, auth.KindAPI, kind)
	require.Equal(t, auth.PrefixAPI+display+"…", created.Item.Display)
	require.Equal(t, authz.RoleResponder, created.Item.Role)
	require.Equal(t, authz.RoleResponder, created.Item.EffectiveRole)
	require.Equal(t, "ci", created.Item.Owner)
	require.Equal(t, store.KindService, created.Item.OwnerKind)
	require.Equal(t, "root", created.Item.CreatedBy)
	require.WithinDuration(t, time.Now().Add(30*24*time.Hour), created.Item.ExpiresAt, time.Minute)

	// The hash central stores is the hash of the whole token, so the
	// middleware authenticates it with auth.HashToken.
	ta, err := e.st.APITokenByHash(ctx, auth.HashToken(created.Token), auth.KindAPI, "10.0.0.1")
	require.NoError(t, err)
	require.Equal(t, ci.ID, ta.Owner.ID)
	require.Equal(t, authz.RoleResponder, ta.Role)

	a := e.lastAudit(t, "token.create")
	require.Equal(t, "root", a.Actor)
	require.Equal(t, root.ID, a.ActorUserID)
	require.Equal(t, "token", a.TargetKind)
	require.Equal(t, itoa(created.Item.ID), a.Target)
	d := auditDetail(t, a)
	require.Equal(t, "deploys", d["name"])
	require.Equal(t, "responder", d["role"])
	require.Equal(t, "ci", d["owner"])
	require.NotContains(t, string(a.Detail), created.Token)

	// The effective role is min(token role, owner role): lowering the
	// owner lowers the token at once.
	_, _, err = e.st.SetUserRole(ctx, ci.ID, authz.RoleViewer, store.RoleSourceManual, "test", nil)
	require.NoError(t, err)
	var list tokensResponse
	e.callJSON(t, pr, "GET", "/api/v1/tokens", "", http.StatusOK, &list)
	require.Len(t, list.Items, 1)
	require.Equal(t, authz.RoleResponder, list.Items[0].Role)
	require.Equal(t, authz.RoleViewer, list.Items[0].EffectiveRole)
	ta, err = e.st.APITokenByHash(ctx, auth.HashToken(created.Token), auth.KindAPI, "10.0.0.1")
	require.NoError(t, err)
	require.Equal(t, authz.RoleViewer, ta.Role)

	// server.yaml's credentials are listed by name, never by value.
	code, body = e.call(t, pr, "GET", "/api/v1/tokens", "")
	require.Equal(t, http.StatusOK, code)
	for _, secret := range []string{testToken, testMCPToken, testMaintenanceToken, strings.Repeat("w", 40), created.Token} {
		require.NotContains(t, body, secret)
	}
	var kinds []string
	for _, c := range list.Config {
		kinds = append(kinds, c.Kind+":"+c.Name)
	}
	require.Equal(t, []string{"api_token:api_token", "relay:web1", "mcp:test", "maintenance:jenkins"}, kinds)
	require.True(t, list.MCPEnabled)

	// Filters.
	e.callJSON(t, pr, "GET", "/api/v1/tokens?kind=mcp", "", http.StatusOK, &list)
	require.Empty(t, list.Items)
	e.callJSON(t, pr, "GET", "/api/v1/tokens?owner_id="+itoa(root.ID), "", http.StatusOK, &list)
	require.Empty(t, list.Items)
	code, _ = e.call(t, pr, "GET", "/api/v1/tokens?kind=scim", "")
	require.Equal(t, http.StatusBadRequest, code)

	// Revoke: it stops working, and a second revoke is 404.
	code, body = e.call(t, pr, "DELETE", "/api/v1/tokens/"+itoa(created.Item.ID), "")
	require.Equal(t, http.StatusNoContent, code, body)
	_, err = e.st.APITokenByHash(ctx, auth.HashToken(created.Token), auth.KindAPI, "10.0.0.1")
	require.ErrorIs(t, err, store.ErrTokenNotFound)
	require.Equal(t, itoa(created.Item.ID), e.lastAudit(t, "token.revoke").Target)
	code, _ = e.call(t, pr, "DELETE", "/api/v1/tokens/"+itoa(created.Item.ID), "")
	require.Equal(t, http.StatusNotFound, code)
	e.callJSON(t, pr, "GET", "/api/v1/tokens", "", http.StatusOK, &list)
	require.Empty(t, list.Items)
	e.callJSON(t, pr, "GET", "/api/v1/tokens?all=1", "", http.StatusOK, &list)
	require.Len(t, list.Items, 1)
	require.NotNil(t, list.Items[0].RevokedAt)
	require.Equal(t, "root", list.Items[0].RevokedBy)
}

func TestTokensAPIGuards(t *testing.T) {
	ctx := context.Background()
	e := newUsersEnv(t, func(sc *config.ServerConfig) {
		sc.Auth.Header.Tokens = true // the header users here own personal tokens
		sc.Auth.Tokens = config.TokenLifetimeConfig{DefaultLifetime: config.Duration{Duration: 10 * 24 * time.Hour},
			MaxLifetime: config.Duration{Duration: 60 * 24 * time.Hour}}
	})
	root := e.mkUser(t, "root", authz.RoleAdmin, store.KindPerson, store.OriginHeader)
	pr := as(root, authz.KindHeader)
	ci := e.mkUser(t, "ci", authz.RoleEditor, store.KindService, store.OriginNative)
	opsBot := e.mkUser(t, "ops-bot", authz.RoleAdmin, store.KindService, store.OriginNative)
	alice := e.mkUser(t, "alice", authz.RoleEditor, store.KindPerson, store.OriginHeader)
	owner := `"owner_id":` + itoa(ci.ID)

	// Defaults: kind api, the owner's role, auth.tokens.default_lifetime.
	var created createdTokenResponse
	e.callJSON(t, pr, "POST", "/api/v1/tokens", `{`+owner+`,"name":"a"}`, http.StatusCreated, &created)
	require.Equal(t, auth.KindAPI, created.Item.Kind)
	require.Equal(t, authz.RoleEditor, created.Item.Role)
	require.WithinDuration(t, time.Now().Add(10*24*time.Hour), created.Item.ExpiresAt, time.Minute)

	// An MCP token.
	e.callJSON(t, pr, "POST", "/api/v1/tokens", `{`+owner+`,"name":"claude","kind":"mcp","role":"viewer"}`,
		http.StatusCreated, &created)
	require.True(t, strings.HasPrefix(created.Token, auth.PrefixMCP))
	require.Equal(t, auth.PrefixMCP+created.Token[len(auth.PrefixMCP):len(auth.PrefixMCP)+8]+"…", created.Item.Display)
	_, err := e.st.APITokenByHash(ctx, auth.HashToken(created.Token), auth.KindMCP, "")
	require.NoError(t, err)

	for _, tc := range []struct {
		body   string
		code   int
		reason string
	}{
		// No token lives forever, nor past max_lifetime.
		{`{` + owner + `,"name":"b","expires_in_days":61}`, http.StatusBadRequest, "between 1 and 60"},
		{`{` + owner + `,"name":"b","expires_in_days":-1}`, http.StatusBadRequest, "between 1 and 60"},
		// The role is at most the owner's.
		{`{` + owner + `,"name":"b","role":"admin"}`, http.StatusBadRequest, "above ci's role"},
		{`{` + owner + `,"name":"b","role":"none"}`, http.StatusBadRequest, "viewer or above"},
		{`{` + owner + `,"name":"b","role":"root"}`, http.StatusBadRequest, "unknown role"},
		{`{` + owner + `,"name":"b","kind":"scim"}`, http.StatusBadRequest, "unknown kind"},
		{`{` + owner + `,"name":"   "}`, http.StatusBadRequest, "name is required"},
		{`{` + owner + `,"name":"` + strings.Repeat("n", 65) + `"}`, http.StatusBadRequest, "name is required"},
		// Names are unique per owner among live tokens.
		{`{` + owner + `,"name":"A"}`, http.StatusConflict, "token_name_taken"},
		// An admin cannot mint a token that acts as another person.
		{`{"owner_id":` + itoa(alice.ID) + `,"name":"b"}`, http.StatusForbidden, "personal_token_of_another_user"},
		{`{"owner_id":999999,"name":"b"}`, http.StatusNotFound, "user not found"},
	} {
		code, body := e.call(t, pr, "POST", "/api/v1/tokens", tc.body)
		require.Equal(t, tc.code, code, tc.body+": "+body)
		require.Contains(t, body, tc.reason, tc.body)
	}

	// The api_token has no user: it must name a service account.
	code, body := e.call(t, apiTokenPrincipal(), "POST", "/api/v1/tokens", `{"name":"b"}`)
	require.Equal(t, http.StatusBadRequest, code)
	require.Contains(t, body, `"reason":"no_user"`)
	e.callJSON(t, apiTokenPrincipal(), "POST", "/api/v1/tokens", `{`+owner+`,"name":"b"}`, http.StatusCreated, &created)
	require.Equal(t, "api", created.Item.CreatedBy)
	require.Equal(t, "api_token", e.lastAudit(t, "token.create").Auth)

	// An admin's own token, through /api/v1/tokens.
	e.callJSON(t, pr, "POST", "/api/v1/tokens", `{"name":"mine"}`, http.StatusCreated, &created)
	require.Equal(t, "root", created.Item.Owner)
	require.Equal(t, authz.RoleAdmin, created.Item.Role)

	// A token cannot create tokens, even an admin one.
	tokenP := &authz.Principal{Kind: authz.KindToken, UserID: opsBot.ID, Name: "ops-bot", TokenID: 7,
		Role: authz.RoleAdmin, Perms: authz.RoleAdmin.Perms()}
	code, body = e.call(t, tokenP, "POST", "/api/v1/tokens", `{`+owner+`,"name":"c"}`)
	require.Equal(t, http.StatusForbidden, code)
	require.Contains(t, body, `"reason":"token_cannot_create_tokens"`)

	// Role-bounded: a principal with token.manage but an editor's other
	// permissions cannot mint an admin token, even for an admin owner.
	editorPlus := &authz.Principal{Kind: authz.KindHeader, UserID: alice.ID, Name: "alice",
		Perms: authz.RoleEditor.Perms().Union(authz.NewPermSet(authz.TokenManage))}
	code, body = e.call(t, editorPlus, "POST", "/api/v1/tokens", `{"owner_id":`+itoa(opsBot.ID)+`,"name":"c","role":"admin"}`)
	require.Equal(t, http.StatusForbidden, code, body)
	require.Contains(t, body, `"reason":"role_above_own"`)
	// Without a role it gets the lower of the owner's and its own.
	e.callJSON(t, editorPlus, "POST", "/api/v1/tokens", `{"owner_id":`+itoa(opsBot.ID)+`,"name":"c"}`,
		http.StatusCreated, &created)
	require.Equal(t, authz.RoleEditor, created.Item.Role)

	// A disabled owner gets no new tokens.
	_, err = e.st.DisableUser(ctx, ci.ID, "test", nil)
	require.NoError(t, err)
	code, body = e.call(t, pr, "POST", "/api/v1/tokens", `{`+owner+`,"name":"d"}`)
	require.Equal(t, http.StatusConflict, code)
	require.Contains(t, body, `"reason":"user_disabled"`)
}

func TestTokenLifetimeFallback(t *testing.T) {
	s := &Server{sc: &config.ServerConfig{}}
	d, msg := s.tokenLifetime(0)
	require.Empty(t, msg)
	require.Equal(t, 90*24*time.Hour, d)
	d, msg = s.tokenLifetime(365)
	require.Empty(t, msg)
	require.Equal(t, 365*24*time.Hour, d)
	_, msg = s.tokenLifetime(366)
	require.Contains(t, msg, "between 1 and 365")
}

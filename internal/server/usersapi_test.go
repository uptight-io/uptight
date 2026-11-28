package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/auth"
	"uptight.io/uptight/internal/authz"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/store"
	"uptight.io/uptight/internal/testutil"
)

// usersEnv serves the API mux behind a stand-in for central's middleware:
// each call names its principal, and the route table is enforced as the
// middleware does (403 with needs_permission).
type usersEnv struct {
	s  *Server
	st *store.Store
	h  http.Handler
}

func newUsersEnv(t *testing.T, mutate func(*config.ServerConfig)) *usersEnv {
	t.Helper()
	st := openStore(t, testutil.NewDB(t))
	sc := serverConfig()
	if mutate != nil {
		mutate(sc)
	}
	s := New(sc, st, nil)
	api := s.apiMux()
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p, ok := authz.From(r.Context()); ok {
			if _, pat := api.Handler(r); pat != "" {
				perm, known := authz.Required(pat)
				if !known || !p.Can(perm) {
					writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden", "needs_permission": string(perm)})
					return
				}
			}
		}
		api.ServeHTTP(w, r)
	})
	return &usersEnv{s: s, st: st, h: h}
}

// call sends one request as p (no principal when nil) and returns the
// status and body.
func (e *usersEnv) call(t *testing.T, p *authz.Principal, method, path, body string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if p != nil {
		req = req.WithContext(authz.With(req.Context(), *p))
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

// callJSON is call that requires status want and decodes the body into out.
func (e *usersEnv) callJSON(t *testing.T, p *authz.Principal, method, path, body string, want int, out any) {
	t.Helper()
	code, resp := e.call(t, p, method, path, body)
	require.Equal(t, want, code, resp)
	if out != nil {
		require.NoError(t, json.Unmarshal([]byte(resp), out), resp)
	}
}

// mkUser creates an active user directly in the store.
func (e *usersEnv) mkUser(t *testing.T, name string, role authz.Role, kind, origin string) store.User {
	t.Helper()
	u, err := e.st.CreateUser(context.Background(), store.NewUser{Username: name, Kind: kind, Origin: origin,
		Role: role, RoleSource: store.RoleSourceManual, CreatedBy: "test", CreatedVia: "test"}, nil)
	require.NoError(t, err)
	return u
}

// as is the principal of user u signed in as kind.
func as(u store.User, kind string) *authz.Principal {
	return &authz.Principal{Kind: kind, UserID: u.ID, Name: u.Username, Role: u.Role, Perms: u.Role.Perms()}
}

// apiTokenPrincipal is the api_token alone: admin, no user.
func apiTokenPrincipal() *authz.Principal {
	return &authz.Principal{Kind: authz.KindAPIToken, Name: "api", Role: authz.RoleAdmin, Perms: authz.RoleAdmin.Perms()}
}

// lastAudit is the newest audit row of action.
func (e *usersEnv) lastAudit(t *testing.T, action string) store.AuditEntry {
	t.Helper()
	rows, err := e.st.ListAudit(context.Background(), store.AuditFilter{Action: action, Limit: 1})
	require.NoError(t, err)
	require.NotEmpty(t, rows, "no audit row %s", action)
	return rows[0]
}

func (e *usersEnv) auditCount(t *testing.T, action string) int {
	t.Helper()
	rows, err := e.st.ListAudit(context.Background(), store.AuditFilter{Action: action, Limit: 1000})
	require.NoError(t, err)
	return len(rows)
}

func TestRoleCeiling(t *testing.T) {
	for _, tc := range []struct {
		name string
		p    authz.Principal
		want authz.Role
	}{
		{"admin", authz.Principal{Role: authz.RoleAdmin, Perms: authz.RoleAdmin.Perms()}, authz.RoleAdmin},
		{"api_token with no role", authz.Principal{Perms: authz.RoleAdmin.Perms()}, authz.RoleAdmin},
		{"editor", authz.Principal{Role: authz.RoleEditor, Perms: authz.RoleEditor.Perms()}, authz.RoleEditor},
		// A custom role (later) with user.manage but not every admin
		// permission grants at most editor.
		{"editor plus user.manage", authz.Principal{Perms: authz.RoleEditor.Perms().Union(authz.NewPermSet(authz.UserManage))}, authz.RoleEditor},
		// A token whose role says admin but whose permissions are an
		// editor's (min(token, owner)) is bounded by the permissions.
		{"role above perms", authz.Principal{Role: authz.RoleAdmin, Perms: authz.RoleEditor.Perms()}, authz.RoleEditor},
		{"perms above role", authz.Principal{Role: authz.RoleViewer, Perms: authz.RoleAdmin.Perms()}, authz.RoleViewer},
		{"relay", authz.Principal{Perms: authz.RelayPerms()}, ""},
		{"config mcp token", authz.Principal{Perms: authz.ConfigMCPPerms()}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) { require.Equal(t, tc.want, roleCeiling(tc.p)) })
	}
}

func TestUsernameRules(t *testing.T) {
	for in, want := range map[string]string{"Alice": "alice", " bob.smith@x ": "bob.smith@x", "a_1-2": "a_1-2"} {
		got, msg := nativeUsername(in)
		require.Empty(t, msg, in)
		require.Equal(t, want, got)
	}
	for _, in := range []string{"", "-alice", "al ice", "ａlice", strings.Repeat("a", 65), "api", "WEB", "a:b", "a/b"} {
		_, msg := nativeUsername(in)
		require.NotEmpty(t, msg, in)
	}
	for _, in := range []string{"Alice Smith", "web", "o'brien", "alice@EXAMPLE.com"} {
		got, msg := headerUsername(in)
		require.Empty(t, msg, in)
		require.Equal(t, in, got)
	}
	for _, in := range []string{"", " alice", "alice\n", "a\x00b", "api", "System", strings.Repeat("a", 300)} {
		_, msg := headerUsername(in)
		require.NotEmpty(t, msg, in)
	}
}

func TestUsersAPICreateListGet(t *testing.T) {
	e := newUsersEnv(t, func(sc *config.ServerConfig) {
		sc.Auth.OIDC = []config.OIDCProvider{{Name: "okta"}}
	})
	admin := e.mkUser(t, "root", authz.RoleAdmin, store.KindPerson, store.OriginHeader)
	pa := as(admin, authz.KindHeader)

	// Header mode: a person is a header user by default, created ahead of
	// their first request so their role is set before they arrive.
	var created userResponse
	e.callJSON(t, pa, "POST", "/api/v1/users",
		`{"username":"Alice Smith","display_name":"Alice","email":"alice@example.com","role":"viewer"}`,
		http.StatusCreated, &created)
	require.Equal(t, "Alice Smith", created.User.Username)
	require.Equal(t, store.OriginHeader, created.User.Origin)
	require.Equal(t, authz.RoleViewer, created.User.Role)
	require.True(t, created.User.Pinned)
	require.Equal(t, store.StatusActive, created.User.Status)
	require.Equal(t, "root", created.User.CreatedBy)
	require.Equal(t, "ui", created.User.CreatedVia)
	// Her first request through the proxy finds that user.
	hu, isNew, err := e.st.EnsureHeaderUser(context.Background(), "Alice Smith", authz.RoleAdmin, nil)
	require.NoError(t, err)
	require.False(t, isNew)
	require.Equal(t, authz.RoleViewer, hu.Role)

	a := e.lastAudit(t, "user.create")
	require.Equal(t, "root", a.Actor)
	require.Equal(t, admin.ID, a.ActorUserID)
	require.Equal(t, "header", a.Auth)
	require.Equal(t, "Alice Smith", a.Target)
	d := auditDetail(t, a)
	require.Equal(t, "viewer", d["role"])
	require.Equal(t, "header", d["origin"])

	// A service account is native and lower-cased.
	e.callJSON(t, pa, "POST", "/api/v1/users", `{"username":"CI-Bot","kind":"service","role":"editor"}`,
		http.StatusCreated, &created)
	require.Equal(t, "ci-bot", created.User.Username)
	require.Equal(t, store.KindService, created.User.Kind)
	require.Equal(t, store.OriginNative, created.User.Origin)
	svc := created.User

	// An OIDC invite: native, invited, for 7 days.
	e.callJSON(t, pa, "POST", "/api/v1/users",
		`{"username":"bob","email":"bob@example.com","role":"none","invite":{"provider":"okta"}}`,
		http.StatusCreated, &created)
	require.Equal(t, store.StatusInvited, created.User.Status)
	require.Equal(t, store.OriginNative, created.User.Origin)
	require.NotNil(t, created.User.Invite)
	require.Equal(t, "okta", created.User.Invite.Provider)
	require.NotNil(t, created.User.Invite.ExpiresAt)
	require.Equal(t, "okta", auditDetail(t, e.lastAudit(t, "user.create"))["invite_provider"])

	for _, tc := range []struct{ body, want string }{
		{`{"username":"carol"}`, "role is required"},
		{`{"username":"carol","role":"boss"}`, "unknown role"},
		{`{"username":"Carol Smith","origin":"native","role":"viewer"}`, "is not allowed"},
		{`{"username":"api","kind":"service","role":"viewer"}`, "reserved"},
		{`{"username":" carol","role":"viewer"}`, "is not allowed"},
		{`{"username":"carol","kind":"robot","role":"viewer"}`, "unknown kind"},
		{`{"username":"carol","origin":"ldap","role":"viewer"}`, "unknown origin"},
		{`{"username":"carol","kind":"service","origin":"header","role":"viewer"}`, "always native"},
		{`{"username":"carol","kind":"service","role":"viewer","invite":{"provider":"okta"}}`, "cannot be invited"},
		{`{"username":"carol","role":"viewer","invite":{"provider":"google","subject":"x"}}`, "unknown OIDC provider"},
		{`{"username":"carol","role":"viewer","invite":{"provider":"okta"}}`, "needs the person's subject"},
		{`{"username":"carol","origin":"header","role":"viewer","invite":{"provider":"okta","subject":"x"}}`, "leave origin out"},
		{`{"username":"carol","role":"viewer","email":"not-an-email"}`, "not an email"},
		{`{"username":"carol","role":"viewer","extra":1}`, "unknown field"},
	} {
		code, body := e.call(t, pa, "POST", "/api/v1/users", tc.body)
		require.Equal(t, http.StatusBadRequest, code, tc.body)
		require.Contains(t, body, tc.want, tc.body)
	}
	// Usernames are unique ignoring case.
	code, body := e.call(t, pa, "POST", "/api/v1/users", `{"username":"ALICE SMITH","role":"viewer"}`)
	require.Equal(t, http.StatusConflict, code, body)
	require.Contains(t, body, `"reason":"user_exists"`)

	// The list, with the pending badge (active users with role none).
	e.mkUser(t, "pending1", authz.RoleNone, store.KindPerson, store.OriginHeader)
	var list usersResponse
	e.callJSON(t, pa, "GET", "/api/v1/users", "", http.StatusOK, &list)
	var names []string
	for _, it := range list.Items {
		names = append(names, it.Username)
	}
	require.Equal(t, []string{"Alice Smith", "bob", "ci-bot", "pending1", "root"}, names)
	require.Equal(t, 1, list.Pending)
	e.callJSON(t, pa, "GET", "/api/v1/users?kind=service", "", http.StatusOK, &list)
	require.Len(t, list.Items, 1)
	e.callJSON(t, pa, "GET", "/api/v1/users?role=viewer&q=alice", "", http.StatusOK, &list)
	require.Len(t, list.Items, 1)
	code, _ = e.call(t, pa, "GET", "/api/v1/users?role=boss", "")
	require.Equal(t, http.StatusBadRequest, code)
	code, _ = e.call(t, pa, "GET", "/api/v1/users?status=gone", "")
	require.Equal(t, http.StatusBadRequest, code)

	var detail userDetailResponse
	e.callJSON(t, pa, "GET", "/api/v1/users/"+itoa(svc.ID), "", http.StatusOK, &detail)
	require.Equal(t, "ci-bot", detail.User.Username)
	require.Empty(t, detail.Identities)
	require.Empty(t, detail.Tokens)
	code, _ = e.call(t, pa, "GET", "/api/v1/users/999999", "")
	require.Equal(t, http.StatusNotFound, code)
	code, _ = e.call(t, pa, "GET", "/api/v1/users/x", "")
	require.Equal(t, http.StatusBadRequest, code)
}

func TestUsersAPINativeModeDefaultsToNative(t *testing.T) {
	e := newUsersEnv(t, func(sc *config.ServerConfig) { sc.Auth.Mode = config.AuthModeNative })
	var created userResponse
	e.callJSON(t, apiTokenPrincipal(), "POST", "/api/v1/users", `{"username":"Dana","role":"viewer"}`,
		http.StatusCreated, &created)
	require.Equal(t, store.OriginNative, created.User.Origin)
	require.Equal(t, "dana", created.User.Username)
	require.Equal(t, "api", created.User.CreatedVia)
	a := e.lastAudit(t, "user.create")
	require.Equal(t, "api", a.Actor)
	require.Equal(t, int64(0), a.ActorUserID)
	require.Equal(t, "api_token", a.Auth)
}

func TestUsersAPIPermissionsAndRoleBound(t *testing.T) {
	e := newUsersEnv(t, nil)
	viewer := e.mkUser(t, "vic", authz.RoleViewer, store.KindPerson, store.OriginHeader)
	admin := e.mkUser(t, "root", authz.RoleAdmin, store.KindPerson, store.OriginHeader)

	// Without a principal every handler refuses (fail closed).
	var code int
	var body string
	for _, rt := range []struct{ method, path, body string }{
		{"GET", "/api/v1/users", ""}, {"POST", "/api/v1/users", `{"username":"x","role":"viewer"}`},
		{"GET", "/api/v1/users/1", ""}, {"POST", "/api/v1/users/1/disable", ""},
		{"POST", "/api/v1/users/1/enable", ""}, {"POST", "/api/v1/users/1/invite", `{"provider":"x"}`},
		{"PUT", "/api/v1/users/1/role", `{"role":"admin"}`}, {"POST", "/api/v1/users/1/unpin", ""},
		{"GET", "/api/v1/users/1/sessions", ""}, {"DELETE", "/api/v1/users/1/sessions", ""},
		{"GET", "/api/v1/tokens", ""}, {"POST", "/api/v1/tokens", `{"name":"x"}`}, {"DELETE", "/api/v1/tokens/1", ""},
		{"GET", "/api/v1/me/tokens", ""}, {"POST", "/api/v1/me/tokens", `{"name":"x"}`},
		{"DELETE", "/api/v1/me/tokens/1", ""}, {"GET", "/api/v1/me/sessions", ""},
		{"DELETE", "/api/v1/me/sessions", ""}, {"DELETE", "/api/v1/me/sessions/1", ""},
	} {
		code, body = e.call(t, nil, rt.method, rt.path, rt.body)
		require.Equal(t, http.StatusUnauthorized, code, rt.method+" "+rt.path)
		require.Contains(t, body, "no_credentials", rt.path)
	}

	// The route table: a viewer cannot manage users or tokens.
	for _, rt := range []struct{ method, path string }{
		{"GET", "/api/v1/users"}, {"POST", "/api/v1/users"}, {"PUT", "/api/v1/users/1/role"},
		{"GET", "/api/v1/tokens"}, {"POST", "/api/v1/tokens"}, {"DELETE", "/api/v1/tokens/1"},
	} {
		code, body := e.call(t, as(viewer, authz.KindHeader), rt.method, rt.path, `{}`)
		require.Equal(t, http.StatusForbidden, code, rt.path)
		require.Contains(t, body, "needs_permission", rt.path)
	}

	// A principal holding user.manage with less than every admin
	// permission cannot create, raise or act on a role above its own.
	editorPlus := &authz.Principal{Kind: authz.KindHeader, UserID: viewer.ID, Name: "vic",
		Perms: authz.RoleEditor.Perms().Union(authz.NewPermSet(authz.UserManage))}
	code, body = e.call(t, editorPlus, "POST", "/api/v1/users", `{"username":"eve","role":"admin"}`)
	require.Equal(t, http.StatusForbidden, code, body)
	require.Contains(t, body, `"reason":"role_above_own"`)
	require.Contains(t, body, "(editor)")
	var created userResponse
	e.callJSON(t, editorPlus, "POST", "/api/v1/users", `{"username":"eve","role":"editor"}`, http.StatusCreated, &created)
	code, body = e.call(t, editorPlus, "PUT", "/api/v1/users/"+itoa(created.User.ID)+"/role", `{"role":"admin"}`)
	require.Equal(t, http.StatusForbidden, code, body)
	for _, path := range []string{"/role", "/disable", "/enable", "/unpin", "/sessions"} {
		method, reqBody := "POST", ""
		switch path {
		case "/role":
			method, reqBody = "PUT", `{"role":"viewer"}`
		case "/sessions":
			method = "DELETE"
		}
		code, body = e.call(t, editorPlus, method, "/api/v1/users/"+itoa(admin.ID)+path, reqBody)
		require.Equal(t, http.StatusForbidden, code, path+": "+body)
		require.Contains(t, body, "role_above_own", path)
	}
	u, err := e.st.UserByID(context.Background(), admin.ID)
	require.NoError(t, err)
	require.Equal(t, authz.RoleAdmin, u.Role)
	require.True(t, u.Active())
}

func TestUsersAPIRolePinAndGuards(t *testing.T) {
	ctx := context.Background()
	e := newUsersEnv(t, nil)
	root := e.mkUser(t, "root", authz.RoleAdmin, store.KindPerson, store.OriginHeader)
	pr := as(root, authz.KindHeader)
	// A header user arrives with the default role (role source default).
	alice, _, err := e.st.EnsureHeaderUser(ctx, "alice", authz.RoleEditor, nil)
	require.NoError(t, err)
	require.Equal(t, store.RoleSourceDefault, alice.RoleSource)

	// Setting the role she already has pins it.
	var resp userResponse
	e.callJSON(t, pr, "PUT", "/api/v1/users/"+itoa(alice.ID)+"/role", `{"role":"editor"}`, http.StatusOK, &resp)
	require.True(t, resp.User.Pinned)
	require.Equal(t, store.RoleSourceManual, resp.User.RoleSource)
	a := e.lastAudit(t, "user.pin")
	require.Equal(t, "alice", a.Target)
	require.Equal(t, root.ID, a.ActorUserID)
	require.Equal(t, "manual", auditDetail(t, a)["source"])
	require.Equal(t, 0, e.auditCount(t, "user.role_change"))

	// Lowering it is a role change, audited with from and to.
	e.callJSON(t, pr, "PUT", "/api/v1/users/"+itoa(alice.ID)+"/role", `{"role":"viewer"}`, http.StatusOK, &resp)
	require.Equal(t, authz.RoleViewer, resp.User.Role)
	d := auditDetail(t, e.lastAudit(t, "user.role_change"))
	require.Equal(t, "editor", d["from"])
	require.Equal(t, "viewer", d["to"])
	// The same again changes nothing and writes no row.
	e.callJSON(t, pr, "PUT", "/api/v1/users/"+itoa(alice.ID)+"/role", `{"role":"viewer"}`, http.StatusOK, &resp)
	require.Equal(t, 1, e.auditCount(t, "user.role_change"))

	// Unpin hands the role back to mapping; the role stays.
	e.callJSON(t, pr, "POST", "/api/v1/users/"+itoa(alice.ID)+"/unpin", "", http.StatusOK, &resp)
	require.False(t, resp.User.Pinned)
	require.Equal(t, store.RoleSourceDefault, resp.User.RoleSource)
	require.Equal(t, authz.RoleViewer, resp.User.Role)
	require.Equal(t, 1, e.auditCount(t, "user.unpin"))
	// Unpinning a user who is not pinned changes nothing.
	e.callJSON(t, pr, "POST", "/api/v1/users/"+itoa(alice.ID)+"/unpin", "", http.StatusOK, &resp)
	require.Equal(t, 1, e.auditCount(t, "user.unpin"))

	code, body := e.call(t, pr, "PUT", "/api/v1/users/"+itoa(alice.ID)+"/role", `{"role":"owner"}`)
	require.Equal(t, http.StatusBadRequest, code, body)

	// No one changes their own role, pinned or not.
	for _, c := range []struct{ method, path, body string }{
		{"PUT", "/role", `{"role":"viewer"}`}, {"PUT", "/role", `{"role":"admin"}`},
		{"POST", "/unpin", ""}, {"POST", "/disable", ""},
	} {
		code, body := e.call(t, pr, c.method, "/api/v1/users/"+itoa(root.ID)+c.path, c.body)
		require.Equal(t, http.StatusConflict, code, c.path)
		require.Contains(t, body, `"reason":"own_account"`, c.path)
	}

	// The api_token has no user: it hits the last-admin guard instead.
	api := apiTokenPrincipal()
	code, body = e.call(t, api, "PUT", "/api/v1/users/"+itoa(root.ID)+"/role", `{"role":"editor"}`)
	require.Equal(t, http.StatusConflict, code, body)
	require.Contains(t, body, `"reason":"last_admin"`)
	code, body = e.call(t, api, "POST", "/api/v1/users/"+itoa(root.ID)+"/disable", "")
	require.Equal(t, http.StatusConflict, code, body)
	require.Contains(t, body, `"reason":"last_admin"`)
	u, err := e.st.UserByID(ctx, root.ID)
	require.NoError(t, err)
	require.Equal(t, authz.RoleAdmin, u.Role)
	require.True(t, u.Active())

	// With a second admin, one admin can demote the other.
	e.callJSON(t, pr, "PUT", "/api/v1/users/"+itoa(alice.ID)+"/role", `{"role":"admin"}`, http.StatusOK, &resp)
	e.callJSON(t, as(resp.User.toUser(), authz.KindHeader), "PUT", "/api/v1/users/"+itoa(root.ID)+"/role",
		`{"role":"responder"}`, http.StatusOK, &resp)
	require.Equal(t, authz.RoleResponder, resp.User.Role)

	// A role from server.yaml changes only there.
	cfgAdmin, err := e.st.CreateUser(ctx, store.NewUser{Username: "ops", Origin: store.OriginNative,
		Role: authz.RoleAdmin, RoleSource: store.RoleSourceConfig, CreatedBy: "oidc:okta", CreatedVia: "oidc"}, nil)
	require.NoError(t, err)
	code, body = e.call(t, api, "PUT", "/api/v1/users/"+itoa(cfgAdmin.ID)+"/role", `{"role":"viewer"}`)
	require.Equal(t, http.StatusConflict, code, body)
	require.Contains(t, body, `"reason":"config_managed"`)
	code, body = e.call(t, api, "POST", "/api/v1/users/"+itoa(cfgAdmin.ID)+"/unpin", "")
	require.Equal(t, http.StatusConflict, code, body)
	require.Contains(t, body, `"reason":"config_managed"`)

	code, _ = e.call(t, api, "PUT", "/api/v1/users/999999/role", `{"role":"viewer"}`)
	require.Equal(t, http.StatusNotFound, code)
}

// toUser is the parts of a view the principal helper reads.
func (v UserView) toUser() store.User {
	return store.User{ID: v.ID, Username: v.Username, Role: v.Role}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func TestUsersAPIDisableEnable(t *testing.T) {
	ctx := context.Background()
	e := newUsersEnv(t, nil)
	root := e.mkUser(t, "root", authz.RoleAdmin, store.KindPerson, store.OriginHeader)
	pr := as(root, authz.KindHeader)
	bob := e.mkUser(t, "bob", authz.RoleEditor, store.KindPerson, store.OriginNative)
	for _, tok := range []string{"s1", "s2"} {
		_, err := e.st.CreateSession(ctx, store.NewSession{TokenHash: auth.HashToken(tok), UserID: bob.ID,
			Method: "password+totp", Idle: time.Hour, Absolute: 24 * time.Hour})
		require.NoError(t, err)
	}
	var created createdTokenResponse
	e.callJSON(t, as(bob, authz.KindSession), "POST", "/api/v1/me/tokens", `{"name":"laptop"}`, http.StatusCreated, &created)

	var resp userResponse
	e.callJSON(t, pr, "POST", "/api/v1/users/"+itoa(bob.ID)+"/disable", "", http.StatusOK, &resp)
	require.Equal(t, store.StatusDisabled, resp.User.Status)
	require.Equal(t, "root", resp.User.DisabledBy)
	require.NotNil(t, resp.User.DisabledAt)
	a := e.lastAudit(t, "user.disable")
	require.Equal(t, "bob", a.Target)
	require.EqualValues(t, 2, auditDetail(t, a)["sessions_revoked"])
	// Sessions are gone and the token stops working at once.
	_, _, err := e.st.SessionByToken(ctx, auth.HashToken("s1"), false)
	require.ErrorIs(t, err, store.ErrSessionNotFound)
	_, err = e.st.APITokenByHash(ctx, auth.HashToken(created.Token), auth.KindAPI, "10.0.0.1")
	require.ErrorIs(t, err, store.ErrUserDisabled)
	var toks tokensResponse
	e.callJSON(t, pr, "GET", "/api/v1/tokens", "", http.StatusOK, &toks)
	require.Len(t, toks.Items, 1)
	require.Equal(t, store.StatusDisabled, toks.Items[0].OwnerStatus)
	require.Equal(t, authz.Role(""), toks.Items[0].EffectiveRole)

	// Disabling again changes nothing and writes no row.
	e.callJSON(t, pr, "POST", "/api/v1/users/"+itoa(bob.ID)+"/disable", "", http.StatusOK, &resp)
	require.Equal(t, 1, e.auditCount(t, "user.disable"))

	e.callJSON(t, pr, "POST", "/api/v1/users/"+itoa(bob.ID)+"/enable", "", http.StatusOK, &resp)
	require.Equal(t, store.StatusActive, resp.User.Status)
	require.Equal(t, authz.RoleEditor, resp.User.Role)
	require.Equal(t, "bob", e.lastAudit(t, "user.enable").Target)
	// The token was not revoked: it works again with its owner.
	ta, err := e.st.APITokenByHash(ctx, auth.HashToken(created.Token), auth.KindAPI, "10.0.0.1")
	require.NoError(t, err)
	require.Equal(t, authz.RoleEditor, ta.Role)

	code, _ := e.call(t, pr, "POST", "/api/v1/users/999999/disable", "")
	require.Equal(t, http.StatusNotFound, code)
}

func TestUsersAPIInvite(t *testing.T) {
	e := newUsersEnv(t, func(sc *config.ServerConfig) {
		sc.Auth.OIDC = []config.OIDCProvider{{Name: "okta"}, {Name: "entra"}}
	})
	api := apiTokenPrincipal()
	alice := e.mkUser(t, "alice", authz.RoleEditor, store.KindPerson, store.OriginHeader)

	code, body := e.call(t, api, "POST", "/api/v1/users/"+itoa(alice.ID)+"/invite", `{"provider":"okta"}`)
	require.Equal(t, http.StatusBadRequest, code)
	require.Contains(t, body, "needs the person's subject")

	var resp userResponse
	e.callJSON(t, api, "POST", "/api/v1/users/"+itoa(alice.ID)+"/invite",
		`{"provider":"okta","email":"alice@example.com"}`, http.StatusOK, &resp)
	require.Equal(t, "alice@example.com", resp.User.Email)
	require.NotNil(t, resp.User.Invite)
	require.Equal(t, "okta", resp.User.Invite.Provider)
	// She stays an active header user until she claims the invite.
	require.Equal(t, store.StatusActive, resp.User.Status)
	require.Equal(t, store.OriginHeader, resp.User.Origin)
	inv, err := e.st.FindInvite(context.Background(), "okta", "sub-1", "Alice@Example.com", true)
	require.NoError(t, err)
	require.Equal(t, alice.ID, inv.ID)
	require.Equal(t, "okta", auditDetail(t, e.lastAudit(t, "user.invite"))["provider"])

	e.callJSON(t, api, "POST", "/api/v1/users/"+itoa(alice.ID)+"/invite",
		`{"provider":"entra","subject":"00u1abcd"}`, http.StatusOK, &resp)
	require.Equal(t, "00u1abcd", resp.User.Invite.Subject)

	svc := e.mkUser(t, "ci", authz.RoleViewer, store.KindService, store.OriginNative)
	code, _ = e.call(t, api, "POST", "/api/v1/users/"+itoa(svc.ID)+"/invite", `{"provider":"okta","subject":"x"}`)
	require.Equal(t, http.StatusBadRequest, code)
	code, _ = e.call(t, api, "POST", "/api/v1/users/"+itoa(alice.ID)+"/invite", `{"provider":"dex","subject":"x"}`)
	require.Equal(t, http.StatusBadRequest, code)

	_, err = e.st.DisableUser(context.Background(), alice.ID, "test", nil)
	require.NoError(t, err)
	code, body = e.call(t, api, "POST", "/api/v1/users/"+itoa(alice.ID)+"/invite", `{"provider":"okta","subject":"x"}`)
	require.Equal(t, http.StatusConflict, code)
	require.Contains(t, body, "user_disabled")
}

func TestUsersAPISessions(t *testing.T) {
	ctx := context.Background()
	e := newUsersEnv(t, nil)
	root := e.mkUser(t, "root", authz.RoleAdmin, store.KindPerson, store.OriginHeader)
	bob := e.mkUser(t, "bob", authz.RoleViewer, store.KindPerson, store.OriginNative)
	for _, tok := range []string{"a", "b"} {
		_, err := e.st.CreateSession(ctx, store.NewSession{TokenHash: auth.HashToken(tok), UserID: bob.ID,
			Method: "password", Idle: time.Hour, Absolute: 24 * time.Hour, IP: "10.0.0.9", UserAgent: "Firefox"})
		require.NoError(t, err)
	}
	pr := as(root, authz.KindHeader)
	var list sessionsResponse
	e.callJSON(t, pr, "GET", "/api/v1/users/"+itoa(bob.ID)+"/sessions", "", http.StatusOK, &list)
	require.Len(t, list.Items, 2)
	require.Equal(t, "10.0.0.9", list.Items[0].IP)
	require.Equal(t, "Firefox", list.Items[0].UserAgent)
	require.False(t, list.Items[0].Current)
	require.True(t, list.Items[0].IdleExpiresAt.After(list.Items[0].LastSeenAt))
	code, body := e.call(t, pr, "GET", "/api/v1/users/"+itoa(bob.ID)+"/sessions", "")
	require.Equal(t, http.StatusOK, code)
	require.NotContains(t, body, "token")

	var rev revokedResponse
	e.callJSON(t, pr, "DELETE", "/api/v1/users/"+itoa(bob.ID)+"/sessions", "", http.StatusOK, &rev)
	require.EqualValues(t, 2, rev.Revoked)
	a := e.lastAudit(t, "auth.session_revoked")
	require.Equal(t, "bob", a.Target)
	require.Equal(t, "admin", auditDetail(t, a)["reason"])
	e.callJSON(t, pr, "GET", "/api/v1/users/"+itoa(bob.ID)+"/sessions", "", http.StatusOK, &list)
	require.Empty(t, list.Items)
	// Nothing left: no audit row.
	e.callJSON(t, pr, "DELETE", "/api/v1/users/"+itoa(bob.ID)+"/sessions", "", http.StatusOK, &rev)
	require.EqualValues(t, 0, rev.Revoked)
	require.Equal(t, 1, e.auditCount(t, "auth.session_revoked"))

	code, _ = e.call(t, pr, "GET", "/api/v1/users/999999/sessions", "")
	require.Equal(t, http.StatusNotFound, code)
}
